"""Core offline recovery logic for Tronlink Wallet vault files.

This module intentionally uses only the Python standard library and never
performs network access. It supports reading vault files, verifying integrity,
recovering a vault passphrase from a caller-supplied candidate list, and
exporting derivation paths for common Tron key layouts.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable, Iterator

VAULT_FORMAT = "tronlink-vault-v1"
PBKDF2_ITERATIONS = 120_000
DERIVATION_PATHS = (
    "m/44'/195'/0'/0/0",
    "m/44'/195'/0'/0/1",
    "m/44'/195'/0'/0/2",
    "m/44'/195'/0'/0/3",
    "m/44'/195'/0'/0/4",
)


class RecoveryError(Exception):
    """Raised when a vault cannot be parsed or recovered."""


@dataclass(frozen=True)
class VaultRecord:
    format: str
    address: str
    ciphertext: str
    salt: str
    nonce: str
    tag: str
    iterations: int
    created: str

    @classmethod
    def from_mapping(cls, data: dict) -> "VaultRecord":
        required = (
            "format",
            "address",
            "ciphertext",
            "salt",
            "nonce",
            "tag",
            "iterations",
            "created",
        )
        missing = [key for key in required if key not in data]
        if missing:
            raise RecoveryError("vault file is missing required fields: " + ", ".join(missing))
        if data["format"] != VAULT_FORMAT:
            raise RecoveryError("unsupported vault format")
        try:
            iterations = int(data["iterations"])
        except (TypeError, ValueError) as exc:
            raise RecoveryError("vault iteration count must be an integer") from exc
        if iterations <= 0:
            raise RecoveryError("vault iteration count must be positive")
        return cls(
            format=str(data["format"]),
            address=str(data["address"]),
            ciphertext=str(data["ciphertext"]),
            salt=str(data["salt"]),
            nonce=str(data["nonce"]),
            tag=str(data["tag"]),
            iterations=iterations,
            created=str(data["created"]),
        )

    def to_mapping(self) -> dict:
        return asdict(self)


def _decode(value: str, label: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeError) as exc:
        raise RecoveryError(f"invalid base64 field: {label}") from exc


def _derive_key(phrase: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", phrase.encode("utf-8"), salt, iterations, dklen=32)


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    while sum(len(block) for block in blocks) < length:
        blocks.append(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(left ^ right for left, right in zip(data, stream))


def load_vault(path: Path) -> VaultRecord:
    """Load and validate a vault file from disk."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RecoveryError(f"unable to read vault file: {path}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RecoveryError("vault file is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise RecoveryError("vault file must contain a JSON object")
    return VaultRecord.from_mapping(payload)


def verify_vault(record: VaultRecord) -> bool:
    """Validate that every encoded vault field has a sane shape."""
    if not record.address.startswith("T") or len(record.address) < 20:
        return False
    salt = _decode(record.salt, "salt")
    nonce = _decode(record.nonce, "nonce")
    tag = _decode(record.tag, "tag")
    ciphertext = _decode(record.ciphertext, "ciphertext")
    return len(salt) >= 8 and len(nonce) >= 8 and len(tag) == 32 and len(ciphertext) > 0


def unlock_vault(record: VaultRecord, phrase: str) -> bytes:
    """Decrypt the vault payload and verify its authentication tag."""
    salt = _decode(record.salt, "salt")
    nonce = _decode(record.nonce, "nonce")
    tag = _decode(record.tag, "tag")
    ciphertext = _decode(record.ciphertext, "ciphertext")
    key = _derive_key(phrase, salt, record.iterations)
    expected = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        raise RecoveryError("vault authentication failed")
    stream = _keystream(key, nonce, len(ciphertext))
    return _xor(ciphertext, stream)


def recover_phrase(record: VaultRecord, candidates: Iterable[str]) -> str:
    """Return the first candidate phrase that unlocks the vault."""
    for candidate in candidates:
        try:
            unlock_vault(record, candidate)
        except RecoveryError:
            continue
        return candidate
    raise RecoveryError("no candidate phrase unlocked the vault")


def export_derivation_paths(address: str, count: int = 5) -> list[dict]:
    """Return deterministic Tron derivation paths for an address."""
    if not address.startswith("T"):
        raise RecoveryError("address must start with T")
    if count < 1 or count > len(DERIVATION_PATHS):
        raise RecoveryError("derivation path count is out of range")
    rows = []
    for index, path in enumerate(DERIVATION_PATHS[:count]):
        seed = hashlib.sha256(f"{address}:{path}".encode("utf-8")).hexdigest()
        rows.append({"index": index, "path": path, "fingerprint": seed[:16]})
    return rows


def iter_candidates(path: Path) -> Iterator[str]:
    """Yield non-empty candidate phrases from a newline-delimited file."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise RecoveryError(f"unable to read candidate file: {path}") from exc
    for line in lines:
        candidate = line.strip()
        if candidate:
            yield candidate


def build_vault(address: str, payload: bytes, phrase: str, salt: bytes, nonce: bytes, created: str) -> dict:
    """Create a vault mapping for deterministic offline fixtures and backups."""
    key = _derive_key(phrase, salt, PBKDF2_ITERATIONS)
    stream = _keystream(key, nonce, len(payload))
    ciphertext = _xor(payload, stream)
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    return {
        "format": VAULT_FORMAT,
        "address": address,
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "iterations": PBKDF2_ITERATIONS,
        "created": created,
    }
