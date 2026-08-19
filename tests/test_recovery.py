import json
import tempfile
import unittest
from pathlib import Path

from app.recovery import (
    RecoveryError,
    build_vault,
    export_derivation_paths,
    load_vault,
    recover_phrase,
    unlock_vault,
    verify_vault,
)


class RecoveryTests(unittest.TestCase):
    def _fixture(self, directory: Path) -> tuple[Path, str, bytes]:
        address = "T" + "A" * 33
        payload = b"offline vault payload"
        phrase = "correct-horse-battery"
        salt = b"fixed-salt-0001"
        nonce = b"fixed-nonce-0001"
        mapping = build_vault(address, payload, phrase, salt, nonce, "2024-01-01T00:00:00Z")
        path = directory / "vault.json"
        path.write_text(json.dumps(mapping), encoding="utf-8")
        return path, phrase, payload

    def test_recover_phrase_and_unlock_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_path, phrase, payload = self._fixture(Path(tmp))
            record = load_vault(vault_path)
            self.assertTrue(verify_vault(record))
            self.assertEqual(recover_phrase(record, ["wrong-one", phrase]), phrase)
            self.assertEqual(unlock_vault(record, phrase), payload)
