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

    def test_derivation_paths_and_invalid_vault(self) -> None:
        rows = export_derivation_paths("T" + "B" * 33, 3)
        self.assertEqual([row["path"] for row in rows], [
            "m/44'/195'/0'/0/0",
            "m/44'/195'/0'/0/1",
            "m/44'/195'/0'/0/2",
        ])
        self.assertTrue(all(len(row["fingerprint"]) == 16 for row in rows))
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{\"format\": \"unknown\"}", encoding="utf-8")
            with self.assertRaises(RecoveryError):
                load_vault(bad)


if __name__ == "__main__":
    unittest.main()
