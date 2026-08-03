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
