import json
import tempfile
import unittest
from pathlib import Path

from app.recovery import (
    RecoveryError,
    build_vault,
    export_derivation_paths,
