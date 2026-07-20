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
