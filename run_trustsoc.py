"""Zero-setup launcher for TrustSOC (auto-configures src/ on sys.path)."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

if len(sys.argv) == 1:
    sys.argv.append("serve")

from trustsoc.__main__ import main

if __name__ == "__main__":
    main()
