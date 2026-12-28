"""Allow running SENTINEL via ``python -m sentinel``."""

from __future__ import annotations

import sys

from sentinel.app import main

if __name__ == "__main__":
    sys.exit(main())
