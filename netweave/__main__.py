"""Allow ``python -m netweave``."""

from __future__ import annotations

from netweave.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
