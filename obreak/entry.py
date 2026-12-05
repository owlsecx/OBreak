"""Program entry point (from the original __main__ block)."""

from __future__ import annotations

import sys

from .app import C, DEV, SITE, clear, color
from .main_menu import main_menu


def main() -> None:
    try:
        main_menu()
    except KeyboardInterrupt:
        clear()
        print(color(f"\n  [!] OBreak interrupted.  {DEV}  ·  {SITE}\n", C.YELLOW))
        sys.exit(0)
