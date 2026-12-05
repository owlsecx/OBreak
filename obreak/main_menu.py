from __future__ import annotations

import sys
import time

from .app import C, DEV, HAVE_BS4, HAVE_REQ, SEP, SITE, _warn, clear, color, show_banner, show_help
from .profiles_mgr import action_profiles
from .reporting import action_analyse, action_brute, action_quick

def main_menu():
    while True:
        show_banner()

        # Dependency chips
        chip_req = (color(" requests ", C.GREEN + C.BG_DARK)
                    if HAVE_REQ
                    else color(" requests MISSING ", C.RED + C.BG_DARK))
        chip_bs4 = (color(" beautifulsoup4 ", C.GREEN + C.BG_DARK)
                    if HAVE_BS4
                    else color(" bs4 optional ", C.DIM + C.BG_DARK))
        print(f"  {chip_req}  {chip_bs4}")
        print()

        items = [
            ("1", "Brute Force",    "wordlist × HTTP form testing",           C.GREEN),
            ("2", "Quick Test",     "single credential pair check",           C.CYAN),
            ("3", "Page Analyser",  "extract fields, tokens & security hdrs", C.YELLOW),
            ("P", "Profiles",       "save / load scan configurations",        C.MAGENTA),
        ]
        for key, name, desc, clr in items:
            print(f"  {color(f'[{key}]', clr)}"
                  f"  {color(name, C.WHITE):<22}"
                  f" {color('─ ' + desc, C.DIM)}")

        print()
        print(f"  {color('[H]', C.YELLOW)}  {color('Help', C.YELLOW):<22}"
              f" {color('─ usage, detection methods, features', C.DIM)}")
        print(f"  {color('[X]', C.RED)}  {color('Exit', C.RED)}")
        print()
        print(SEP)

        try:
            choice = input(color("\n  [»] Select: ", C.YELLOW)).strip().upper()
        except (EOFError, KeyboardInterrupt):
            choice = "X"

        if   choice == "1": action_brute()
        elif choice == "2": action_quick()
        elif choice == "3": action_analyse()
        elif choice == "P": action_profiles()
        elif choice == "H": show_help()
        elif choice in ("X", "Q", "0"):
            clear()
            print(color(f"\n  [✔] OBreak closed.  {DEV}  ·  {SITE}\n", C.CYAN))
            sys.exit(0)
        else:
            _warn("Invalid choice.")
            time.sleep(0.5)
