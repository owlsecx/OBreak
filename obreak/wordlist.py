from __future__ import annotations

import os
from typing import List, Tuple

from .app import C, _ask, _ask_open_file, _err, _info, _warn, color
from .profiles import ScanProfile

def _load_wordlist(path: str, limit: int = 500_000,
                   dedupe: bool = True) -> List[str]:
    if not path or not os.path.isfile(path):
        _info("Opening file browser to select wordlist…")
        chosen = _ask_open_file(
            title="Select Wordlist File",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        if chosen:
            path = chosen
        elif not path:
            raise ValueError("No file selected.")
        elif not os.path.isfile(path):
            raise ValueError(f"File not found: {path}")
    words: List[str] = []
    seen: set = set()
    try:
        with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
            for line in f:
                w = line.rstrip("\r\n")
                if not w or w.startswith("#"):
                    continue
                if dedupe:
                    if w in seen:
                        continue
                    seen.add(w)
                words.append(w)
                if len(words) >= limit:
                    break
    except OSError as exc:
        raise ValueError(f"Cannot read '{path}': {exc}") from exc
    return words


def _build_pairs(profile: ScanProfile) -> List[Tuple[str, str]]:
    """Interactive credential source selection. Returns (user, pass) pairs."""
    print()
    print(color("  ┌─ CREDENTIALS", C.YELLOW + C.BOLD))
    print(f"  {color('[1]', C.GREEN)}  Single username + password wordlist")
    print(f"  {color('[2]', C.GREEN)}  Username list  × password list")
    print(f"  {color('[3]', C.GREEN)}  Pairs file     " +
          color("(user:pass per line)", C.DIM))
    mode = _ask("Mode", "1")

    pairs: List[Tuple[str, str]] = []

    if mode == "1":
        user    = _ask("Username", "admin")
        pl_path = _ask("Password list (Enter = browse)", "")
        try:
            passwords = _load_wordlist(pl_path)
        except ValueError as exc:
            _err(str(exc)); return []
        pairs = [(user, p) for p in passwords]

    elif mode == "2":
        ul_path = _ask("Username list (Enter = browse)", "")
        pl_path = _ask("Password list (Enter = browse)", "")
        try:
            users     = _load_wordlist(ul_path)
            passwords = _load_wordlist(pl_path)
        except ValueError as exc:
            _err(str(exc)); return []
        max_pairs = 2_000_000
        if len(users) * len(passwords) > max_pairs:
            _warn(f"Cartesian product exceeds {max_pairs:,} — truncating passwords.")
            passwords = passwords[: max(1, max_pairs // max(len(users), 1))]
        pairs = [(u, pw) for u in users for pw in passwords]

    elif mode == "3":
        cp_path = _ask("Pairs file user:pass (Enter = browse)", "")
        try:
            lines = _load_wordlist(cp_path, dedupe=False)
        except ValueError as exc:
            _err(str(exc)); return []
        seen_pairs: set = set()
        for ln in lines:
            if ":" in ln:
                u, _, pw = ln.partition(":")
                pair = (u.strip(), pw.strip())
                if pair[0] and pair not in seen_pairs:
                    seen_pairs.add(pair)
                    pairs.append(pair)
    else:
        _err("Invalid credential mode.")
        return []

    return pairs
