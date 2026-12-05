from __future__ import annotations

from urllib.parse import urlparse

from .app import C, PROFILES_DIR, _ask, _ask_bool, _ask_int, _err, _info, _ok, color, pause, show_banner
from .reporting import action_brute
from .profiles import ScanProfile, list_profiles

def action_profiles():
    show_banner()
    print(color("  ┌─ PROFILE MANAGER", C.YELLOW + C.BOLD))
    print()

    profiles = list_profiles()
    if not profiles:
        _info("No saved profiles found.")
        _info(f"Profiles are stored in: {PROFILES_DIR}/")
        pause(); return

    section_label = f"Saved Profiles  ({len(profiles)})"
    print(color(f"  ┌─ {section_label}", C.YELLOW + C.BOLD))
    for i, p in enumerate(profiles, 1):
        try:
            sp    = ScanProfile.load(p)
            host  = urlparse(sp.url).hostname or sp.url
            print(f"  {color(f'[{i}]', C.GREEN)}  "
                  f"{color(p.stem.ljust(20), C.WHITE)}  "
                  f"{color(host[:30], C.DIM)}")
        except Exception:
            print(f"  {color(f'[{i}]', C.RED)}  "
                  f"{color(p.stem, C.DIM)}  (corrupt)")

    print()
    print(f"  {color('[L]', C.GREEN)}  Load profile for brute-force scan")
    print(f"  {color('[D]', C.RED)}   Delete profile")
    print(f"  {color('[N]', C.DIM)}   Cancel")
    print()

    choice = _ask("Action", "N").upper()

    if choice == "L":
        idx = _ask_int("Profile number", 1, 1, len(profiles)) - 1
        try:
            sp = ScanProfile.load(profiles[idx])
            _ok(f"Loaded profile: {sp.name}")
            action_brute(sp)
        except Exception as exc:
            _err(f"Cannot load profile: {exc}"); pause()

    elif choice == "D":
        idx = _ask_int("Profile number to delete", 1, 1, len(profiles)) - 1
        if _ask_bool(f"Delete '{profiles[idx].stem}'?", False):
            profiles[idx].unlink()
            _ok("Profile deleted.")
            pause()

    else:
        return
