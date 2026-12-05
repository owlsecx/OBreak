from __future__ import annotations

from .app import C, SEP2, _ask, color

def _disclaimer() -> bool:
    print()
    print(SEP2)
    print(color("  ┌─ AUTHORISATION REQUIRED", C.RED + C.BOLD))
    print()
    print(color("  OBreak must ONLY be used against systems", C.WHITE))
    print(color("  you own or have EXPLICIT WRITTEN permission", C.WHITE))
    print(color("  from the system owner to test.", C.WHITE))
    print()
    print(color("  Unauthorised credential testing is ILLEGAL", C.RED + C.BOLD))
    print(color("  and may result in criminal prosecution.", C.RED))
    print()
    ans = _ask("I confirm explicit written authorisation (yes/no)", "no")
    print(SEP2)
    return ans.lower() in ("yes", "y")
