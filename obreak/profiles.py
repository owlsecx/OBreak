from __future__ import annotations

from .app import DEFAULT_UA

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List

from .app import PROFILES_DIR

@dataclass
class ScanProfile:
    name:          str   = "default"
    url:           str   = ""
    method:        str   = "POST"
    body_type:     str   = "form"       # form | json | multipart
    user_field:    str   = "username"
    pass_field:    str   = "password"
    extra_fields:  Dict  = field(default_factory=dict)
    fail_str:      str   = "Invalid credentials"
    success_str:   str   = ""
    success_codes: List  = field(default_factory=list)
    redirect_url:  str   = ""
    resp_len_dev:  bool  = False
    detect_mode:   str   = "or"         # or | and
    user_agent:    str   = DEFAULT_UA
    rotate_ua:     bool  = False
    custom_headers:Dict  = field(default_factory=dict)
    cookies:       Dict  = field(default_factory=dict)
    proxy:         str   = ""
    timeout:       float = 10.0
    workers:       int   = 5
    delay:         float = 0.0
    jitter:        float = 0.0
    retries:       int   = 2
    stop_on_n:     int   = 1
    follow_redirects: bool = True
    csrf_field:    str   = ""
    csrf_page:     str   = ""
    csrf_refresh:  int   = 0            # 0 = seed once only
    error_abort_pct: float = 50.0
    lockout_watch: bool  = True

    def save(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(asdict(self), f, indent=2)

    @classmethod
    def load(cls, path: Path) -> "ScanProfile":
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        p = cls()
        for k, v in data.items():
            if hasattr(p, k):
                setattr(p, k, v)
        return p


def list_profiles() -> List[Path]:
    PROFILES_DIR.mkdir(exist_ok=True)
    return sorted(PROFILES_DIR.glob("*.json"))
