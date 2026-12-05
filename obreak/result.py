from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

@dataclass
class AttemptResult:
    username:    str
    password:    str
    success:     bool
    status_code: int
    elapsed_ms:  float
    body_len:    int   = 0
    final_url:   str   = ""
    detail:      str   = ""
    lockout:     bool  = False
    ts:          str   = field(default_factory=lambda: datetime.now().strftime("%H:%M:%S"))
