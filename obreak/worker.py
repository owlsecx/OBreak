from __future__ import annotations

import time
from typing import Dict, Optional
from typing import TYPE_CHECKING as _TYPE_CHECKING

from .result import AttemptResult
from .detection_engine import _detect_success
from .profiles import ScanProfile
from .session import _thread_session

if _TYPE_CHECKING:
    from .csrf import CsrfCache

def _attempt(profile: ScanProfile,
             username: str, password: str,
             baseline_len: Optional[int],
             csrf: Optional["CsrfCache"] = None) -> AttemptResult:

    data: Dict = {
        profile.user_field: username,
        profile.pass_field: password,
    }
    data.update(profile.extra_fields)
    if csrf is not None:
        csrf.bind(data)

    last_exc = ""
    elapsed = 0.0
    for attempt in range(profile.retries + 1):
        session = _thread_session(profile)
        t0 = time.perf_counter()
        try:
            kwargs: Dict = dict(
                timeout=profile.timeout,
                allow_redirects=profile.follow_redirects,
            )

            if profile.method.upper() == "POST":
                if profile.body_type == "json":
                    kwargs["json"] = data
                elif profile.body_type == "multipart":
                    session.headers.pop("Content-Type", None)
                    kwargs["files"] = {k: (None, str(v)) for k, v in data.items()}
                else:
                    kwargs["data"] = data
                resp = session.post(profile.url, **kwargs)
            else:
                kwargs["params"] = data
                resp = session.get(profile.url, **kwargs)

            elapsed = (time.perf_counter() - t0) * 1000
            lockout = bool(getattr(profile, "lockout_watch", True)
                           and resp.status_code in (429, 403))
            success = _detect_success(resp, profile, baseline_len)
            return AttemptResult(
                username=username,
                password=password,
                success=success,
                status_code=resp.status_code,
                elapsed_ms=elapsed,
                body_len=len(resp.text),
                final_url=resp.url,
                lockout=lockout,
                detail="lockout/WAF" if lockout else "",
            )

        except requests.exceptions.Timeout:
            elapsed = (time.perf_counter() - t0) * 1000
            last_exc = "timeout"
        except requests.exceptions.ConnectionError:
            elapsed = (time.perf_counter() - t0) * 1000
            last_exc = "connection-error"
            if attempt < profile.retries:
                time.sleep(min(8.0, 1.5 ** attempt))
        except Exception as exc:
            elapsed = (time.perf_counter() - t0) * 1000
            last_exc = str(exc)[:60]

    return AttemptResult(
        username=username, password=password,
        success=False, status_code=0,
        elapsed_ms=elapsed, detail=last_exc,
    )
