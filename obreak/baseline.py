from __future__ import annotations

from typing import Dict, Optional
from typing import TYPE_CHECKING as _TYPE_CHECKING

from .profiles import ScanProfile

if _TYPE_CHECKING:
    import requests

def _sample_baseline(session: requests.Session,
                     profile: ScanProfile) -> Optional[int]:
    """Send a known-bad request to measure failure response length."""
    try:
        data = {
            profile.user_field: "__obreak_probe_usr__",
            profile.pass_field: "__obreak_probe_pwd__",
        }
        data.update(profile.extra_fields)
        kwargs: Dict = dict(timeout=profile.timeout,
                            allow_redirects=profile.follow_redirects)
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
        return len(resp.text)
    except Exception:
        return None
