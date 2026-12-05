from __future__ import annotations

import random
import threading

from .app import UA_POOL
from .profiles import ScanProfile

_tls = threading.local()


def _configure_session(s, profile: ScanProfile) -> None:
    adapter = requests.adapters.HTTPAdapter(
        pool_connections=max(2, profile.workers),
        pool_maxsize=max(4, profile.workers + 2),
        max_retries=0)
    s.mount("http://",  adapter)
    s.mount("https://", adapter)

    ua = random.choice(UA_POOL) if profile.rotate_ua else profile.user_agent
    hdrs = {
        "User-Agent":      ua,
        "Accept":          "text/html,application/xhtml+xml,*/*;q=0.9",
        "Accept-Language": "en-US,en;q=0.9",
    }
    # Do not pre-set Content-Type for multipart — boundary must be set by requests
    if profile.body_type == "json":
        hdrs["Content-Type"] = "application/json"
    elif profile.body_type == "form":
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    hdrs.update(profile.custom_headers)

    s.headers.clear()
    s.headers.update(hdrs)
    s.verify = False

    if profile.cookies:
        s.cookies.clear()
        s.cookies.update(profile.cookies)

    if profile.proxy:
        s.proxies.update({"http": profile.proxy, "https": profile.proxy})
    else:
        s.proxies.clear()


def _make_session(profile: ScanProfile):
    s = requests.Session()
    _configure_session(s, profile)
    return s


def _thread_session(profile: ScanProfile):
    """One Session per worker thread — avoids cookie-jar races."""
    s = getattr(_tls, "session", None)
    if s is None:
        s = _make_session(profile)
        _tls.session = s
    elif profile.rotate_ua:
        s.headers["User-Agent"] = random.choice(UA_POOL)
    return s
