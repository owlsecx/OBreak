from __future__ import annotations

import re
import threading
from dataclasses import field
from typing import Dict

from .app import HAVE_BS4
from .profiles import ScanProfile
from .session import _thread_session

class CsrfCache:
    """Thread-safe CSRF token cache with optional periodic refresh."""

    def __init__(self, profile: ScanProfile):
        self.profile = profile
        self._token  = profile.extra_fields.get(profile.csrf_field, "")
        self._lock   = threading.Lock()
        self._count  = 0

    def seed(self, session) -> bool:
        if not self.profile.csrf_field:
            return True
        tok = self._fetch(session)
        if tok is not None:
            with self._lock:
                self._token = tok
            return True
        return False

    def bind(self, data: Dict) -> None:
        if not self.profile.csrf_field:
            return
        with self._lock:
            self._count += 1
            need = (self.profile.csrf_refresh > 0 and
                    self._count % self.profile.csrf_refresh == 0)
            token = self._token
        if need:
            session = _thread_session(self.profile)
            tok = self._fetch(session)
            if tok is not None:
                with self._lock:
                    self._token = tok
                    token = tok
        if token:
            data[self.profile.csrf_field] = token

    def _fetch(self, session):
        page = self.profile.csrf_page or self.profile.url
        field = self.profile.csrf_field
        try:
            resp = session.get(page, timeout=self.profile.timeout,
                               allow_redirects=True)
            if HAVE_BS4:
                soup = BeautifulSoup(resp.text, "html.parser")
                inp = soup.find("input", {"name": field})
                if inp and inp.get("value") is not None:
                    return str(inp.get("value"))
            m = re.search(
                rf"""name=["']{re.escape(field)}["'][^>]*value=["']([^"']*)["']"""
                rf"""|value=["']([^"']*)["'][^>]*name=["']{re.escape(field)}["']""",
                resp.text, re.I)
            if m:
                return m.group(1) or m.group(2) or ""
        except Exception:
            return None
        return None
