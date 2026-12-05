from __future__ import annotations

from typing import Optional

from .profiles import ScanProfile

def _detect_success(resp, profile: ScanProfile,
                    baseline_len: Optional[int]) -> bool:
    if not resp:
        return False

    body = resp.text
    body_l = body.lower()
    checks = []

    if profile.success_codes:
        checks.append(resp.status_code in profile.success_codes)

    if profile.success_str:
        checks.append(profile.success_str.lower() in body_l)

    if profile.redirect_url:
        checks.append(profile.redirect_url.lower() in resp.url.lower())

    if profile.resp_len_dev and baseline_len is not None:
        diff_pct = abs(len(body) - baseline_len) / max(baseline_len, 1) * 100
        checks.append(diff_pct > 15)

    fail_ok = None
    if profile.fail_str:
        fail_ok = profile.fail_str.lower() not in body_l

    if not checks and fail_ok is None:
        return 200 <= resp.status_code < 300

    mode = (getattr(profile, "detect_mode", None) or "or").lower()
    if mode == "and":
        positives = all(checks) if checks else True
        if fail_ok is not None:
            return positives and fail_ok
        return positives

    if any(checks):
        return True
    if fail_ok is not None:
        return fail_ok
    return False
