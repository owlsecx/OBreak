from __future__ import annotations

import html as html_mod
import json
import random
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from . import __version__
from .app import C, DEFAULT_UA, DEV, HAVE_BS4, HAVE_REQ, MAX_WORKERS, PROFILES_DIR, REPORT_DIR, SEP, SITE, TOOL, _ask, _ask_bool, _ask_directory, _ask_float, _ask_int, _ask_save_file, _err, _hit, _info, _ok, _resolve_host, _validate_http_url, _warn, color, pause, show_banner
from .result import AttemptResult
from .worker import _attempt
from .baseline import _sample_baseline
from .csrf import CsrfCache
from .disclaimer import _disclaimer
from .live_stats import Stats
from .profiles import ScanProfile
from .session import _make_session, _tls
from .wordlist import _build_pairs

def _ts_now() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _esc(s: str) -> str:
    return html_mod.escape(str(s), quote=True)


_REDACTED = "[REDACTED]"


def _report_origin(url: str) -> str:
    """Drop user info, paths, queries and fragments from persisted URLs."""
    if not url:
        return ""
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        if parsed.scheme not in ("https", "http") or not host:
            return _REDACTED
        if ":" in host:
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        return f"{parsed.scheme}://{host}{port}"
    except (TypeError, ValueError):
        return _REDACTED


def _report_user(result: AttemptResult) -> str:
    # Avoid exposing a password reused as a username.
    if result.password and result.password == result.username:
        return _REDACTED
    return result.username


def _save_report(profile: ScanProfile,
                 found: List[AttemptResult],
                 stats: Stats, elapsed: float,
                 ts_start: str):
    # Ask user where to save
    _info("Reports contain usernames. Passwords are redacted and URLs are limited to origins.")
    chosen_dir = _ask_directory("Select Report Output Directory")
    out_dir    = Path(chosen_dir) if chosen_dir else REPORT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    stamp = _ts_now()
    target_origin = _report_origin(profile.url)

    # ── TXT ─────────────────────────────────────────────────
    txt_path = out_dir / f"obreak_{stamp}.txt"
    snap     = stats.snapshot()
    lines    = [
        f"{TOOL} v{__version__}  ·  {DEV}  ·  {SITE}",
        "=" * 64,
        f"URL        : {target_origin}",
        f"Method     : {profile.method}  ({profile.body_type})",
        f"User field : {profile.user_field}",
        f"Pass field : {profile.pass_field}",
        f"Detect     : {getattr(profile, 'detect_mode', 'or').upper()}",
        f"Started    : {ts_start}",
        f"Elapsed    : {elapsed:.1f}s",
        f"Tried      : {snap['tried']}  /  {snap['total']}",
        f"Found      : {snap['found']}",
        f"Errors     : {snap['errors']}",
        f"WAF/429    : {snap.get('lockouts', 0)}",
        "=" * 64, "",
        "── ACCOUNTS (PASSWORDS REDACTED) ──", "",
    ]
    for r in found:
        lines += [
            f"  [{r.ts}]  {_report_user(r)}:{_REDACTED}",
            f"  HTTP {r.status_code}  {r.elapsed_ms:.0f}ms  "
            f"body={r.body_len}B  url={_report_origin(r.final_url)}",
            "",
        ]
    lines += ["─" * 64, f"{TOOL}  ·  {DEV}  ·  {SITE}"]
    txt_path.write_text("\n".join(lines), encoding="utf-8")

    # ── JSON ────────────────────────────────────────────────
    json_path = out_dir / f"obreak_{stamp}.json"
    report    = {
        "tool":    TOOL, "version": __version__,
        "dev":     DEV,  "site":    SITE,
        "scan": {
            "url":       target_origin,
            "method":    profile.method,
            "body_type": profile.body_type,
            "detect_mode": getattr(profile, "detect_mode", "or"),
            "started":   ts_start,
            "elapsed_s": round(elapsed, 2),
        },
        "stats":    snap,
        "credentials": [
            {
                "username":    _report_user(r),
                "password":    _REDACTED,
                "status_code": r.status_code,
                "elapsed_ms":  round(r.elapsed_ms, 1),
                "body_len":    r.body_len,
                "final_url":   _report_origin(r.final_url),
                "ts":          r.ts,
            }
            for r in found
        ],
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    # ── HTML ────────────────────────────────────────────────
    html_path = out_dir / f"obreak_{stamp}.html"
    rows = "".join(
        f"<tr>"
        f"<td>{_esc(r.ts)}</td>"
        f"<td style='color:#f1c40f'>{_esc(_report_user(r))}</td>"
        f"<td style='color:#2ecc71;font-weight:bold'>{_esc(_REDACTED)}</td>"
        f"<td>{r.status_code}</td>"
        f"<td>{r.elapsed_ms:.0f} ms</td>"
        f"<td style='font-size:.85em;color:#7f8c8d'>{_esc(_report_origin(r.final_url)[:60])}</td>"
        f"</tr>"
        for r in found
    )
    html_path.write_text(f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8">
<title>OBreak Report — {_esc(ts_start)}</title>
<style>
  body{{background:#0d1117;color:#c9d1d9;font-family:monospace;padding:24px}}
  h1{{color:#58a6ff}} h2{{color:#3fb950;font-size:1em}}
  .meta{{color:#7f8c8d;margin-bottom:16px;line-height:1.8}}
  table{{border-collapse:collapse;width:100%}}
  th{{background:#161b22;padding:8px;text-align:left;color:#58a6ff}}
  td{{padding:7px 12px;border-bottom:1px solid #21262d}}
  tr:hover{{background:#161b22}}
</style></head>
<body>
  <h1>OBreak Credential Report</h1>
  <div class="meta">
    <b>Target :</b> {_esc(target_origin)}<br>
    <b>Method :</b> {_esc(profile.method)} ({_esc(profile.body_type)})<br>
    <b>Started:</b> {_esc(ts_start)}&nbsp;&nbsp;
    <b>Elapsed:</b> {elapsed:.1f}s&nbsp;&nbsp;
    <b>Tried  :</b> {snap['tried']} / {snap['total']}&nbsp;&nbsp;
    <b>Found  :</b> <span style='color:#2ecc71'>{snap['found']}</span>
  </div>
  <table>
    <tr>
      <th>Time</th><th>Username</th><th>Password</th>
      <th>HTTP</th><th>Latency</th><th>Final URL</th>
    </tr>
    {rows}
  </table>
  <p style='color:#7f8c8d;margin-top:24px'>
    {TOOL} v{__version__} · {DEV} · {SITE}</p>
</body></html>
""", encoding="utf-8")

    pairs_path = out_dir / f"obreak_{stamp}_pairs.txt"
    pairs_path.write_text(
        "\n".join(f"{_report_user(r)}:{_REDACTED}" for r in found) + "\n",
        encoding="utf-8")

    _ok(f"TXT   → {txt_path}")
    _ok(f"JSON  → {json_path}")
    _ok(f"HTML  → {html_path}")
    _ok(f"Redacted pairs → {pairs_path}")


def action_brute(profile: Optional[ScanProfile] = None):
    _tls.session = None
    show_banner()
    print(color("  ┌─ HTTP FORM CREDENTIAL TEST", C.YELLOW + C.BOLD))
    print()

    if not HAVE_REQ:
        _err("requests not installed  →  pip install requests"); pause(); return
    if not _disclaimer():
        _warn("Aborted."); pause(); return

    p = profile or ScanProfile()

    # ── Target ──────────────────────────────────────────────
    print()
    print(color("  ┌─ TARGET", C.YELLOW + C.BOLD))
    p.url = _ask("Login form URL", p.url or "http://127.0.0.1/login")
    ok_url, url_msg = _validate_http_url(p.url)
    if not ok_url:
        _err(url_msg); pause(); return

    parsed = urlparse(p.url)
    if not _resolve_host(parsed.hostname or ""):
        _warn(f"Could not resolve host: {parsed.hostname}")
        if not _ask_bool("Continue anyway?", False):
            pause(); return

    # ── Method & body type ──────────────────────────────────
    print()
    print(f"  {color('[1]',C.GREEN)} POST  "
          f"  {color('[2]',C.GREEN)} GET")
    p.method = {"1": "POST", "2": "GET"}.get(_ask("Method", "1"), "POST")

    if p.method == "POST":
        print(f"  {color('[1]',C.GREEN)} form-urlencoded  "
              f"  {color('[2]',C.GREEN)} JSON  "
              f"  {color('[3]',C.GREEN)} multipart")
        p.body_type = {"1": "form", "2": "json", "3": "multipart"}.get(
            _ask("Body type", "1"), "form")

    # ── Form fields ──────────────────────────────────────────
    print()
    print(color("  ┌─ FORM FIELDS", C.YELLOW + C.BOLD))
    p.user_field = _ask("Username field name", p.user_field)
    p.pass_field = _ask("Password field name", p.pass_field)

    if _ask_bool("Add extra fields (CSRF etc.)?", bool(p.extra_fields)):
        p.extra_fields = {}
        while True:
            fname = _ask("Field name  (Enter = done)", "")
            if not fname:
                break
            p.extra_fields[fname] = _ask(f"Value for '{fname}'", "")

    # ── CSRF auto-refresh ────────────────────────────────────
    if _ask_bool("Enable CSRF token auto-refresh?", bool(getattr(p, "csrf_field", ""))):
        p.csrf_field   = _ask("CSRF field name", p.csrf_field or "csrf_token")
        p.csrf_page    = _ask("Page to fetch token from", p.csrf_page or p.url)
        p.csrf_refresh = _ask_int("Refresh every N attempts (0=once at start)",
                                  p.csrf_refresh or 25, 0, 10_000)
        if p.csrf_field not in p.extra_fields:
            p.extra_fields[p.csrf_field] = ""
    else:
        p.csrf_field = ""
        p.csrf_refresh = 0

    # ── Detection ────────────────────────────────────────────
    print()
    print(color("  ┌─ SUCCESS DETECTION", C.YELLOW + C.BOLD))
    _info("Use multiple methods together for accuracy.")
    print()
    p.fail_str     = _ask("Failure string (absent = success)",   p.fail_str)
    p.success_str  = _ask("Success string (present = success, Enter=skip)", p.success_str)
    s_codes_raw    = _ask("Success HTTP codes (e.g. 302,200, Enter=skip)",
                           ",".join(str(c) for c in p.success_codes))
    p.success_codes = [int(c.strip()) for c in s_codes_raw.split(",")
                       if c.strip().isdigit()]
    p.redirect_url = _ask("Success redirect URL fragment (Enter=skip)", p.redirect_url)
    p.resp_len_dev = _ask_bool("Enable response-length deviation detection?", p.resp_len_dev)
    print(f"  {color('[1]',C.GREEN)} OR  (any indicator)  "
          f"  {color('[2]',C.GREEN)} AND (all positives + fail absent)")
    p.detect_mode = {"1": "or", "2": "and"}.get(
        _ask("Detection logic", "1" if getattr(p, "detect_mode", "or") != "and" else "2"), "or")
    p.follow_redirects = _ask_bool("Follow redirects?", p.follow_redirects)

    # ── Credentials ──────────────────────────────────────────
    pairs = _build_pairs(p)
    if not pairs:
        _err("No credential pairs generated."); pause(); return

    # ── Settings ─────────────────────────────────────────────
    print()
    print(color("  ┌─ SETTINGS", C.YELLOW + C.BOLD))
    p.workers   = _ask_int("Threads",      p.workers,   1, MAX_WORKERS)
    p.delay     = _ask_float("Delay (s)",  p.delay,     0, 10)
    p.jitter    = _ask_float("Jitter ±(s)", getattr(p, "jitter", 0.0), 0, 5)
    p.timeout   = _ask_float("Timeout (s)",p.timeout,   1, 30)
    p.retries   = _ask_int("Retries",      p.retries,   0, 5)
    p.stop_on_n = _ask_int("Stop after N finds (0=all)", p.stop_on_n, 0, 999)
    p.error_abort_pct = _ask_float("Abort if error rate % exceeds",
                                   getattr(p, "error_abort_pct", 50.0), 0, 100)
    p.lockout_watch = _ask_bool("Watch for WAF/lockout (429/403)?",
                                getattr(p, "lockout_watch", True))
    p.rotate_ua = _ask_bool("Rotate User-Agent per request?",
                            getattr(p, "rotate_ua", False))

    # ── Proxy ────────────────────────────────────────────────
    if _ask_bool("Use proxy?", bool(p.proxy)):
        p.proxy = _ask("Proxy URL  (http://host:port or socks5://...)",
                       p.proxy or "http://127.0.0.1:8080")
        if p.proxy.lower().startswith("socks"):
            try:
                import socks  # noqa: F401
            except ImportError:
                _warn("SOCKS proxy needs PySocks: pip install PySocks")
    else:
        p.proxy = ""

    # ── Custom headers ───────────────────────────────────────
    if _ask_bool("Add custom headers?", bool(p.custom_headers)):
        p.custom_headers = {}
        while True:
            hname = _ask("Header name (Enter=done)", "")
            if not hname:
                break
            p.custom_headers[hname] = _ask(f"Value for '{hname}'", "")

    # ── Cookies ──────────────────────────────────────────────
    if _ask_bool("Inject cookies?", bool(p.cookies)):
        p.cookies = {}
        while True:
            cname = _ask("Cookie name (Enter=done)", "")
            if not cname:
                break
            p.cookies[cname] = _ask(f"Value for '{cname}'", "")

    # ── Confirm ──────────────────────────────────────────────
    total = len(pairs)
    print()
    print(SEP)
    _hit("URL",          p.url[:58])
    _hit("Method",       f"{p.method}  ({p.body_type})", C.CYAN)
    _hit("User field",   p.user_field)
    _hit("Pass field",   p.pass_field)
    _hit("Fail string",  p.fail_str or "(none)", C.RED)
    _hit("Success str",  p.success_str or "(none)", C.GREEN)
    _hit("Detect mode",  p.detect_mode.upper(), C.CYAN)
    _hit("Redirect frag",p.redirect_url or "(none)", C.CYAN)
    _hit("Resp-len dev", "ON" if p.resp_len_dev else "OFF",
         C.GREEN if p.resp_len_dev else C.DIM)
    _hit("CSRF refresh", (f"{p.csrf_field} every {p.csrf_refresh or 'start'}"
                          if p.csrf_field else "OFF"),
         C.GREEN if p.csrf_field else C.DIM)
    _hit("UA rotate",    "ON" if p.rotate_ua else "OFF",
         C.GREEN if p.rotate_ua else C.DIM)
    _hit("Proxy",        p.proxy or "(none)", C.DIM)
    _hit("Pairs",        total,     C.YELLOW)
    _hit("Threads",      p.workers, C.CYAN)
    _hit("Delay/jitter", f"{p.delay}s ±{p.jitter}s")
    _hit("Retries",      p.retries)
    _hit("Stop on N",    p.stop_on_n or "all finds")
    print(SEP)
    print()

    if not _ask_bool("Start scan?", True):
        pause(); return

    # ── Save profile? ────────────────────────────────────────
    if _ask_bool("Save this config as a profile?", False):
        pname = _ask("Profile name", p.name)
        p.name = pname
        _info("Choose where to save the profile…")
        chosen = _ask_save_file(
            title="Save Profile",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            default_name=f"{pname}.json",
        )
        ppath = Path(chosen) if chosen else PROFILES_DIR / f"{pname}.json"
        ppath.parent.mkdir(parents=True, exist_ok=True)
        p.save(ppath)
        _ok(f"Profile saved → {ppath}")

    # ── Run ──────────────────────────────────────────────────
    ts_start = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    t_start  = time.time()
    found: List[AttemptResult] = []
    lock     = threading.Lock()
    print_lk = threading.Lock()
    stop_evt = threading.Event()
    stats    = Stats(total)

    abort_reason = ""
    seed_session = _make_session(p)
    csrf = CsrfCache(p) if p.csrf_field else None
    if csrf is not None:
        _info("Seeding CSRF token…")
        if csrf.seed(seed_session):
            _ok(f"CSRF token ready for field '{p.csrf_field}'")
        else:
            _warn("Could not extract CSRF token — continuing with static/empty value.")

    baseline_len: Optional[int] = None
    if p.resp_len_dev:
        _info("Sampling baseline response length…")
        baseline_len = _sample_baseline(seed_session, p)
        if baseline_len is not None:
            _info(f"Baseline body length: {baseline_len} bytes")
        else:
            _warn("Baseline sampling failed — deviation detection disabled.")

    try:
        seed_session.close()
    except Exception:
        pass

    print()
    print(color("  ┌─ LIVE OUTPUT", C.YELLOW + C.BOLD))
    print()
    stats_t = stats.start()

    def _do(pair: Tuple[str, str]):
        nonlocal abort_reason
        if stop_evt.is_set():
            return
        usr, pwd = pair
        r = _attempt(p, usr, pwd, baseline_len, csrf)
        stats.inc("tried")
        if r.detail and not r.lockout:
            stats.inc("errors")
        if r.lockout:
            stats.inc("lockouts")
            time.sleep(1.0 + random.random())
        if r.success:
            stats.inc("found")
            with lock:
                found.append(r)
                if p.stop_on_n and len(found) >= p.stop_on_n:
                    stop_evt.set()
                    abort_reason = abort_reason or "stop-on-N"
            with print_lk:
                print(
                    f"\r  {color('[FOUND]', C.GREEN + C.BOLD)}"
                    f"  {color(usr, C.YELLOW)}"
                    f":{color(pwd, C.GREEN + C.BOLD)}"
                    f"  HTTP {r.status_code}"
                    f"  {r.elapsed_ms:.0f}ms"
                    f"  len={r.body_len}"
                    f"             ")

        snap_now = stats.snapshot()
        if snap_now["tried"] >= 20 and p.error_abort_pct > 0:
            err_pct = snap_now["errors"] / snap_now["tried"] * 100
            if err_pct >= p.error_abort_pct:
                stop_evt.set()
                abort_reason = abort_reason or f"error-rate {err_pct:.0f}%"
        if p.lockout_watch and snap_now["lockouts"] >= max(10, p.workers * 3):
            stop_evt.set()
            abort_reason = abort_reason or "WAF/lockout threshold"

        if (p.delay > 0 or p.jitter > 0) and not stop_evt.is_set():
            wait = p.delay
            if p.jitter > 0:
                wait += random.uniform(-p.jitter, p.jitter)
            if wait > 0:
                time.sleep(wait)

    try:
        with ThreadPoolExecutor(max_workers=p.workers,
                                thread_name_prefix="obreak") as ex:
            futs = {ex.submit(_do, pair): pair for pair in pairs}
            for fut in as_completed(futs):
                if stop_evt.is_set():
                    for f in futs:
                        f.cancel()
                    break
                try:
                    fut.result()
                except Exception:
                    pass
    except KeyboardInterrupt:
        stop_evt.set()
        abort_reason = abort_reason or "user interrupt"
        _warn("\nInterrupted by user.")

    stop_evt.set()
    stats.stop()
    stats_t.join(timeout=1.5)
    print("\r" + " " * 110 + "\r", end="")
    _tls.session = None

    elapsed = time.time() - t_start
    snap    = stats.snapshot()

    # ── Summary ──────────────────────────────────────────────
    print()
    print(SEP)
    print(color("  ┌─ SUMMARY", C.YELLOW + C.BOLD))
    _hit("URL",       p.url[:58])
    _hit("Pairs tried",  f"{snap['tried']} / {snap['total']}")
    _hit("Found",     snap["found"],
         C.GREEN + C.BOLD if snap["found"] else C.DIM)
    _hit("Errors",    snap["errors"], C.RED if snap["errors"] else C.DIM)
    _hit("WAF/429",   snap.get("lockouts", 0),
         C.ORANGE if snap.get("lockouts") else C.DIM)
    _hit("Elapsed",   f"{elapsed:.1f}s")
    rate = snap["tried"] / elapsed if elapsed > 0 else 0
    _hit("Avg rate",  f"{rate:.1f} req/s")
    if abort_reason:
        _hit("Stopped", abort_reason, C.ORANGE)
    print(SEP)

    if found:
        print()
        print(color("  ┌─ VALID CREDENTIALS", C.GREEN + C.BOLD))
        for r in found:
            print(f"  {color('◆', C.GREEN)}"
                  f"  {color(r.username, C.YELLOW)}"
                  f"  :  {color(r.password, C.GREEN + C.BOLD)}"
                  f"  {color(f'HTTP {r.status_code}', C.DIM)}"
                  f"  {color(f'{r.elapsed_ms:.0f}ms', C.DIM)}")
        print()
        if _ask_bool("Save password-redacted reports (TXT + JSON + HTML + pairs)?", True):
            _save_report(p, found, stats, elapsed, ts_start)
    else:
        print()
        _info("No valid credentials found.")
        _warn("Try: different fail string · larger wordlist · AND/OR mode · body type")

    pause()


def action_quick():
    _tls.session = None
    show_banner()
    print(color("  ┌─ QUICK CREDENTIAL TEST", C.YELLOW + C.BOLD))
    print()
    _info("Test a single username:password pair against a form.")
    print()

    if not HAVE_REQ:
        _err("requests not installed  →  pip install requests"); pause(); return
    if not _disclaimer():
        _warn("Aborted."); pause(); return

    p              = ScanProfile()
    p.url          = _ask("Login URL",       "http://127.0.0.1/login")
    ok_url, url_msg = _validate_http_url(p.url)
    if not ok_url:
        _err(url_msg); pause(); return
    p.method       = {"1": "POST", "2": "GET"}.get(_ask("Method (1=POST / 2=GET)", "1"), "POST")
    if p.method == "POST":
        print(f"  {color('[1]',C.GREEN)} form  "
              f"  {color('[2]',C.GREEN)} JSON  "
              f"  {color('[3]',C.GREEN)} multipart")
        p.body_type = {"1": "form", "2": "json", "3": "multipart"}.get(
            _ask("Body type", "1"), "form")
    p.user_field   = _ask("Username field",  "username")
    p.pass_field   = _ask("Password field",  "password")
    username       = _ask("Username",        "admin")
    password       = _ask("Password",        "admin")
    p.fail_str     = _ask("Failure string",  "Invalid")
    p.success_str  = _ask("Success string (Enter=skip)", "")
    p.follow_redirects = _ask_bool("Follow redirects?", True)
    p.proxy        = _ask("Proxy (Enter=skip)", "")

    _info("Sending request…")
    r = _attempt(p, username, password, None)

    print()
    print(SEP)
    _hit("URL",         p.url[:58])
    _hit("Pair",        f"{color(username, C.YELLOW)}:{color(password, C.WHITE)}")
    _hit("HTTP Code",   r.status_code,
         C.GREEN if 200 <= r.status_code < 300 else C.RED)
    _hit("Body length", f"{r.body_len} bytes")
    _hit("Final URL",   r.final_url[:55] if r.final_url else "(none)", C.DIM)
    _hit("Elapsed",     f"{r.elapsed_ms:.0f}ms")
    _hit("Result",
         color("VALID ✔", C.GREEN + C.BOLD) if r.success
         else color("INVALID ✘", C.RED))
    if r.detail:
        _hit("Error", r.detail, C.DIM)
    print(SEP)
    pause()


def action_analyse():
    show_banner()
    print(color("  ┌─ LOGIN PAGE ANALYSER", C.YELLOW + C.BOLD))
    print()
    _info("Fetches a login page and extracts form fields,")
    _info("action URL, method, hidden fields, and SSL info.")
    print()

    if not HAVE_REQ:
        _err("pip install requests"); pause(); return

    url     = _ask("Login page URL", "http://127.0.0.1/login")
    ok_url, url_msg = _validate_http_url(url)
    if not ok_url:
        _err(url_msg); pause(); return
    proxy   = _ask("Proxy (Enter=skip)", "")
    cookies = _ask("Cookie header (Enter=skip)", "")

    _info(f"Fetching {url}…")

    try:
        session = requests.Session()
        session.headers.update({"User-Agent": DEFAULT_UA})
        session.verify = False
        if proxy:
            session.proxies = {"http": proxy, "https": proxy}
        if cookies:
            for part in cookies.split(";"):
                part = part.strip()
                if "=" in part:
                    k, _, v = part.partition("=")
                    session.cookies.set(k.strip(), v.strip())
        resp = session.get(url, timeout=12, allow_redirects=True)
    except Exception as exc:
        _err(f"Cannot fetch: {exc}"); pause(); return

    print()
    print(SEP)
    _hit("HTTP Code",     resp.status_code,
         C.GREEN if resp.status_code == 200 else C.YELLOW)
    _hit("Final URL",     resp.url[:60], C.DIM)
    _hit("Content-Type",  resp.headers.get("Content-Type", "?")[:50])
    _hit("Body size",     f"{len(resp.text)} bytes")
    _hit("Server",        resp.headers.get("Server", "?"))

    # Cookies set by server
    if resp.cookies:
        print()
        print(color("  ┌─ SET-COOKIE", C.YELLOW + C.BOLD))
        for c in resp.cookies:
            _hit(c.name, (c.value or "")[:40], C.CYAN)

    # SSL info
    parsed = urlparse(resp.url)
    if parsed.scheme == "https" and parsed.hostname:
        try:
            ctx  = ssl.create_default_context()
            raw  = socket.create_connection(
                (parsed.hostname, parsed.port or 443), timeout=4)
            conn = ctx.wrap_socket(raw, server_hostname=parsed.hostname)
            cert = conn.getpeercert()
            conn.close()
            subj = dict(x[0] for x in cert.get("subject", ()))
            exp  = cert.get("notAfter", "?")
            _hit("SSL Subject", subj.get("commonName", "?"), C.CYAN)
            _hit("SSL Expires", exp, C.DIM)
        except Exception as exc:
            _warn(f"SSL probe failed: {exc}")

    print()

    suggested = None
    if HAVE_BS4:
        soup  = BeautifulSoup(resp.text, "html.parser")
        forms = soup.find_all("form")
        print(color(f"  ┌─ FORMS FOUND ({len(forms)})", C.YELLOW + C.BOLD))

        for i, form in enumerate(forms, 1):
            action = form.get("action", "(none)")
            method = form.get("method", "GET").upper()
            enc    = form.get("enctype", "application/x-www-form-urlencoded")
            if action and action != "(none)" and not str(action).startswith(
                    ("http://", "https://", "javascript:")):
                action = urljoin(resp.url, action)
            print()
            print(f"  {color(f'Form #{i}', C.CYAN + C.BOLD)}")
            _hit("Action",  action[:60])
            _hit("Method",  method,  C.YELLOW)
            _hit("Enctype", enc[:50], C.DIM)

            inputs  = form.find_all("input")
            selects = form.find_all("select")
            print()
            print(color("  ┌─ INPUT FIELDS", C.YELLOW + C.BOLD))

            user_guess = pass_guess = csrf_guess = ""
            extra: Dict[str, str] = {}
            for inp in inputs:
                name  = inp.get("name", "?")
                itype = (inp.get("type") or "text").lower()
                val   = (inp.get("value") or "")[:32]
                col   = (C.RED    if itype == "hidden"   else
                         C.CYAN   if itype == "password" else
                         C.GREEN  if itype in ("submit", "button") else
                         C.WHITE)
                marker = color("  ← CSRF candidate", C.MAGENTA) if (
                    itype == "hidden" and len(val) > 8) else ""
                print(f"    {color(itype, C.DIM):<16}"
                      f"  {color(name, col)}"
                      + (color(f"  = {val}", C.DIM) if val else "")
                      + marker)
                lname = (name or "").lower()
                if itype == "password" and not pass_guess:
                    pass_guess = name
                elif itype in ("text", "email", "tel") and not user_guess:
                    if any(k in lname for k in ("user", "login", "email", "account", "id")):
                        user_guess = name
                    else:
                        user_guess = user_guess or name
                elif itype == "hidden" and name and name != "?":
                    extra[name] = inp.get("value") or ""
                    if len(val) > 8 and any(k in lname for k in ("csrf", "token", "_token", "nonce")):
                        csrf_guess = name

            if i == 1:
                body = ("json" if "json" in enc.lower() else
                        "multipart" if "multipart" in enc.lower() else "form")
                suggested = ScanProfile(
                    name="from_analyser",
                    url=action if action and action != "(none)" else resp.url,
                    method=method if method in ("GET", "POST") else "POST",
                    body_type=body,
                    user_field=user_guess or "username",
                    pass_field=pass_guess or "password",
                    extra_fields=extra,
                    csrf_field=csrf_guess,
                    csrf_page=url,
                )

            for sel in selects:
                name = sel.get("name", "?")
                opts = [o.get("value","?") for o in sel.find_all("option")][:5]
                print(f"    {color('select', C.DIM):<16}"
                      f"  {color(name, C.WHITE)}"
                      f"  {color(str(opts), C.DIM)}")

    else:
        # Regex fallback
        fields  = re.findall(
            r'<input[^>]+name=["\']([^"\']+)["\']',
            resp.text, re.I)
        actions = re.findall(
            r'<form[^>]+action=["\']([^"\']+)["\']',
            resp.text, re.I)
        methods = re.findall(
            r'<form[^>]+method=["\']([^"\']+)["\']',
            resp.text, re.I)
        print(color("  ┌─ FORM (regex)", C.YELLOW + C.BOLD))
        for a in actions: _hit("Action", a[:60])
        for m in methods: _hit("Method", m.upper(), C.YELLOW)
        print()
        _info(f"Input fields found: {color(str(len(fields)), C.WHITE)}")
        for f in fields:
            print(f"    {color(f, C.CYAN)}")
        _warn("Install beautifulsoup4 for full analysis: pip install beautifulsoup4")

    # Security headers check
    print()
    print(color("  ┌─ SECURITY HEADERS", C.YELLOW + C.BOLD))
    sec_headers = [
        "X-Frame-Options", "X-Content-Type-Options",
        "Content-Security-Policy", "Strict-Transport-Security",
        "X-XSS-Protection", "Referrer-Policy",
        "Permissions-Policy", "Cross-Origin-Opener-Policy",
    ]
    for h in sec_headers:
        val = resp.headers.get(h)
        col = C.GREEN if val else C.RED
        _hit(h, val or "MISSING", col)

    print()
    print(SEP)

    if suggested is not None:
        if _ask_bool("Save analyser result as a scan profile?", False):
            pname = _ask("Profile name", "from_analyser")
            suggested.name = pname
            PROFILES_DIR.mkdir(exist_ok=True)
            ppath = PROFILES_DIR / f"{pname}.json"
            suggested.save(ppath)
            _ok(f"Profile saved → {ppath}")
            if _ask_bool("Start brute-force with this profile now?", False):
                try:
                    session.close()
                except Exception:
                    pass
                action_brute(suggested)
                return

    try:
        session.close()
    except Exception:
        pass
    pause()
