from __future__ import annotations

import os
import re
import socket
import threading
from pathlib import Path
from urllib.parse import urlparse

from . import __version__

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    HAVE_REQ = True
except ImportError:
    HAVE_REQ = False


try:
    from bs4 import BeautifulSoup
    HAVE_BS4 = True
except ImportError:
    HAVE_BS4 = False


try:
    import tkinter as _tk
    from tkinter import filedialog as _fldlg
    _TK_OK = True
except ImportError:
    _TK_OK = False


def _ask_open_file(title: str = "Select file",
                   filetypes: list | None = None) -> str:
    """Native open-file dialog. Falls back to terminal input."""
    if _TK_OK:
        try:
            root = _tk.Tk(); root.withdraw()
            root.attributes("-topmost", True)
            path = _fldlg.askopenfilename(
                title=title,
                filetypes=(filetypes or []) + [("All files", "*.*")],
            )
            root.destroy()
            if path:
                return path
        except Exception:
            pass
    return ""


def _ask_save_file(title: str, defaultextension: str,
                   filetypes: list, default_name: str) -> str:
    """Native save-as dialog. Falls back to terminal input."""
    if _TK_OK:
        try:
            root = _tk.Tk(); root.withdraw()
            root.attributes("-topmost", True)
            path = _fldlg.asksaveasfilename(
                title=title,
                defaultextension=defaultextension,
                initialfile=default_name,
                filetypes=filetypes + [("All files", "*.*")],
            )
            root.destroy()
            if path:
                return path
        except Exception:
            pass
    return ""


def _ask_directory(title: str = "Select directory") -> str:
    """Native directory chooser. Falls back to terminal input."""
    if _TK_OK:
        try:
            root = _tk.Tk(); root.withdraw()
            root.attributes("-topmost", True)
            path = _fldlg.askdirectory(title=title)
            root.destroy()
            if path:
                return path
        except Exception:
            pass
    return ""


TOOL         = "OBreak"


DEV          = "khaled.s.haddad"


SITE         = "owlsec.org"


REPORT_DIR   = Path("obreak_reports")


PROFILES_DIR = Path("obreak_profiles")


DEFAULT_UA  = ("Mozilla/5.0 (X11; Linux x86_64) "
               "AppleWebKit/537.36 (KHTML, like Gecko) "
               "Chrome/124.0.0.0 Safari/537.36")


UA_POOL = [
    DEFAULT_UA,
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
     "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 "
     "(KHTML, like Gecko) Version/17.4 Safari/605.1.15"),
    ("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) "
     "Gecko/20100101 Firefox/125.0"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) "
     "Gecko/20100101 Firefox/125.0"),
]


MAX_WORKERS = 20


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    BG_DARK = "\033[40m"


_ANSI = re.compile(r'\033\[[0-9;]*m')


def color(text, clr): return clr + str(text) + C.RESET


def strip_ansi(s):    return _ANSI.sub('', s)


def clear():          os.system("cls" if os.name == "nt" else "clear")


def pause():
    try:
        input(color("\n  [↩] Press Enter to continue…", C.YELLOW))
    except (EOFError, KeyboardInterrupt):
        pass


SEP  = color("─" * 64, C.CYAN)


SEP2 = color("═" * 64, C.CYAN)


def _ok(msg):    print(f"  {color('[✔]', C.GREEN)}   {msg}")


def _warn(msg):  print(f"  {color('[!]', C.ORANGE)}   {color(msg, C.YELLOW)}")


def _err(msg):   print(f"  {color('[✘]', C.RED)}   {color(msg, C.RED)}")


def _info(msg):  print(f"  {color('[*]', C.CYAN)}   {color(msg, C.DIM + C.WHITE)}")


def _hit(label, value, col=C.WHITE, width=24):
    pad = width - len(str(label))
    print(color(f"  {label}:" + " " * max(pad, 1), C.DIM) + color(str(value), col))


def _ask(prompt: str, default: str = "") -> str:
    hint = color(f" [{default}]", C.DIM) if default else ""
    try:
        raw = input(color("  [»] ", C.YELLOW) +
                    color(prompt, C.WHITE) + hint +
                    color(": ", C.DIM)).strip()
    except (EOFError, KeyboardInterrupt):
        return default
    return raw if raw else default


def _ask_int(prompt: str, default: int,
             lo: int = 1, hi: int = 999_999) -> int:
    raw = _ask(prompt, str(default))
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default


def _ask_float(prompt: str, default: float,
               lo: float = 0.0, hi: float = 60.0) -> float:
    raw = _ask(prompt, str(default))
    try:
        return max(lo, min(hi, float(raw)))
    except ValueError:
        return default


def _ask_bool(prompt: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(color("  [»] ", C.YELLOW) +
                    color(f"{prompt} [{d}]: ", C.WHITE)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return default
    return (default if not raw else raw in ("y", "yes", "1"))


def _validate_http_url(url: str):
    """Return (ok, message). Requires http(s) scheme and a hostname."""
    if not url or not str(url).strip():
        return False, "URL is empty."
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        return False, "URL must start with http:// or https://"
    if not parsed.hostname:
        return False, "URL has no hostname."
    return True, ""


def _resolve_host(hostname: str, timeout: float = 3.0) -> bool:
    """DNS resolve with a real timeout (socket.getaddrinfo has none)."""
    if not hostname:
        return False
    result = []

    def _worker():
        try:
            socket.getaddrinfo(hostname, None)
            result.append(True)
        except Exception:
            result.append(False)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout=timeout)
    return bool(result) and result[0]


def show_banner():
    clear()
    print(color(r"""
 ██████╗ ██████╗ ██████╗ ███████╗ █████╗ ██╗  ██╗
██╔═══██╗██╔══██╗██╔══██╗██╔════╝██╔══██╗██║ ██╔╝
██║   ██║██████╔╝██████╔╝█████╗  ███████║█████╔╝
██║   ██║██╔══██╗██╔══██╗██╔══╝  ██╔══██║██╔═██╗
╚██████╔╝██████╔╝██║  ██║███████╗██║  ██║██║  ██╗
 ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝
""", C.CYAN))
    print(color(f"  OBreak", C.MAGENTA) +
          color(f"  ─  HTTP Form Credential Tester  v{__version__}", C.WHITE))
    print(color(f"  {DEV}", C.CYAN) + color(f"  ·  {SITE}", C.DIM))
    print(SEP)


def show_help():
    show_banner()
    W = 62
    def line(content="", lpad=4):
        raw = strip_ansi(content)
        pad = W - lpad - len(raw)
        return color("║", C.CYAN) + " " * lpad + content + " " * max(pad, 0) + color("║", C.CYAN)

    print()
    print(color("╔" + "═" * W + "╗", C.CYAN))
    print(line(color(f"OBreak v{__version__} — HTTP Form Credential Tester", C.BOLD + C.WHITE), 2))
    print(color("╠" + "═" * W + "╣", C.CYAN))
    sections = [
        ("MODULES", [
            color("[1]", C.GREEN)   + " Brute Force   — wordlist × form testing",
            color("[2]", C.CYAN)    + " Quick Test    — single credential pair check",
            color("[3]", C.YELLOW)  + " Page Analyser — extract form fields & tokens",
            color("[P]", C.MAGENTA) + " Profiles      — save / load scan profiles",
        ]),
        ("CREDENTIAL MODES", [
            "[1]  Single username + password wordlist",
            "[2]  Username list × password list (cartesian)",
            "[3]  Credential pairs file  (user:pass per line)",
        ]),
        ("DETECTION METHODS  (combine for accuracy)", [
            color("Failure string  ", C.YELLOW) + "absent in response body → SUCCESS",
            color("Success string  ", C.GREEN)  + "present in response body → SUCCESS",
            color("HTTP code       ", C.CYAN)   + "match 302/200 etc. → SUCCESS",
            color("Resp-length dev ", C.MAGENTA)+ "response size differs → SUCCESS",
            color("Redirect URL    ", C.ORANGE) + "redirected to dashboard URL → SUCCESS",
            color("Logic mode      ", C.WHITE)  + "OR (any) or AND (all positives)",
        ]),
        ("BODY TYPES", [
            "[1]  form-urlencoded  (standard HTML forms)",
            "[2]  JSON             (REST/API login endpoints)",
            "[3]  multipart/form-data",
        ]),
        ("EXTRA FEATURES", [
            "Proxy support     — HTTP / SOCKS5 (needs PySocks)",
            "Cookie injection  — session/CSRF pre-seeding",
            "CSRF auto-refresh — re-fetch token periodically",
            "UA rotation       — rotate browser User-Agents",
            "Delay jitter      — randomise request timing",
            "WAF / lockout     — 429/403 watch + auto-abort",
            "Retry + backoff   — transient error recovery",
            "Profile save/load — reuse scan configs",
            "ETA display       — estimated time remaining",
            "Stop on N finds   — configurable hit threshold",
            "Pairs export      — dump finds as user:pass",
        ]),
        ("REPORTS  →  obreak_reports/", [
            "TXT · JSON · HTML  (auto-generated on find)",
        ]),
        ("REQUIREMENTS", [
            "pip install requests",
            "pip install beautifulsoup4  (page analyser)",
            "pip install PySocks         (SOCKS5 proxies)",
        ]),
    ]
    for title, lines in sections:
        print(line(color("┌─ " + title, C.YELLOW + C.BOLD), 2))
        for l in lines:
            raw = strip_ansi(l)
            pad = W - 6 - len(raw)
            print(color("║", C.CYAN) + "  │  " + l + " " * max(pad, 0) + color("║", C.CYAN))
        print(line())
    print(color("╚" + "═" * W + "╝", C.CYAN))
    print()
    pause()


def set_no_color(flag: bool = True) -> None:
    global _NO_COLOR
    _NO_COLOR = flag
