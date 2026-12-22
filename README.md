<h1 align="center">🦉 OBreak</h1>

<p align="center"><b>HTTP Form Credential Tester</b><br/>
GET/POST/JSON · success &amp; failure detection · response-length deviation · CSRF refresh · reports</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OAttack"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3"/>
  <img src="https://img.shields.io/badge/Deps-requests%20%2B%20cryptography-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps requests + cryptography"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBreak/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Test only login forms you own or are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBreak is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBreak tests HTTP login forms with a supplied credential set. It submits via
GET / POST / JSON, decides success vs failure using configurable markers plus
response-length deviation and redirect tracking, refreshes CSRF tokens between
attempts, rotates user-agents, watches for WAF / lockout responses, retries with
backoff, and writes HTML / JSON / TXT reports.

---

## 💭 Why I built this

Generic brute-forcers are bad at the one thing that matters on a real login
form: deciding whether an attempt actually succeeded. "Login failed" text,
redirects, subtle response-length changes and rotating CSRF tokens all trip them
up and produce false positives. I wanted a focused form tester that samples a
baseline, refreshes the CSRF token each attempt, and judges success on several
signals at once — so a reported hit is a real hit — with profiles I can save and
a report I can hand over. That is OBreak.

---

## ✨ Features

- **GET / POST / JSON** form submission; cookie injection, proxy support
- **Success/failure detection** — markers + **response-length deviation** +
  redirect tracking, with a baseline sampler
- **CSRF token refresh** between attempts; **user-agent rotation**
- **Retry + backoff**, live stats with **ETA**, WAF / lockout watch
- **Form auto-analyser** (uses BeautifulSoup when available)
- Save/load **scan profiles**; HTML / JSON / TXT reports
- Interactive menu (brute, quick test, page analyser, profile manager)

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ — requires `requests` and `cryptography`

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBreak` from the
[v1.0 release](https://github.com/owlsecx/OBreak/releases/tag/v1.0):

```bash
chmod +x OBreak
./OBreak
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBreak.git
cd OBreak
pip install requests cryptography
python3 -m obreak --help
```

---

## 🚀 Usage

```bash
OBreak        # interactive menu: brute force, quick test, page analyser, profiles
```

Run `python3 -m obreak` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
obreak/
obreak/__init__.py
obreak/__main__.py
obreak/app.py
obreak/baseline.py
obreak/csrf.py
obreak/detection_engine.py
obreak/disclaimer.py
obreak/entry.py
obreak/live_stats.py
obreak/main_menu.py
obreak/profiles.py
obreak/profiles_mgr.py
obreak/reporting.py
obreak/result.py
obreak/session.py
obreak/wordlist.py
obreak/worker.py
```

---

## 🔍 Transparency

OBreak is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBreak/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

## Local storage privacy

Newly saved profiles use an authenticated encrypted JSON envelope (Fernet).
Install `cryptography` when running directly from source. Existing plaintext
files remain readable and convert on their next save. Older releases cannot
read the encrypted files. Keep a separate secure backup of
`~/.local/share/owlsec-private/obreak.key` before moving data or reinstalling.
Losing this key prevents recovery. The key is local to your Linux account.
Anyone with access to both the key and the file can read the contents.
Filenames, older copies and separate exports are outside this protection.
