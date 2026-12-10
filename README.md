# DecoyGuard

**Catch infostealers with bait.** DecoyGuard plants fake browser passwords, session cookies, crypto wallets, cloud keys and Discord tokens where stealer malware looks for them. The moment a process touches one, you get an alert that says *which process*, *how bad it looks* and, if you opt in, DecoyGuard suspends or kills it.

*Türkçe: [README.tr.md](README.tr.md)*

```
 real user data  ──────────────────────────────  never touched

 decoy "Login Data" (valid Chrome schema, undecryptable blobs)
 decoy "Cookies", wallet.dat, passwords.txt, .aws/credentials.bak, ...
          │  a stealer opens one
          ▼
 monitor ─► attribute process ─► score behaviour ─► evidence log ─► alert ─► (suspend | kill)
 (audit/poll) (exe, parent, sig,     (what/how/who/       (hash-chained)  (console,
               sha256, cmdline)       how much, how fast)                  webhook)
```

Nothing legitimate has a reason to open a "Profile 98" password database or `seed-phrase-backup.txt`, so signal is high and false positives are rare. Detection does not depend on malware signatures: new, packed or custom stealers trip the wire exactly like known ones.

## What makes it different

| Feature | What it does |
|---|---|
| **Behavioural scoring, not single-hit alarms** | One touched decoy is a signal; a *pattern* is a verdict. Score combines decoy category, access type, signature status, location (Temp/AppData/Downloads), scripting binaries and **correlation** (same process hitting browser + wallet + tokens, sweeping 3+ decoys in 5 s). |
| **Canary provenance + leak hunting** | Every decoy embeds a unique canary id (HMAC of a per-install secret). `decoyguard grep <dump>` finds it in stealer logs, pastes or C2 captures - plain, UTF-16 or base64 (all 3 alignments) - and also recognises byte-identical copies of decoy files. Tells you *which* decoy and *which generation* leaked. |
| **Realistic bait** | Chrome/Edge/Brave `Login Data` + `Cookies` and Firefox `logins.json`/`key4.db`/`cookies.sqlite` use the real schemas, so stealer parsers open them happily. Browser decoys live in a fake `Profile 98` next to a *really installed* browser; the browser itself never sees them. Decoys are back-dated so any later read stands out. |
| **Tamper-evident evidence log** | JSONL where each record embeds the hash of the previous one. `decoyguard verify-log` pinpoints edited, deleted or reordered records. The head hash is included in webhook alerts to anchor it off-box. |
| **Rotation** | `decoyguard rotate` regenerates every decoy with new content and canaries so stealers can't fingerprint static bait. Retired canaries stay greppable. |
| **Ransomware tripwire for free** | Modification, deletion and rename of decoys score higher than reads. |
| **Self-protection** | In audit mode it re-checks every 2 min that File System auditing is still enabled and SACLs are still on the decoys, and raises a `tamper` alert if someone turned them off. |
| **Safe by construction** | Never overwrites an existing file, removes exactly what it created, no kernel driver, no dependencies (Python standard library only). Active response never touches system binaries, trusted-publisher binaries, itself or its parent, and re-verifies the PID→exe mapping right before acting. |

## Quick start

Requires Python ≥ 3.9. No third-party packages.

```powershell
pip install .                      # or:  $env:PYTHONPATH="src"; py -m decoyguard ...
decoyguard demo                    # 20-second self-contained demo in a throw-away sandbox

decoyguard plant                   # create decoys (skips anything that already exists)
decoyguard status
```

Process attribution on Windows (recommended) - **elevated** PowerShell:

```powershell
decoyguard arm                     # enable File System auditing + SACLs on the decoys
decoyguard watch                   # alert only (default)
decoyguard watch --respond suspend # freeze offenders for forensics  (resume: decoyguard resume <pid>)
decoyguard watch --respond kill    # terminate offender + children
decoyguard watch --webhook https://hooks.slack.com/services/...   # Slack/Discord/generic JSON
```

Other commands: `rotate`, `unplant`, `grep PATH...`, `verify-log`, `allow PATTERN`, `config`, `doctor`.
State lives in `%LOCALAPPDATA%\DecoyGuard` (or `~/.local/share/decoyguard`; override with `DECOYGUARD_HOME`).

## Backends

| | `audit` (Windows, admin) | `poll` (any OS, no privileges) |
|---|---|---|
| Read detection | Reliable - kernel audit event 4663 via SACL | Best effort - relies on last-access-time updates |
| Modify / delete | Yes | Yes |
| Which process? | **Yes** (pid, exe, user) | No |
| Active response | Yes | No (nothing to act on) |
| Noise from AV / indexer | Attributed → allow-list or scored down | Appears as unattributed reads |

`auto` (default) picks `audit` when running elevated on an armed install, else `poll`.
`decoyguard doctor` shows what your machine supports.

## Scoring

| Signal | Points |
|---|---|
| Decoy category: wallet 45, browser 40, cloud keys 35, messaging 35, document 25 | + |
| Decoy modified / deleted | +10 / +15 |
| Unsigned / invalid signature | +20 |
| Runs from AppData, Temp, Downloads, Public, ProgramData | +15 |
| Scripting / LOLBin (powershell, wscript, mshta, python, ...) | +10 |
| Validly signed by trusted publisher | −20 |
| Same process, N decoy categories within 60 s | +15 per extra category (max 45) |
| ≥3 distinct decoys within 5 s | +25 |
| Allow-listed exe path (Defender, Search indexer by default) | ignored |

`≥30` → *suspicious* (alert), `≥60` → *malicious* (alert + response if enabled). Thresholds live in `config.json`. Allow-listing is by **full path**, so malware named `MsMpEng.exe` in `%TEMP%` gains nothing.

## Decoy catalogue

Chromium (Chrome, Edge, Brave) logins + cookies · Firefox logins/key4/cookies · `Documents\Crypto\wallet.dat`, `seed-phrase-backup.txt`, `Backup\passwords.kdbx` · `Desktop\passwords.txt`, `Documents\Accounts\bank-logins.txt` · `.aws\credentials.bak`, `.git-credentials.bak`, `.ssh\id_rsa_backup` · Discord `discorddevelopment` leveldb token store.

All content is fake: reserved fictional domains (`contoso.com`, `example.com`), AWS-shaped keys that are not valid anywhere, recovery phrases that are not real wallets, "encrypted" blobs that no key opens. Add your own in `src/decoyguard/decoys.py` (one `DecoySpec` each).

## Status and honest limits

* Verified: decoy generation, safe planting/removal, scoring, evidence chain, leak hunting, poll backend (incl. real atime-based read detection), attribution + kill path, and 4663 parsing. Unit tests run in CI on Windows and Linux.
* **Verified live on Windows 11 (elevated):** `arm` (audit policy + SACLs on all decoys), the Security-log read loop and process attribution. Reading three decoys from a PowerShell session produced a `suspicious` -> `malicious` escalation (score 35 -> 40 -> 75) with the exact pid, exe, signature, command line and parent process, via the `audit` backend. Only alert mode was exercised live; `--respond suspend|kill` was tested in the sandbox demo, not yet against a live audit event.
* A stealer that never opens the decoy (fileless, targets only live browser memory, or recognises these paths) is not caught by file bait; DecoyGuard complements, not replaces, EDR/AV.
* Decoy blobs are not decryptable, so a stealer that validates DPAPI/AES-GCM decryption will discard the entries *after* reading them - detection still fires, but the stolen data will look empty rather than juicy.
* Truncating the *tail* of the evidence log cannot be detected locally; use the webhook as an off-box anchor.
* Linux/macOS: only the `poll` backend today. inotify/fanotify and Endpoint Security backends are the natural next steps - PRs welcome.

## Development

```powershell
$env:PYTHONPATH="src"; py -m unittest discover -s tests -v
```

## Responsible use

DecoyGuard is a defensive tool for machines you own or administer. It plants files only in the current user's profile, does not collect or transmit data (the optional webhook sends alert metadata to the URL *you* configure), and never acts on a process unless you enabled `--respond`.

MIT licensed.
