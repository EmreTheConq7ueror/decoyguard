"""Decoy generators and the catalogue of where stealers look.

Everything generated here is FAKE. Browser databases follow the real Chrome /
Firefox schemas so stealer parsers happily open them, but the "encrypted"
values are random bytes that no key can decrypt. Credentials use reserved
fictional domains (contoso.com, example.com) and keys that are not valid anywhere.
"""
from __future__ import annotations

import base64
import json
import os
import random
import sqlite3
import tempfile
import time
import uuid
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional

_rng = random.SystemRandom()

FIRST = ["james", "olivia", "noah", "emma", "liam", "ava", "lucas", "mia", "ethan", "zoe"]
LAST = ["harper", "carter", "bennett", "foster", "reed", "morgan", "hayes", "brooks"]
DOMAINS = ["contoso.com", "fabrikam.com", "example.com"]
PW_WORDS = ["Sunflower", "Dragon", "Winter", "Falcon", "Maple", "Harbor", "Summer", "Tiger", "Rocket"]
SITES = [
    ("https://www.paypal.com/signin", "email", "password"),
    ("https://accounts.google.com/signin/v2/identifier", "identifier", "Passwd"),
    ("https://github.com/session", "login", "password"),
    ("https://www.amazon.com/ap/signin", "email", "password"),
    ("https://login.live.com/", "loginfmt", "passwd"),
    ("https://www.binance.com/en/login", "email", "password"),
    ("https://discord.com/login", "email", "password"),
    ("https://store.steampowered.com/login/", "username", "password"),
    ("https://www.coinbase.com/signin", "email", "password"),
    ("https://www.facebook.com/login", "email", "pass"),
]
COOKIE_HOSTS = [
    (".google.com", "SID"), (".google.com", "__Secure-1PSID"), (".github.com", "user_session"),
    (".discord.com", "__dcfduid"), (".live.com", "ESTSAUTHPERSISTENT"), (".facebook.com", "xs"),
    (".paypal.com", "LANG"), (".binance.com", "p20t"),
]
# Plain real-looking words (subset of the BIP-39 list). A random pick is not a real wallet.
SEED_WORDS = (
    "abandon ability able about above absent absorb abstract absurd abuse access accident account "
    "accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict "
    "address adjust admit adult advance advice aerobic affair afford afraid again age agent agree "
    "ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha "
    "already also alter always amateur amazing among amount amused analyst anchor ancient anger angle"
).split()


class Ctx:
    """Per-decoy generation context (holds the canary id)."""

    def __init__(self, canary: str):
        self.canary = canary

    def user(self) -> str:
        return f"{_rng.choice(FIRST)}.{_rng.choice(LAST)}+{self.canary}@{_rng.choice(DOMAINS)}"

    def password(self) -> str:
        return f"{_rng.choice(PW_WORDS)}{_rng.randint(10, 99)}!{self.canary}"

    def blob(self, n: int = 24) -> bytes:
        """Looks like Chrome's AES-GCM 'v10' value, decryptable by nothing."""
        return b"v10" + os.urandom(12) + os.urandom(n) + os.urandom(16)


def _rand_chars(alphabet: str, n: int) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(n))


def _embed(text: str, canary: str) -> str:
    pos = _rng.randint(2, max(2, len(text) - len(canary) - 2))
    return text[:pos] + canary + text[pos + len(canary):]


def _sqlite_bytes(build: Callable[[sqlite3.Connection], None]) -> bytes:
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        with closing(sqlite3.connect(tmp)) as con:
            build(con)
            con.commit()
        return Path(tmp).read_bytes()
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _chrome_ts(unix: float) -> int:
    return int((unix + 11644473600) * 1_000_000)


# --------------------------------------------------------------------- browsers
_CHROME_LOGINS = (
    "CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, "
    "username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR, "
    "signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, "
    "scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, form_data BLOB, display_name VARCHAR, "
    "icon_url VARCHAR, federation_url VARCHAR, skip_zero_click INTEGER, generation_upload_status INTEGER, "
    "possible_username_pairs BLOB, id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0, "
    "moving_blocked_for BLOB, date_password_modified INTEGER NOT NULL DEFAULT 0, "
    "UNIQUE (origin_url, username_element, username_value, password_element, signon_realm))"
)


def chrome_login_data(ctx: Ctx) -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute(_CHROME_LOGINS)
        con.execute("CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)")
        con.execute("INSERT INTO meta VALUES('version','40'),('last_compatible_version','40')")
        user = ctx.user()
        for origin, uel, pel in _rng.sample(SITES, 7):
            t = _chrome_ts(time.time() - _rng.randint(86400, 86400 * 700))
            realm = origin.split("/", 3)[0] + "//" + origin.split("/", 3)[2] + "/"
            con.execute(
                "INSERT INTO logins (origin_url, action_url, username_element, username_value, password_element,"
                " password_value, signon_realm, date_created, blacklisted_by_user, scheme, password_type,"
                " times_used, date_last_used, date_password_modified) VALUES (?,?,?,?,?,?,?,?,0,0,0,?,?,?)",
                (origin, origin, uel, user, pel, ctx.blob(), realm, t, _rng.randint(1, 40), t, t),
            )
    return _sqlite_bytes(build)


def chrome_cookies(ctx: Ctx) -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute(
            "CREATE TABLE cookies (creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL,"
            " name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL,"
            " expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL,"
            " last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL,"
            " priority INTEGER NOT NULL, samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL,"
            " source_port INTEGER NOT NULL, last_update_utc INTEGER NOT NULL, source_type INTEGER NOT NULL,"
            " has_cross_site_ancestor INTEGER NOT NULL)"
        )
        con.execute("CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)")
        con.execute("INSERT INTO meta VALUES('version','21'),('last_compatible_version','21')")
        now = time.time()
        for host, name in COOKIE_HOSTS:
            created = _chrome_ts(now - _rng.randint(86400, 86400 * 300))
            con.execute(
                "INSERT INTO cookies VALUES (?,?,?,?,?,?,?,?,1,1,?,1,1,1,-1,2,443,?,0,0)",
                (created, host, "", name, "", ctx.blob(48), "/", _chrome_ts(now + 86400 * 300), created, created),
            )
    return _sqlite_bytes(build)


def firefox_logins_json(ctx: Ctx) -> bytes:
    def enc() -> str:
        raw = (b"\x30\x3a\x04\x10" + os.urandom(16) + b"\x30\x14\x06\x08\x2a\x86\x48\x86\xf7\x0d\x03\x07\x04\x08"
               + os.urandom(8) + b"\x04\x10" + os.urandom(16))
        return base64.b64encode(raw).decode()

    logins = []
    for i, (origin, uel, pel) in enumerate(_rng.sample(SITES, 5), start=1):
        host = origin.split("/", 3)[0] + "//" + origin.split("/", 3)[2]
        ms = int((time.time() - _rng.randint(86400, 86400 * 500)) * 1000)
        logins.append({
            "id": i, "hostname": host, "httpRealm": None, "formSubmitURL": host,
            "usernameField": uel, "passwordField": pel,
            "encryptedUsername": enc(), "encryptedPassword": enc(),
            "guid": "{" + str(uuid.uuid4()) + "}", "encType": 1,
            "timeCreated": ms, "timeLastUsed": ms, "timePasswordChanged": ms, "timesUsed": _rng.randint(1, 30),
            # Real Firefox stores usernames encrypted; this plaintext hint makes provenance greppable.
            "_hint": ctx.user(),
        })
    doc = {"nextId": len(logins) + 1, "logins": logins, "potentiallyVulnerablePasswordIDs": [],
           "dismissedBreachAlertsByLoginGUID": {}, "version": 3}
    return json.dumps(doc, indent=None).encode()


def firefox_key4(ctx: Ctx) -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute("CREATE TABLE metaData (id PRIMARY KEY UNIQUE ON CONFLICT REPLACE, item1, item2)")
        con.execute("CREATE TABLE nssPublic (a11, a102)")
        con.execute("CREATE TABLE nssPrivate (a11, a102)")
        con.execute("INSERT INTO metaData VALUES ('password', ?, ?)", (os.urandom(20), os.urandom(16)))
        con.execute("INSERT INTO nssPrivate VALUES (?, ?)", (os.urandom(160), os.urandom(16)))
    return _sqlite_bytes(build)


def firefox_cookies(ctx: Ctx) -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute(
            "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT,"
            " value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER,"
            " isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0,"
            " rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0,"
            " CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes))"
        )
        now = int(time.time() * 1_000_000)
        for host, name in COOKIE_HOSTS:
            val = f"{_rand_chars('abcdefghijklmnopqrstuvwxyz0123456789', 18)}.{ctx.canary}"
            con.execute(
                "INSERT INTO moz_cookies (name, value, host, path, expiry, lastAccessed, creationTime, isSecure, isHttpOnly)"
                " VALUES (?,?,?,?,?,?,?,1,1)",
                (name, val, host, "/", int(time.time()) + 86400 * 200, now, now - _rng.randint(10**12, 10**13)),
            )
    return _sqlite_bytes(build)


# ----------------------------------------------------------------- wallets/docs
def wallet_dat(ctx: Ctx) -> bytes:
    # Berkeley DB btree magic (0x00053162) at offset 12, like Bitcoin Core wallet.dat
    return b"\x00" * 12 + b"\x62\x31\x05\x00" + os.urandom(4096 - 16)


def keepass_kdbx(ctx: Ctx) -> bytes:
    return bytes.fromhex("03d9a29a67fb4bb50100040000") + os.urandom(6144)


def seed_phrase_txt(ctx: Ctx) -> bytes:
    words = " ".join(_rng.sample(SEED_WORDS, 12))
    return (f"Wallet recovery phrase - DO NOT SHARE (ref {ctx.canary})\n\n{words}\n\n"
            f"Created {time.strftime('%Y-%m-%d', time.gmtime(time.time() - 86400 * 200))}\n").encode()


def passwords_txt(ctx: Ctx) -> bytes:
    lines = ["My passwords (old - update!)", ""]
    for name in ("Gmail", "PayPal", "Steam", "Binance", "Work VPN"):
        lines.append(f"{name}: {ctx.user()}  /  {ctx.password()}")
    return ("\n".join(lines) + "\n").encode()


def bank_logins_txt(ctx: Ctx) -> bytes:
    return (f"Online banking\nuser: {ctx.user()}\npass: {ctx.password()}\n"
            f"security question answer: {_rng.choice(PW_WORDS).lower()}\n").encode()


# ------------------------------------------------------------------ dev / cloud
def aws_credentials(ctx: Ctx) -> bytes:
    def keypair() -> str:
        kid = "AKIA" + ctx.canary.upper() + _rand_chars("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 4)
        secret = _embed(_rand_chars("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+", 40), ctx.canary)
        return f"aws_access_key_id = {kid}\naws_secret_access_key = {secret}\n"
    return ("[default]\n" + keypair() + "\n[prod-admin]\n" + keypair()).encode()


def git_credentials(ctx: Ctx) -> bytes:
    tok = "ghp_" + _embed(_rand_chars("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 36), ctx.canary)
    return f"https://deploy-{ctx.canary[:6]}:{tok}@github.com\n".encode()


def ssh_private_key(ctx: Ctx) -> bytes:
    body = b"openssh-key-v1\x00" + os.urandom(280) + b"decoy-" + ctx.canary.encode() + os.urandom(24)
    b64 = base64.b64encode(body).decode()
    wrapped = "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70))
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{wrapped}\n-----END OPENSSH PRIVATE KEY-----\n".encode()


def discord_leveldb(ctx: Ctx) -> bytes:
    def token() -> str:
        uid = str(_rng.randint(10**17, 10**18 - 1)).encode()
        part1 = base64.urlsafe_b64encode(uid).decode().rstrip("=")
        part2 = _rand_chars("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-", 6)
        part3 = _embed(_rand_chars("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-", 27), ctx.canary)
        return f"{part1}.{part2}.{part3}"
    chunks = [os.urandom(200), b'"token":"' + token().encode() + b'"', os.urandom(120),
              b'\x01\x01_https://discord.com\x00\x01token\x00"' + token().encode() + b'"', os.urandom(300)]
    return b"".join(chunks)


# --------------------------------------------------------------------- catalogue
@dataclass(frozen=True)
class DecoySpec:
    id: str
    category: str            # browser | wallet | cloud | messaging | document
    base: str                # home | appdata | localappdata | documents | desktop
    rel: str                 # path relative to base, '/' separated
    gen: Callable[[Ctx], bytes]
    desc: str
    anchor: Optional[str] = None  # directory (relative to base) that must already exist, else skip


def _chromium(name: str, root: str) -> List[DecoySpec]:
    prof = f"{root}/Profile 98"
    return [
        DecoySpec(f"{name}-logins", "browser", "localappdata", f"{prof}/Login Data", chrome_login_data,
                  f"Decoy {name} saved-password database", anchor=root),
        DecoySpec(f"{name}-cookies", "browser", "localappdata", f"{prof}/Network/Cookies", chrome_cookies,
                  f"Decoy {name} session-cookie database", anchor=root),
    ]


SPECS: List[DecoySpec] = [
    *_chromium("chrome", "Google/Chrome/User Data"),
    *_chromium("edge", "Microsoft/Edge/User Data"),
    *_chromium("brave", "BraveSoftware/Brave-Browser/User Data"),
    DecoySpec("firefox-logins", "browser", "appdata", "Mozilla/Firefox/Profiles/zzdecoy.default-release/logins.json",
              firefox_logins_json, "Decoy Firefox logins.json", anchor="Mozilla/Firefox/Profiles"),
    DecoySpec("firefox-key4", "browser", "appdata", "Mozilla/Firefox/Profiles/zzdecoy.default-release/key4.db",
              firefox_key4, "Decoy Firefox key4.db", anchor="Mozilla/Firefox/Profiles"),
    DecoySpec("firefox-cookies", "browser", "appdata", "Mozilla/Firefox/Profiles/zzdecoy.default-release/cookies.sqlite",
              firefox_cookies, "Decoy Firefox cookies.sqlite", anchor="Mozilla/Firefox/Profiles"),
    DecoySpec("wallet-dat", "wallet", "documents", "Crypto/wallet.dat", wallet_dat, "Decoy Bitcoin-style wallet.dat"),
    DecoySpec("wallet-seed", "wallet", "documents", "Crypto/seed-phrase-backup.txt", seed_phrase_txt,
              "Decoy recovery phrase note"),
    DecoySpec("keepass-vault", "wallet", "documents", "Backup/passwords.kdbx", keepass_kdbx, "Decoy KeePass vault"),
    DecoySpec("desktop-passwords", "document", "desktop", "passwords.txt", passwords_txt, "Decoy plaintext passwords"),
    DecoySpec("bank-logins", "document", "documents", "Accounts/bank-logins.txt", bank_logins_txt, "Decoy bank login note"),
    DecoySpec("aws-credentials", "cloud", "home", ".aws/credentials.bak", aws_credentials, "Decoy AWS credentials backup"),
    DecoySpec("git-credentials", "cloud", "home", ".git-credentials.bak", git_credentials, "Decoy git credential store"),
    DecoySpec("ssh-key", "cloud", "home", ".ssh/id_rsa_backup", ssh_private_key, "Decoy SSH private key"),
    DecoySpec("discord-token", "messaging", "appdata", "discorddevelopment/Local Storage/leveldb/000005.ldb",
              discord_leveldb, "Decoy Discord token store (rarely-installed 'development' channel)"),
]

CATEGORIES = sorted({s.category for s in SPECS})
