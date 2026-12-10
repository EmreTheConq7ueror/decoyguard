import base64
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from decoyguard import canary as canary_mod  # noqa: E402
from decoyguard.config import Config  # noqa: E402
from decoyguard.decoys import SPECS, Ctx  # noqa: E402
from decoyguard.events import AccessEvent  # noqa: E402
from decoyguard.evidence import EvidenceLog  # noqa: E402
from decoyguard.leakhunt import scan  # noqa: E402
from decoyguard.monitors import PollMonitor  # noqa: E402
from decoyguard.planter import Manifest, plant, rotate, sandbox_bases, unplant  # noqa: E402
from decoyguard.procinfo import ProcInfo  # noqa: E402
from decoyguard.response import is_protected  # noqa: E402
from decoyguard.scoring import Scorer, is_allowlisted  # noqa: E402


class Tmp(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.addCleanup(self._td.cleanup)


class DecoyContent(Tmp):
    def test_every_generator_produces_bytes_with_canary_where_expected(self):
        for spec in SPECS:
            data = spec.gen(Ctx("abcdef123456"))
            self.assertIsInstance(data, bytes, spec.id)
            self.assertGreater(len(data), 50, spec.id)

    def test_chrome_databases_are_valid_sqlite_with_real_schema(self):
        for sid, table, cols in (("chrome-logins", "logins", "origin_url, username_value, password_value"),
                                 ("chrome-cookies", "cookies", "host_key, name, encrypted_value")):
            spec = next(s for s in SPECS if s.id == sid)
            p = self.root / f"{sid}.db"
            p.write_bytes(spec.gen(Ctx("abcdef123456")))
            con = sqlite3.connect(p)
            rows = con.execute(f"SELECT {cols} FROM {table}").fetchall()
            con.close()
            self.assertGreaterEqual(len(rows), 5)
        # the password blob looks like Chrome v10 AES-GCM
        con = sqlite3.connect(self.root / "chrome-logins.db")
        blob = con.execute("SELECT password_value FROM logins").fetchone()[0]
        con.close()
        self.assertTrue(blob.startswith(b"v10"))

    def test_canary_embedded_in_plaintext_decoys(self):
        for sid in ("desktop-passwords", "aws-credentials", "git-credentials", "wallet-seed", "bank-logins"):
            spec = next(s for s in SPECS if s.id == sid)
            text = spec.gen(Ctx("0123456789ab")).decode()
            self.assertIn("0123456789ab", text.lower(), sid)

    def test_discord_token_shape_and_canary(self):
        import re
        spec = next(s for s in SPECS if s.id == "discord-token")
        data = spec.gen(Ctx("0123456789ab"))
        self.assertTrue(re.search(rb"[\w-]{20,}\.[\w-]{6}\.[\w-]{27}", data))
        self.assertIn(b"0123456789ab", data)

    def test_aws_key_id_has_canary(self):
        spec = next(s for s in SPECS if s.id == "aws-credentials")
        self.assertIn("AKIA0123456789AB", spec.gen(Ctx("0123456789ab")).decode())


class Planting(Tmp):
    def test_sandbox_plant_unplant_roundtrip_leaves_nothing(self):
        sb = self.root / "pc"
        m = Manifest()
        planted, skipped = plant(m, sandbox_bases(sb), force_anchors=True)
        self.assertEqual(len(planted), len(SPECS))
        for d in planted:
            self.assertTrue(Path(d.path).is_file())
        removed, _ = unplant(m)
        self.assertEqual(removed, len(planted))
        self.assertEqual([p for p in sb.rglob("*") if p.is_file()], [])
        self.assertEqual([p for p in sb.rglob("*") if p.is_dir() and p.name != "home" and p != sb], [])

    def test_never_overwrites_existing_files(self):
        sb = self.root / "pc"
        bases = sandbox_bases(sb)
        victim = bases["home"] / ".aws" / "credentials.bak"
        victim.parent.mkdir(parents=True)
        victim.write_text("REAL DATA")
        m = Manifest()
        _, skipped = plant(m, bases, force_anchors=True)
        self.assertEqual(victim.read_text(), "REAL DATA")
        self.assertIn("aws-credentials", [s for s, _ in skipped])
        unplant(m)
        self.assertEqual(victim.read_text(), "REAL DATA")        # and unplant leaves it alone
        self.assertTrue(victim.parent.exists())                    # folder we did not create is kept

    def test_browser_decoys_skipped_when_browser_not_installed(self):
        m = Manifest()
        planted, skipped = plant(m, sandbox_bases(self.root / "pc"), force_anchors=False)
        self.assertFalse([d for d in planted if d.category == "browser"])
        self.assertTrue([s for s in skipped if s[0] == "chrome-logins"])

    def test_browser_decoys_planted_next_to_installed_browser(self):
        bases = sandbox_bases(self.root / "pc")
        (bases["localappdata"] / "Google" / "Chrome" / "User Data").mkdir(parents=True)
        planted, _ = plant(Manifest(), bases, force_anchors=False)
        ids = {d.id for d in planted}
        self.assertTrue({"chrome-logins", "chrome-cookies"} <= ids)
        self.assertNotIn("edge-logins", ids)

    def test_decoys_are_backdated_so_reads_are_visible(self):
        planted, _ = plant(Manifest(), sandbox_bases(self.root / "pc"), force_anchors=True)
        st = os.stat(planted[0].path)
        self.assertLess(st.st_atime_ns, st.st_mtime_ns)

    def test_rotate_changes_canaries_and_retires_old_ones(self):
        bases = sandbox_bases(self.root / "pc")
        m = Manifest()
        plant(m, bases, force_anchors=True)
        old = {d.id: d.canary for d in m.decoys}
        rotate(m, bases, force_anchors=True)
        self.assertEqual(m.generation, 2)
        for d in m.decoys:
            self.assertNotEqual(old[d.id], d.canary)
        self.assertEqual({r["canary"] for r in m.retired_canaries}, set(old.values()))

    def test_manifest_roundtrip(self):
        m = Manifest()
        plant(m, sandbox_bases(self.root / "pc"), force_anchors=True)
        f = self.root / "m.json"
        m.save(f)
        m2 = Manifest.load(f)
        self.assertEqual([d.canary for d in m.decoys], [d.canary for d in m2.decoys])


class Leaks(Tmp):
    def _manifest(self):
        m = Manifest()
        plant(m, sandbox_bases(self.root / "pc"), force_anchors=True)
        return m

    def test_finds_plain_utf16_and_base64_canaries(self):
        m = self._manifest()
        c = m.decoys[0].canary
        loot = self.root / "loot"
        loot.mkdir()
        (loot / "plain.txt").write_text(f"user=bob token={c} end")
        (loot / "utf16.bin").write_bytes(f"x{c}y".encode("utf-16le"))
        for k in range(3):  # all three base64 alignments
            raw = b"A" * k + f"..{c}..".encode()
            (loot / f"b64_{k}.txt").write_bytes(base64.b64encode(raw))
        (loot / "clean.txt").write_text("nothing here")
        hits = {Path(f).name for f, _, _ in scan(m, [loot])}
        self.assertEqual(hits, {"plain.txt", "utf16.bin", "b64_0.txt", "b64_1.txt", "b64_2.txt"})

    def test_finds_identical_copy_and_retired_canaries(self):
        bases = sandbox_bases(self.root / "pc")
        m = Manifest()
        plant(m, bases, force_anchors=True)
        stolen = self.root / "stolen"
        stolen.mkdir()
        wallet = next(d for d in m.decoys if d.id == "wallet-dat")
        (stolen / "w.dat").write_bytes(Path(wallet.path).read_bytes())
        seed = next(d for d in m.decoys if d.id == "wallet-seed")
        (stolen / "seed.txt").write_bytes(Path(seed.path).read_bytes())
        rotate(m, bases, force_anchors=True)  # decoys replaced, old loot must still be traceable
        hits = {Path(f).name: info["active"] for f, _, info in scan(m, [stolen])}
        self.assertEqual(hits, {"w.dat": False, "seed.txt": False})

    def test_no_false_positive_on_random_data(self):
        m = self._manifest()
        junk = self.root / "junk.bin"
        junk.write_bytes(os.urandom(2_000_000))
        self.assertEqual(scan(m, [junk]), [])


class Evidence(Tmp):
    def test_chain_ok_then_detects_edit_delete_and_reorder(self):
        p = self.root / "e.jsonl"
        log = EvidenceLog(p)
        for i in range(5):
            log.append({"type": "detection", "n": i})
        self.assertEqual(EvidenceLog.verify(p)[:2], (True, 5))
        lines = p.read_text().splitlines()

        edited = [json.loads(l) for l in lines]
        edited[2]["n"] = 99
        p.write_text("\n".join(json.dumps(r) for r in edited) + "\n")
        self.assertFalse(EvidenceLog.verify(p)[0])

        p.write_text("\n".join(lines[:2] + lines[3:]) + "\n")   # record removed
        self.assertFalse(EvidenceLog.verify(p)[0])

        p.write_text("\n".join(lines[:1] + [lines[2], lines[1]] + lines[3:]) + "\n")  # reordered
        self.assertFalse(EvidenceLog.verify(p)[0])

    def test_chain_continues_after_restart(self):
        p = self.root / "e.jsonl"
        EvidenceLog(p).append({"a": 1})
        EvidenceLog(p).append({"a": 2})
        self.assertEqual(EvidenceLog.verify(p)[:2], (True, 2))


def ev(kind="read", path="x", ts=None):
    return AccessEvent(ts or time.time(), path, kind, source="test")


class Scoring(unittest.TestCase):
    def setUp(self):
        self.cfg = Config()
        self.scorer = Scorer(self.cfg)

    def test_allowlisted_process_is_ignored(self):
        p = ProcInfo(pid=5, exe=os.path.expandvars(r"%ProgramFiles%\Windows Defender\MsMpEng.exe"))
        if os.name != "nt":
            self.cfg.allow_paths = [p.exe]
        v = self.scorer.score(ev(), p, "browser")
        self.assertEqual((v.level, v.score), ("allowed", 0))

    def test_allowlist_is_path_based_not_name_based(self):
        fake = ProcInfo(pid=9, exe=r"C:\Users\victim\AppData\Local\Temp\MsMpEng.exe")
        self.assertFalse(is_allowlisted(fake.exe, self.cfg))

    def test_unattributed_single_read_is_suspicious_not_malicious(self):
        v = self.scorer.score(ev(), None, "browser")
        self.assertEqual(v.level, "suspicious")

    def test_unsigned_temp_binary_reading_browser_data_is_malicious(self):
        p = ProcInfo(pid=7, exe=r"C:\Users\x\AppData\Local\Temp\svch0st.exe", sig_status="NotSigned")
        v = self.scorer.score(ev(), p, "browser")
        self.assertEqual(v.level, "malicious")
        self.assertGreaterEqual(v.score, 75)

    def test_trusted_signed_process_scores_lower(self):
        p = ProcInfo(pid=7, exe=r"C:\Program Files\Tool\tool.exe", sig_status="Valid", publisher="Microsoft Corporation")
        v = self.scorer.score(ev(), p, "document")
        self.assertEqual(v.level, "info")

    def test_correlation_and_sweep_raise_score(self):
        p = ProcInfo(pid=7, exe=r"C:\Program Files\Tool\tool.exe", sig_status="Valid", publisher="Some Vendor")
        t = time.time()
        first = self.scorer.score(ev(path="a", ts=t), p, "browser")
        self.scorer.score(ev(path="b", ts=t + 0.1), p, "wallet")
        last = self.scorer.score(ev(path="c", ts=t + 0.2), p, "cloud")
        self.assertGreater(last.score, first.score)
        self.assertEqual(last.level, "malicious")
        self.assertTrue(any("swept" in r for r in last.reasons))

    def test_actors_are_scored_independently(self):
        a = ProcInfo(pid=1, exe=r"C:\a.exe", sig_status="Valid", publisher="V")
        b = ProcInfo(pid=2, exe=r"C:\b.exe", sig_status="Valid", publisher="V")
        t = time.time()
        self.scorer.score(ev(ts=t), a, "browser")
        v = self.scorer.score(ev(ts=t + 1), b, "wallet")
        self.assertFalse(any("categories" in r for r in v.reasons))

    def test_deletion_is_worse_than_read(self):
        p = ProcInfo(pid=7, exe=r"C:\x\y.exe", sig_status="Valid", publisher="V")
        read = Scorer(self.cfg).score(ev("read"), p, "document").score
        dele = Scorer(self.cfg).score(ev("delete"), p, "document").score
        self.assertGreater(dele, read)


class Response(unittest.TestCase):
    def test_protects_system_and_trusted_binaries(self):
        cfg = Config()
        root = os.environ.get("SystemRoot", r"C:\Windows")
        if os.name == "nt":
            self.assertTrue(is_protected(ProcInfo(pid=999, exe=root + r"\System32\svchost.exe"), cfg))
        self.assertTrue(is_protected(ProcInfo(pid=os.getpid(), exe="x"), cfg))
        self.assertTrue(is_protected(ProcInfo(pid=999, exe=r"C:\p\chrome.exe", sig_status="Valid",
                                              publisher="Google LLC"), cfg))
        self.assertFalse(is_protected(ProcInfo(pid=999, exe=r"C:\Users\u\AppData\Local\Temp\evil.exe",
                                               sig_status="NotSigned"), cfg))


class Poll(Tmp):
    def test_detects_read_modify_delete(self):
        m = Manifest()
        plant(m, sandbox_bases(self.root / "pc"), force_anchors=True)
        paths = [d.path for d in m.decoys][:3]
        mon = PollMonitor(lambda: paths, 0.1)
        events = []
        mon.sweep(events.append)                 # baseline
        self.assertEqual(events, [])

        st = os.stat(paths[0])                   # a read moves atime
        os.utime(paths[0], ns=(st.st_atime_ns + 5 * 10**9, st.st_mtime_ns))
        with open(paths[1], "ab") as fh:         # a write changes mtime/size
            fh.write(b"x")
        os.unlink(paths[2])
        mon.sweep(events.append)
        got = {Path(e.path).name: e.kind for e in events}
        self.assertEqual(got, {Path(paths[0]).name: "read", Path(paths[1]).name: "modify",
                               Path(paths[2]).name: "delete"})
        events.clear()
        mon.sweep(events.append)                 # no repeat spam
        self.assertEqual(events, [])

    def test_real_read_updates_atime_on_this_filesystem_or_skips(self):
        m = Manifest()
        plant(m, sandbox_bases(self.root / "pc"), force_anchors=True)
        p = m.decoys[0].path
        before = os.stat(p).st_atime_ns
        time.sleep(0.05)
        Path(p).read_bytes()
        if os.stat(p).st_atime_ns == before:
            self.skipTest("filesystem does not update access time (noatime / last-access disabled)")


if __name__ == "__main__":
    unittest.main()
