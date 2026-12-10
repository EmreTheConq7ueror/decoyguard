import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from decoyguard import winaudit  # noqa: E402

EVENT = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/>
<EventID>4663</EventID><TimeCreated SystemTime="2026-12-10T10:11:12.123456700Z"/>
<EventRecordID>424242</EventRecordID><Channel>Security</Channel></System>
<EventData>
<Data Name="SubjectUserSid">S-1-5-21-1</Data><Data Name="SubjectUserName">emre</Data>
<Data Name="SubjectDomainName">PC</Data><Data Name="ObjectType">File</Data>
<Data Name="ObjectName">C:\\Users\\emre\\AppData\\Local\\Google\\Chrome\\User Data\\Profile 98\\Login Data</Data>
<Data Name="AccessMask">{mask}</Data><Data Name="ProcessId">0x1f4c</Data>
<Data Name="ProcessName">C:\\Users\\emre\\AppData\\Local\\Temp\\evil.exe</Data></EventData></Event>"""


def mk(mask):
    return EVENT.replace("{mask}", mask)


class ParseSecurityEvent(unittest.TestCase):
    def test_read_event_fields(self):
        e = winaudit.parse_security_event(mk("0x1"))
        self.assertEqual((e.kind, e.pid, e.record_id, e.source), ("read", 0x1F4C, 424242, "audit"))
        self.assertTrue(e.path.endswith("Login Data"))
        self.assertTrue(e.process_path.endswith("evil.exe"))
        self.assertEqual(e.user, "PC\\emre")
        self.assertAlmostEqual(e.ts, 1796897472.123, delta=1)   # 2026-12-10T10:11:12Z

    def test_kind_mapping(self):
        self.assertEqual(winaudit.parse_security_event(mk("0x2")).kind, "modify")
        self.assertEqual(winaudit.parse_security_event(mk("0x4")).kind, "modify")
        self.assertEqual(winaudit.parse_security_event(mk("0x10000")).kind, "delete")
        self.assertEqual(winaudit.parse_security_event(mk("0x10001")).kind, "delete")
        self.assertIsNone(winaudit.parse_security_event(mk("0x80")))  # attributes only

    def test_other_event_ids_ignored(self):
        self.assertIsNone(winaudit.parse_security_event(mk("0x1").replace("4663", "4624")))


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class EventLogApi(unittest.TestCase):
    def test_query_system_log_through_wevtapi(self):
        """Validates the ctypes plumbing against a log every user may read."""
        xs = winaudit.query_xml("System", "*", 3, reverse=True)
        self.assertTrue(xs)
        ids = [winaudit.parse_record_id(x) for x in xs]
        self.assertTrue(all(i > 0 for i in ids))
        self.assertEqual(ids, sorted(ids, reverse=True))   # newest first
        newer = winaudit.query_xml("System", f"*[System[EventRecordID>{ids[-1]}]]", 50)
        self.assertTrue(all(winaudit.parse_record_id(x) > ids[-1] for x in newer))


if __name__ == "__main__":
    unittest.main()
