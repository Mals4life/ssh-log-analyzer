import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ssh_log_analyzer import analyze, parse_line  # noqa: E402

SAMPLE = (ROOT / "samples" / "auth.log").read_text().splitlines()


def run(lines, threshold=5, window=5, spray=5):
    return analyze(lines, 2026, threshold, window, spray)


class TestParsing(unittest.TestCase):
    def test_syslog_failed(self):
        e = parse_line("Dec 11 03:12:02 host sshd[1]: Failed password for invalid user admin from 192.0.2.44 port 4 ssh2", 2026)
        self.assertEqual((e.kind, e.user, e.ip), ("failed", "admin", "192.0.2.44"))

    def test_single_digit_day(self):
        e = parse_line("Dec  1 03:12:02 host sshd[1]: Failed password for root from 192.0.2.44 port 4 ssh2", 2026)
        self.assertEqual(e.time.day, 1)

    def test_iso_accepted(self):
        e = parse_line("2026-12-11T03:57:35.123456+01:00 host sshd[1]: Accepted publickey for alex from 10.0.0.5 port 5 ssh2", 2026)
        self.assertEqual((e.kind, e.user, e.method), ("accepted", "alex", "publickey"))

    def test_other_lines_ignored(self):
        self.assertIsNone(parse_line("Dec 11 03:07:00 host CRON[5]: session opened", 2026))
        self.assertIsNone(parse_line("Dec 11 03:12:00 host sshd[5]: Invalid user admin from 192.0.2.44 port 1", 2026))


class TestSample(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = run(SAMPLE)
        cls.alerts = {(a.type, a.ip): a for a in cls.summary.alerts}

    def test_counts(self):
        self.assertEqual(self.summary.failed_logins, 53)
        self.assertEqual(self.summary.successful_logins, 2)

    def test_brute_force(self):
        self.assertIn(("brute_force", "203.0.113.50"), self.alerts)

    def test_compromise_is_critical(self):
        alert = self.alerts[("success_after_failures", "203.0.113.50")]
        self.assertEqual(alert.severity, "critical")

    def test_spraying_not_brute_force(self):
        self.assertIn(("password_spraying", "198.51.100.23"), self.alerts)
        self.assertNotIn(("brute_force", "198.51.100.23"), self.alerts)

    def test_noise_and_legit_user_not_flagged(self):
        flagged = {ip for _, ip in self.alerts}
        self.assertNotIn("192.0.2.44", flagged)
        self.assertNotIn("10.0.0.5", flagged)

    def test_threshold_is_configurable(self):
        strict = run(SAMPLE, threshold=100)
        self.assertFalse(any(a.type == "brute_force" for a in strict.alerts))


if __name__ == "__main__":
    unittest.main()
