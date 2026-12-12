import unittest

from detector import Detector, parse


def line(second, ip="203.0.113.5", user="root"):
    return f"Dec 12 10:{second // 60:02}:{second % 60:02} h sshd[1]: Failed password for {user} from {ip} port 22 ssh2"


class DetectorTest(unittest.TestCase):
    def test_alerts_once_at_threshold(self):
        detector = Detector(threshold=3)
        results = [detector.feed(line(s)) for s in range(5)]
        self.assertEqual([bool(r) for r in results], [False, False, True, False, False])

    def test_slow_attempts_and_allowlist_ignored(self):
        slow = Detector(threshold=3, window=10)
        self.assertFalse(any(slow.feed(line(s)) for s in (0, 30, 60)))
        allowed = Detector(threshold=1, allow=["203.0.113.0/24"])
        self.assertIsNone(allowed.feed(line(0)))

    def test_username_cannot_spoof_ip(self):
        event = parse(line(0, user="invalid user x from 10.0.0.1 port 1 ssh2"))
        self.assertEqual(str(event[1]), "203.0.113.5")


if __name__ == "__main__":
    unittest.main()
