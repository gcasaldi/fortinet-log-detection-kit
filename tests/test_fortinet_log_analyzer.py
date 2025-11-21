import os
import sys
import tempfile
import unittest

# ensure project root is on sys.path so tests can import the module
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from fortinet_log_analyzer import parse_log_line, load_logs


class TestFortinetLogAnalyzer(unittest.TestCase):
    def test_parse_log_line_basic(self):
        line = "2025-11-21T10:15:03 action=deny srcip=10.0.0.5 dstip=8.8.8.8 srcport=51542 dstport=22 policyid=3 app=ssh\n"
        d = parse_log_line(line)
        self.assertIsNotNone(d)
        self.assertEqual(d.get("timestamp"), "2025-11-21T10:15:03")
        self.assertEqual(d.get("action"), "deny")
        self.assertEqual(d.get("srcip"), "10.0.0.5")
        self.assertEqual(d.get("dstip"), "8.8.8.8")
        self.assertEqual(d.get("srcport"), 51542)
        self.assertEqual(d.get("dstport"), 22)
        self.assertEqual(d.get("policyid"), 3)

    def test_parse_log_line_empty(self):
        self.assertIsNone(parse_log_line("\n"))

    def test_load_logs_file_not_found(self):
        # a path that should not exist
        path = "/tmp/this_file_should_not_exist_12345.log"
        # ensure it's not present
        if os.path.exists(path):
            os.remove(path)
        self.assertIsNone(load_logs(path))

    def test_load_logs_reads_file(self):
        # create a temporary file with a couple of lines
        with tempfile.NamedTemporaryFile(mode="w+", delete=False, encoding="utf-8") as tmp:
            tmp.write(
                "2025-11-21T10:15:03 action=deny srcip=10.0.0.5 dstip=8.8.8.8 srcport=51542 dstport=22 policyid=3 app=ssh\n"
            )
            tmp.write(
                "2025-11-21T10:16:10 action=allow srcip=10.0.0.6 dstip=1.1.1.1 srcport=51543 dstport=80 policyid=2 app=http\n"
            )
            tmp_path = tmp.name

        try:
            events = load_logs(tmp_path)
            self.assertIsInstance(events, list)
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0]["action"], "deny")
            self.assertEqual(events[1]["action"], "allow")
        finally:
            os.remove(tmp_path)


if __name__ == "__main__":
    unittest.main()
