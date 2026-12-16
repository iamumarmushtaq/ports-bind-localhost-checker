import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout

import ports_bind_localhost_checker as pblc

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def read(name):
    with open(os.path.join(EX, name)) as fh:
        return fh.read()


def run(argv):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return pblc.main(argv)


class ParseTests(unittest.TestCase):
    def test_split_addr_variants(self):
        self.assertEqual(pblc.split_addr("0.0.0.0:22"), ("0.0.0.0", "22"))
        self.assertEqual(pblc.split_addr("[::]:443"), ("::", "443"))
        self.assertEqual(pblc.split_addr(":::80"), ("::", "80"))
        self.assertEqual(pblc.split_addr("127.0.0.1.5432"), ("127.0.0.1", "5432"))  # macOS
        self.assertEqual(pblc.split_addr("::1.631"), ("::1", "631"))
        self.assertEqual(pblc.split_addr("*.*"), ("*", "*"))
        self.assertIsNone(pblc.split_addr("4096"))

    def test_classify(self):
        for host in ("0.0.0.0", "::", "*", "0.0.0.0%eth0", "::ffff:0.0.0.0"):
            self.assertEqual(pblc.classify(host), "all", host)
        for host in ("127.0.0.1", "127.0.0.53%lo", "::1", "::ffff:127.0.0.1", "localhost"):
            self.assertEqual(pblc.classify(host), "loopback", host)
        self.assertEqual(pblc.classify("192.168.1.30"), "address")

    def test_ss_example(self):
        fmt, socks = pblc.parse(read("ss-tulpn.txt"))
        self.assertEqual(fmt, "ss")
        self.assertEqual(len(socks), 14)  # the ESTAB line is skipped
        pblc.evaluate(socks, {22, 80, 443})
        exposed = sorted({s["port"] for s in socks if s["status"] == "EXPOSED"})
        self.assertEqual(exposed, [3306, 6379, 9100, 11211])
        redis = next(s for s in socks if s["port"] == 6379)
        self.assertEqual(redis["process"], "redis-server")
        self.assertIn("Redis", redis["risk"])

    def test_macos_and_windows(self):
        fmt, socks = pblc.parse(read("netstat-macos.txt"))
        self.assertEqual(fmt, "netstat (macOS/BSD)")
        self.assertEqual({s["port"] for s in socks if s["bind"] == "all"}, {3000, 5000, 5353})
        fmt, socks = pblc.parse(read("netstat-windows.txt"))
        self.assertEqual(fmt, "netstat (Windows)")
        self.assertEqual(sorted(s["port"] for s in socks if s["bind"] == "all"), [135, 445, 445, 3389, 5353])
        self.assertEqual(next(s for s in socks if s["port"] == 139)["bind"], "address")

    def test_linux_netstat_udp_and_listen_only(self):
        text = ("Proto Recv-Q Send-Q Local Address  Foreign Address  State  PID/Program name\n"
                "tcp 0 0 0.0.0.0:5432 0.0.0.0:* LISTEN 1022/postgres\n"
                "tcp 0 0 10.0.0.5:22 203.0.113.9:50000 ESTABLISHED 4410/sshd\n"
                "udp 0 0 0.0.0.0:161 0.0.0.0:* 700/snmpd\n")
        fmt, socks = pblc.parse(text)
        self.assertEqual(fmt, "netstat (Linux)")
        self.assertEqual([(s["proto"], s["port"], s["process"]) for s in socks],
                         [("tcp", 5432, "postgres"), ("udp", 161, "snmpd")])

    def test_exit_codes(self):
        ss = os.path.join(EX, "ss-tulpn.txt")
        self.assertEqual(run([ss, "--allow", "22,80,443"]), 1)
        self.assertEqual(run([ss, "--allow", "22,80,443", "--allow", "3306,6379,9100,11211"]), 0)
        self.assertEqual(run([os.path.join(EX, "nope.txt")]), 2)
        self.assertEqual(run([]), 2)


if __name__ == "__main__":
    unittest.main()
