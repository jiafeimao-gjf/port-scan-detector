"""
Unit + integration tests for psd.

Run from project root:
    .venv/bin/python -m pytest tests/ -v
or:
    .venv/bin/python tests/test_detector.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
import unittest
from collections import deque
from pathlib import Path

# Make psd importable when running this file directly
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet

from psd.detector import Alert, ScanDetector, SourceState
from psd.firewall import FirewallBlocker
from psd.notifier import Notifier


PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = PROJECT_ROOT / "tests" / "fixtures"
SYNTHETIC_PCAP = FIXTURES / "synthetic_scan.pcap"


# ---------- unit tests ----------


class TestWhitelist(unittest.TestCase):
    def test_cidr_whitelist(self):
        det = ScanDetector(
            {"whitelist": ["10.0.0.0/8", "192.168.1.5"]}
        )
        self.assertTrue(det._is_whitelisted("10.1.2.3"))
        self.assertTrue(det._is_whitelisted("192.168.1.5"))
        self.assertFalse(det._is_whitelisted("8.8.8.8"))

    def test_loopback_whitelist(self):
        det = ScanDetector({"whitelist": ["127.0.0.1"]})
        self.assertTrue(det._is_whitelisted("127.0.0.1"))
        self.assertFalse(det._is_whitelisted("127.0.0.2"))


class TestPacketClassification(unittest.TestCase):
    def setUp(self):
        self.det = ScanDetector({})
        self.state = SourceState()
        self.now = time.time()

    def test_syn_no_ack(self):
        pkt = IP(src="1.2.3.4", dst="10.0.0.1") / TCP(sport=1234, dport=80, flags="S")
        self.det._classify_tcp(self.state, pkt[TCP], self.now)
        self.assertEqual(self.state.tcp_syn, 1)
        self.assertEqual(len(self.state.syn_times), 1)
        self.assertIn(80, self.state.ports)

    def test_null_scan(self):
        for p in [22, 80, 443]:
            pkt = IP(src="1.2.3.4", dst="10.0.0.1") / TCP(sport=1234, dport=p, flags=0)
            self.det._classify_tcp(self.state, pkt[TCP], self.now)
        self.assertEqual(self.state.tcp_null, 3)

    def test_xmas_scan(self):
        for p in [21, 22, 23, 25]:
            pkt = IP(src="1.2.3.4", dst="10.0.0.1") / TCP(sport=1234, dport=p, flags="FPU")
            self.det._classify_tcp(self.state, pkt[TCP], self.now)
        self.assertEqual(self.state.tcp_xmas, 4)

    def test_udp_counted(self):
        pkt = IP(src="1.2.3.4", dst="10.0.0.1") / UDP(sport=1234, dport=53) / b"x"
        self.det._classify_udp(self.state, pkt[UDP], self.now)
        self.assertEqual(self.state.udp_count, 1)
        self.assertIn(53, self.state.ports)


class TestRules(unittest.TestCase):
    def _det_with_thresholds(self, **thresholds) -> ScanDetector:
        cfg = {"thresholds": thresholds, "alert_cooldown": 0}
        return ScanDetector(cfg)

    def test_port_diversity_triggers(self):
        det = self._det_with_thresholds(port_diversity=5)
        s = SourceState(ports={1, 2, 3, 4, 5, 6})
        self.assertIsNotNone(det._rule_port_diversity(s, time.time()))

    def test_syn_rate_triggers(self):
        det = self._det_with_thresholds(syn_rate=5)
        s = SourceState()
        s.syn_times = deque([time.time()] * 10)
        r = det._rule_syn_rate(s, time.time())
        self.assertIsNotNone(r)
        self.assertEqual(r["syn_in_10s"], 10)

    def test_low_success_rate(self):
        det = self._det_with_thresholds(low_success_min_syn=10, low_success_rate=0.1)
        s = SourceState(tcp_syn=100, tcp_synack=2)
        r = det._rule_low_success_rate(s, time.time())
        self.assertIsNotNone(r)
        self.assertLess(r["success_rate"], 0.1)


class TestSeverityEscalation(unittest.TestCase):
    def test_stealth_is_critical(self):
        det = ScanDetector({"severity": {"stealth_is_critical": True}})
        self.assertEqual(det._calc_severity(["stealth_null"]), "critical")
        self.assertEqual(det._calc_severity(["fin_scan"]), "critical")

    def test_many_rules_critical(self):
        det = ScanDetector(
            {"severity": {"stealth_is_critical": False, "critical_rules": 3, "warning_rules": 2}}
        )
        self.assertEqual(det._calc_severity(["a", "b", "c"]), "critical")
        self.assertEqual(det._calc_severity(["a", "b"]), "warning")
        self.assertEqual(det._calc_severity(["a"]), "info")


class TestCooldown(unittest.TestCase):
    def test_cooldown_suppresses_repeat_alerts(self):
        det = ScanDetector({"thresholds": {"port_diversity": 1}, "alert_cooldown": 60})
        s = SourceState(ports={1, 2, 3})
        now = time.time()
        # First evaluation triggers
        alerts1 = det._evaluate("1.2.3.4", s, now)
        self.assertEqual(len(alerts1), 1)
        # Second within cooldown does not
        alerts2 = det._evaluate("1.2.3.4", s, now + 5)
        self.assertEqual(alerts2, [])


# ---------- integration: pcap replay ----------


class TestPcapIntegration(unittest.TestCase):
    """End-to-end: replay synthetic pcap, verify expected alerts."""

    @classmethod
    def setUpClass(cls):
        if not SYNTHETIC_PCAP.exists():
            subprocess.run(
                [sys.executable, str(PROJECT_ROOT / "generate_test_pcap.py")],
                check=True,
            )

    def _run_detector_offline(self) -> list[Alert]:
        from scapy.all import sniff  # imported here so unit tests above don't need it

        alerts: list[Alert] = []
        det = ScanDetector({})  # default thresholds
        for pkt in sniff(offline=str(SYNTHETIC_PCAP), store=True):
            alerts.extend(det.process_packet(pkt))
        return alerts

    def test_synthetic_pcap_detects_all_scanners(self):
        alerts = self._run_detector_offline()
        sources = {a.source_ip for a in alerts}
        # 4 scanners should appear; legit client should NOT
        self.assertIn("203.0.113.10", sources)  # SYN scan
        self.assertIn("203.0.113.20", sources)  # NULL scan
        self.assertIn("203.0.113.30", sources)  # Xmas scan
        self.assertIn("203.0.113.40", sources)  # UDP scan
        self.assertNotIn("198.51.100.5", sources)  # legit client (just 1 SYN)

    def test_stealth_scans_are_critical(self):
        alerts = self._run_detector_offline()
        null_alert = next(a for a in alerts if a.source_ip == "203.0.113.20")
        xmas_alert = next(a for a in alerts if a.source_ip == "203.0.113.30")
        self.assertEqual(null_alert.severity, "critical")
        self.assertEqual(xmas_alert.severity, "critical")
        self.assertIn("stealth_null", null_alert.rules)
        self.assertIn("stealth_xmas", xmas_alert.rules)


# ---------- CLI smoke test ----------


class TestCLI(unittest.TestCase):
    def test_help(self):
        from psd.cli import main
        with self.assertRaises(SystemExit) as cm:
            main()  # no args → argparse prints help and exits 2
        self.assertEqual(cm.exception.code, 2)

    def test_pcap_subcommand_runs(self):
        if not SYNTHETIC_PCAP.exists():
            subprocess.run(
                [sys.executable, str(PROJECT_ROOT / "generate_test_pcap.py")],
                check=True,
            )
        from psd.cli import main as cli_main
        rc = cli_main_with_args(["pcap", str(SYNTHETIC_PCAP)])
        self.assertEqual(rc, 0)


def cli_main_with_args(argv: list[str]) -> int:
    """Invoke the CLI with explicit argv (bypasses real argparse)."""
    from psd import cli
    # patch sys.argv
    old = sys.argv
    sys.argv = ["psd"] + argv
    try:
        return cli.main()
    finally:
        sys.argv = old


# ---------- notifier smoke test (no network) ----------


class TestNotifierFileSink(unittest.TestCase):
    def test_writes_jsonl(self):
        log_path = PROJECT_ROOT / "tests" / "_tmp_alerts.jsonl"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        if log_path.exists():
            log_path.unlink()
        n = Notifier({"console": False, "log_file": str(log_path)})
        a = Alert(
            timestamp=time.time(),
            source_ip="1.2.3.4",
            severity="warning",
            rules=["port_diversity"],
            details={"port_diversity": {"unique_ports": 12}},
            summary="test",
        )
        n.send(a)
        n.close()
        lines = log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 1)
        rec = json.loads(lines[0])
        self.assertEqual(rec["source_ip"], "1.2.3.4")
        log_path.unlink()


# ---------- firewall (no actual iptables; just state logic) ----------


class TestFirewallState(unittest.TestCase):
    def test_disabled_by_default(self):
        fb = FirewallBlocker({"enabled": False})
        self.assertFalse(fb.is_active)
        self.assertFalse(fb.block("1.2.3.4"))

    def test_block_unblock_state(self):
        # Use a state file so we can verify persistence path
        sf = PROJECT_ROOT / "tests" / "_tmp_fw.json"
        if sf.exists():
            sf.unlink()
        fb = FirewallBlocker(
            {
                "enabled": True,
                "block_duration": 60,
                "state_file": str(sf),
            }
        )
        # Platform is darwin/linux — _supported is False; that's fine, we
        # only test the in-memory state path here.
        fb._blocked["1.2.3.4"] = time.time() + 60
        fb._save_state()
        self.assertTrue(sf.exists())
        sf.unlink()


if __name__ == "__main__":
    unittest.main(verbosity=2)
