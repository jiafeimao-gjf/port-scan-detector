"""
Core detection engine.

Per-source-IP state machine with sliding windows. Runs rule evaluation
on every packet and emits Alert objects to a notifier.
"""
from __future__ import annotations

import ipaddress
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Iterable

from scapy.layers.inet import ICMP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet

log = logging.getLogger("psd.detector")


# ---------- data classes ----------


@dataclass
class SourceState:
    """Rolling stats for one source IP."""

    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    # packet timestamps (for window-based counting)
    timestamps: deque = field(default_factory=deque)

    # destination ports touched (in current window)
    ports: set = field(default_factory=set)

    # per-protocol packet counts
    tcp_total: int = 0
    tcp_syn: int = 0          # SYN without ACK (scanner → target)
    tcp_synack: int = 0       # SYN+ACK (target → scanner responses)
    tcp_ack: int = 0          # ACK only
    tcp_fin: int = 0          # FIN only (no ACK)
    tcp_null: int = 0         # no flags
    tcp_xmas: int = 0         # FIN+PSH+URG
    tcp_rst: int = 0          # RST
    udp_count: int = 0
    icmp_count: int = 0

    # time-stamped event queues for sub-window checks
    syn_times: deque = field(default_factory=deque)
    fin_times: deque = field(default_factory=deque)
    null_times: deque = field(default_factory=deque)
    xmas_times: deque = field(default_factory=deque)
    udp_times: deque = field(default_factory=deque)

    # rate-limit
    last_alert: float = 0.0

    def cleanup(self, now: float, window: float) -> None:
        """Drop timestamps older than `window` seconds."""
        cutoff = now - window
        for d in (
            self.timestamps,
            self.syn_times,
            self.fin_times,
            self.null_times,
            self.xmas_times,
            self.udp_times,
        ):
            while d and d[0] < cutoff:
                d.popleft()

    def in_last_n(self, dq: deque, n: float, now: float) -> int:
        cutoff = now - n
        return sum(1 for t in dq if t >= cutoff)


@dataclass
class Alert:
    """Detection result emitted to notifier."""

    timestamp: float
    source_ip: str
    severity: str       # "info" | "warning" | "critical"
    rules: list         # rule names that fired
    details: dict       # per-rule metrics
    summary: str        # one-line human description

    def to_dict(self) -> dict:
        from datetime import datetime, timezone
        return {
            "timestamp": self.timestamp,
            "timestamp_iso": datetime.fromtimestamp(self.timestamp, tz=timezone.utc).isoformat(),
            "source_ip": self.source_ip,
            "severity": self.severity,
            "rules": self.rules,
            "details": self.details,
            "summary": self.summary,
        }


# ---------- detector ----------


# Rule signature: (name, callable(state, now) -> bool|dict)
# If returns a truthy dict, the rule is considered triggered and
# the dict is merged into alert.details.
RuleFn = Callable[["SourceState", float], dict | None]


class ScanDetector:
    """Stateless rule registry + per-IP state container."""

    def __init__(self, config: dict, on_alert: Callable[[Alert], None] | None = None):
        self.cfg = config
        self.thresholds = config.get("thresholds", {})
        self.severity_cfg = config.get("severity", {})
        self.window = float(config.get("window_seconds", 60))
        self.cooldown = float(config.get("alert_cooldown", 300))
        self.whitelist = self._parse_whitelist(config.get("whitelist", []))
        self.on_alert = on_alert or (lambda a: log.info("alert: %s", a.summary))

        # per-source state
        self.sources: dict[str, SourceState] = {}

        # registered rule functions
        self.rules: list[tuple[str, RuleFn]] = [
            ("port_diversity", self._rule_port_diversity),
            ("syn_rate", self._rule_syn_rate),
            ("stealth_null", self._rule_stealth_null),
            ("stealth_xmas", self._rule_stealth_xmas),
            ("fin_scan", self._rule_fin_scan),
            ("low_success_rate", self._rule_low_success_rate),
            ("udp_volume", self._rule_udp_volume),
        ]

    # ----- whitelist -----

    def _parse_whitelist(self, items: Iterable[str]) -> list[ipaddress._BaseNetwork]:
        nets = []
        for item in items:
            try:
                if "/" in item:
                    nets.append(ipaddress.ip_network(item, strict=False))
                else:
                    # single host → /32 or /128
                    addr = ipaddress.ip_address(item)
                    nets.append(
                        ipaddress.ip_network(f"{addr}/32", strict=False)
                        if addr.version == 4
                        else ipaddress.ip_network(f"{addr}/128", strict=False)
                    )
            except ValueError:
                log.warning("bad whitelist entry: %s", item)
        return nets

    def _is_whitelisted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True  # ignore malformed
        return any(addr in n for n in self.whitelist)

    # ----- main entry -----

    def process_packet(self, pkt: Packet) -> list[Alert]:
        """Process one packet. Returns list of alerts (usually 0 or 1)."""
        if IPv6 in pkt:
            return []  # skip IPv6 for now
        if pkt.haslayer("IP") is False:
            return []
        ip_layer = pkt["IP"]
        src = ip_layer.src
        if self._is_whitelisted(src):
            return []

        now = time.time()
        state = self.sources.setdefault(src, SourceState())
        state.last_seen = now
        state.timestamps.append(now)
        state.cleanup(now, self.window)

        if pkt.haslayer(TCP):
            self._classify_tcp(state, pkt["TCP"], now)
        elif pkt.haslayer(UDP):
            self._classify_udp(state, pkt["UDP"], now)
        elif pkt.haslayer(ICMP):
            state.icmp_count += 1
        return self._evaluate(src, state, now)

    # ----- packet classification -----

    def _classify_tcp(self, state: SourceState, tcp, now: float) -> None:
        state.tcp_total += 1
        state.ports.add(tcp.dport)

        # scapy exposes flags as int bitfield. Standard bits:
        # FIN=0x01 SYN=0x02 RST=0x04 PSH=0x08 ACK=0x10 URG=0x20
        f = int(tcp.flags)
        syn = bool(f & 0x02)
        ack = bool(f & 0x10)
        fin = bool(f & 0x01)
        rst = bool(f & 0x04)
        psh = bool(f & 0x08)
        urg = bool(f & 0x20)

        if syn and not ack:
            state.tcp_syn += 1
            state.syn_times.append(now)
        elif syn and ack:
            state.tcp_synack += 1
        elif ack and not syn:
            state.tcp_ack += 1
        elif rst:
            state.tcp_rst += 1
        elif f == 0:
            # NULL scan: all flag bits clear
            state.tcp_null += 1
            state.null_times.append(now)
        elif fin and psh and urg and not ack and not syn:
            # Xmas scan: FIN+PSH+URG, no SYN/ACK
            state.tcp_xmas += 1
            state.xmas_times.append(now)
        elif fin and not ack and not syn:
            # FIN scan: just FIN
            state.tcp_fin += 1
            state.fin_times.append(now)

    def _classify_udp(self, state: SourceState, udp, now: float) -> None:
        state.udp_count += 1
        state.udp_times.append(now)
        state.ports.add(udp.dport)

    # ----- rules -----

    def _rule_port_diversity(self, s: SourceState, now: float) -> dict | None:
        threshold = self.thresholds.get("port_diversity", 10)
        if len(s.ports) >= threshold:
            return {"unique_ports": len(s.ports), "threshold": threshold}
        return None

    def _rule_syn_rate(self, s: SourceState, now: float) -> dict | None:
        threshold = self.thresholds.get("syn_rate", 25)
        # sub-window of 10s
        count = s.in_last_n(s.syn_times, 10.0, now)
        if count >= threshold:
            return {"syn_in_10s": count, "threshold": threshold}
        return None

    def _rule_stealth_null(self, s: SourceState, now: float) -> dict | None:
        threshold = self.thresholds.get("stealth_null", 3)
        count = s.in_last_n(s.null_times, self.window, now)
        if count >= threshold:
            return {"null_packets": count, "threshold": threshold}
        return None

    def _rule_stealth_xmas(self, s: SourceState, now: float) -> dict | None:
        threshold = self.thresholds.get("stealth_xmas", 3)
        count = s.in_last_n(s.xmas_times, self.window, now)
        if count >= threshold:
            return {"xmas_packets": count, "threshold": threshold}
        return None

    def _rule_fin_scan(self, s: SourceState, now: float) -> dict | None:
        threshold = self.thresholds.get("fin_scan", 5)
        count = s.in_last_n(s.fin_times, self.window, now)
        if count >= threshold:
            return {"fin_packets": count, "threshold": threshold}
        return None

    def _rule_low_success_rate(self, s: SourceState, now: float) -> dict | None:
        min_syn = self.thresholds.get("low_success_min_syn", 20)
        max_rate = self.thresholds.get("low_success_rate", 0.1)
        if s.tcp_syn < min_syn:
            return None
        # SYN-ACK responses indicate the host is open and answered.
        # Lower ratio = scanner is spraying SYNs and not completing handshakes.
        rate = s.tcp_synack / max(s.tcp_syn, 1)
        if rate < max_rate:
            return {
                "syn": s.tcp_syn,
                "synack": s.tcp_synack,
                "success_rate": round(rate, 3),
            }
        return None

    def _rule_udp_volume(self, s: SourceState, now: float) -> dict | None:
        threshold = self.thresholds.get("udp_volume", 20)
        port_div = self.thresholds.get("udp_port_diversity", 5)
        count = s.in_last_n(s.udp_times, self.window, now)
        if count >= threshold and len(s.ports) >= port_div:
            return {
                "udp_packets": count,
                "unique_ports": len(s.ports),
            }
        return None

    # ----- evaluation -----

    def _evaluate(self, src: str, state: SourceState, now: float) -> list[Alert]:
        # Cooldown: don't re-alert same IP within cooldown window
        if now - state.last_alert < self.cooldown:
            return []

        triggered_rules: list[str] = []
        details: dict = {}

        for name, fn in self.rules:
            r = fn(state, now)
            if r:
                triggered_rules.append(name)
                details[name] = r

        if not triggered_rules:
            return []

        # Determine severity
        severity = self._calc_severity(triggered_rules)
        state.last_alert = now

        alert = Alert(
            timestamp=now,
            source_ip=src,
            severity=severity,
            rules=triggered_rules,
            details=details,
            summary=self._make_summary(src, triggered_rules, details, severity),
        )
        try:
            self.on_alert(alert)
        except Exception:  # notifier errors must not kill the detector
            log.exception("notifier error")
        return [alert]

    def _calc_severity(self, rules: list[str]) -> str:
        if self.severity_cfg.get("stealth_is_critical", True):
            if any(r in ("stealth_null", "stealth_xmas", "fin_scan") for r in rules):
                return "critical"
        n = len(rules)
        if n >= self.severity_cfg.get("critical_rules", 3):
            return "critical"
        if n >= self.severity_cfg.get("warning_rules", 2):
            return "warning"
        return "info"

    @staticmethod
    def _make_summary(src: str, rules: list[str], details: dict, severity: str) -> str:
        rules_str = ",".join(rules)
        return f"[{severity.upper()}] {src} → 触发规则: {rules_str}"

    # ----- housekeeping -----

    def gc(self, now: float | None = None) -> int:
        """Forget source IPs idle longer than 2*window. Returns count removed."""
        now = now or time.time()
        cutoff = now - (self.window * 2)
        gone = [ip for ip, s in self.sources.items() if s.last_seen < cutoff]
        for ip in gone:
            del self.sources[ip]
        return len(gone)

    def snapshot(self) -> dict:
        """Return current state for debugging / API."""
        return {
            ip: {
                "first_seen": s.first_seen,
                "last_seen": s.last_seen,
                "packets": len(s.timestamps),
                "unique_ports": len(s.ports),
                "syn": s.tcp_syn,
                "synack": s.tcp_synack,
                "null": s.tcp_null,
                "xmas": s.tcp_xmas,
                "fin": s.tcp_fin,
                "udp": s.udp_count,
            }
            for ip, s in self.sources.items()
        }
