"""
CLI: psd (port-scan-detector) live | pcap | status
"""
from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from pathlib import Path

import yaml
from scapy.all import AsyncSniffer, sniff
from scapy.packet import Packet

from .detector import Alert, ScanDetector
from .firewall import FirewallBlocker
from .notifier import Notifier


def setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def load_config(path: str | None) -> dict:
    if not path:
        return {}
    p = Path(path).expanduser()
    if not p.exists():
        print(f"config not found: {p}", file=sys.stderr)
        sys.exit(2)
    with p.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def build_detector_and_sink(
    cfg: dict, enable_block: bool
) -> tuple[ScanDetector, Notifier, FirewallBlocker]:
    notifier = Notifier(cfg.get("notifier", {}))
    fw_cfg = dict(cfg.get("firewall", {}))
    if enable_block:
        fw_cfg["enabled"] = True
    if not fw_cfg.get("state_file"):
        fw_cfg["state_file"] = "./blocked_ips.json"
    firewall = FirewallBlocker(fw_cfg)

    def on_alert(alert: Alert) -> None:
        notifier.send(alert)
        if firewall.is_active:
            if firewall.block(alert.source_ip):
                print(
                    f"   └─ 🔒 blocked {alert.source_ip} "
                    f"(expires in {firewall.duration}s)"
                )

    detector = ScanDetector(cfg, on_alert=on_alert)
    return detector, notifier, firewall


# ----- live mode -----


def cmd_live(args) -> int:
    cfg = load_config(args.config)
    detector, notifier, firewall = build_detector_and_sink(cfg, args.enable_block)

    iface = args.iface or cfg.get("interface") or "en0"
    print("=" * 60)
    print(f" Port Scan Detector  v{detector.cfg.get('version', '0.1.0')}")
    print("=" * 60)
    print(f" interface:      {iface}")
    print(f" window:         {detector.window}s")
    print(f" alert cooldown: {detector.cooldown}s")
    print(f" whitelist:      {len(detector.whitelist)} entries")
    print(f" {firewall.describe()}")
    print(f" log file:       {notifier.log_file or '(none)'}")
    print(f" webhook:        {notifier.webhook_url or '(none)'}")
    print("=" * 60)
    print(" listening...  (Ctrl-C to stop)\n")

    stopped = {"flag": False}

    def _stop(*_):
        stopped["flag"] = True
        print("\nshutting down...")

    signal.signal(signal.SIGINT, _stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _stop)

    bpf = args.filter or "tcp or udp or icmp"

    def _handle(pkt: Packet) -> None:
        if stopped["flag"]:
            return
        detector.process_packet(pkt)

    sniffer = AsyncSniffer(
        iface=iface,
        filter=bpf,
        prn=_handle,
        store=False,
    )
    try:
        sniffer.start()
        last_gc = time.time()
        last_status = time.time()
        while not stopped["flag"]:
            time.sleep(0.5)
            now = time.time()
            if now - last_gc > 30:
                removed = detector.gc(now)
                if removed:
                    logging.getLogger("psd").debug("gc removed %d idle sources", removed)
                last_gc = now
            if args.status_interval and now - last_status > args.status_interval:
                print_status(detector, firewall)
                last_status = now
    finally:
        sniffer.stop()
        notifier.close()
        print(f"\nfinal state: tracking {len(detector.sources)} sources")
        if firewall.is_active:
            print("currently blocked:", firewall.status())
    return 0


def print_status(detector: ScanDetector, firewall: FirewallBlocker) -> None:
    snap = detector.snapshot()
    if not snap:
        return
    top = sorted(snap.items(), key=lambda kv: kv[1]["packets"], reverse=True)[:5]
    print(f"\n[status] top 5 active sources:")
    for ip, s in top:
        print(
            f"  {ip:<15} packets={s['packets']:<5} ports={s['unique_ports']:<3} "
            f"syn={s['syn']:<3} synack={s['synack']:<3} null={s['null']} "
            f"xmas={s['xmas']} fin={s['fin']} udp={s['udp']}"
        )
    if firewall.is_active and firewall.blocked_ips():
        print(f"[status] blocked: {', '.join(firewall.blocked_ips().keys())}")


# ----- pcap mode (offline) -----


def cmd_pcap(args) -> int:
    cfg = load_config(args.config)
    detector, notifier, firewall = build_detector_and_sink(cfg, args.enable_block)
    pcap_path = Path(args.pcap).expanduser()
    if not pcap_path.exists():
        print(f"pcap not found: {pcap_path}", file=sys.stderr)
        return 2

    print(f"reading pcap: {pcap_path}")
    packets = sniff(offline=str(pcap_path), store=True)
    print(f"loaded {len(packets)} packets\n")

    alerts: list[Alert] = []
    for pkt in packets:
        alerts.extend(detector.process_packet(pkt))

    print(f"\n[done] {len(alerts)} alerts")
    if args.json:
        print(json.dumps([a.to_dict() for a in alerts], indent=2, ensure_ascii=False))
    notifier.close()
    return 0


# ----- status mode -----


def cmd_status(args) -> int:
    cfg = load_config(args.config)
    _, _, firewall = build_detector_and_sink(cfg, False)
    print(firewall.describe())
    for row in firewall.status():
        print(f"  blocked: {row['ip']:<15} → {row['unblock']}")
    return 0


# ----- main -----


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="psd",
        description="Port Scan Detector - 实时检测针对本机的端口扫描",
    )
    parser.add_argument("-c", "--config", help="YAML 配置文件路径")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug 日志")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # live
    p_live = sub.add_parser("live", help="实时抓包监听")
    p_live.add_argument(
        "-i", "--iface", help="监听接口（默认取 config.interface 或 en0）"
    )
    p_live.add_argument(
        "-f", "--filter", help="BPF 过滤（默认 'tcp or udp or icmp'）"
    )
    p_live.add_argument(
        "--enable-block", action="store_true", help="启用 iptables 自动阻断"
    )
    p_live.add_argument(
        "--status-interval",
        type=int,
        default=60,
        help="定期打印 top 来源（秒，0 关闭）",
    )
    p_live.set_defaults(func=cmd_live)

    # pcap
    p_pcap = sub.add_parser("pcap", help="离线分析 pcap 文件")
    p_pcap.add_argument("pcap", help="pcap 文件路径")
    p_pcap.add_argument("--json", action="store_true", help="同时输出 JSON")
    p_pcap.add_argument(
        "--enable-block", action="store_true", help="对告警 IP 自动阻断"
    )
    p_pcap.set_defaults(func=cmd_pcap)

    # status
    p_status = sub.add_parser("status", help="查看当前封禁列表")
    p_status.set_defaults(func=cmd_status)

    args = parser.parse_args()
    setup_logging(args.verbose)

    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
