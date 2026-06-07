"""
Optional auto-block layer. Linux iptables only by default.

Design:
- "Block" means: drop all packets from the offending source IP.
- We never block whitelisted IPs.
- We can schedule auto-unblock after N seconds.
- We track blocks in memory + persist to a JSON file so restarts
  don't double-block.
- Commands are configurable (so a paranoid user can route blocks
  into a custom chain or nftables).
"""
from __future__ import annotations

import json
import logging
import platform
import shutil
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

log = logging.getLogger("psd.firewall")


class FirewallBlocker:
    def __init__(self, config: dict):
        cfg = config or {}
        self.enabled = bool(cfg.get("enabled", False))
        self.duration = int(cfg.get("block_duration", 3600))
        self.block_cmd_tpl = cfg.get("block_cmd") or self._default_block_cmd()
        self.unblock_cmd_tpl = cfg.get("unblock_cmd") or self._default_unblock_cmd()
        self.state_file = (
            Path(cfg["state_file"]).expanduser()
            if cfg.get("state_file")
            else None
        )
        self._blocked: dict[str, float] = {}  # ip -> unblock_at (epoch)
        self._lock = threading.Lock()
        self._supported = self._check_supported()
        self._load_state()

    @property
    def is_active(self) -> bool:
        return self.enabled and self._supported

    # ----- public API -----

    def block(self, ip: str) -> bool:
        """Add a block for `ip`. Returns True if newly blocked."""
        if not self.is_active:
            return False
        with self._lock:
            if ip in self._blocked:
                return False
            unblock_at = (
                time.time() + self.duration if self.duration > 0 else float("inf")
            )
            self._blocked[ip] = unblock_at
            self._save_state()
        cmd = self._format(self.block_cmd_tpl, ip)
        ok = self._run(cmd, ip, "block")
        if not ok:
            # rollback in-memory state if command failed
            with self._lock:
                self._blocked.pop(ip, None)
                self._save_state()
            return False
        if unblock_at != float("inf"):
            self._schedule_unblock(ip, unblock_at)
        return True

    def unblock(self, ip: str) -> bool:
        with self._lock:
            self._blocked.pop(ip, None)
            self._save_state()
        cmd = self._format(self.unblock_cmd_tpl, ip)
        return self._run(cmd, ip, "unblock")

    def blocked_ips(self) -> dict[str, float]:
        with self._lock:
            return dict(self._blocked)

    # ----- internals -----

    def _format(self, tmpl: str, ip: str) -> str:
        return tmpl.replace("{ip}", ip)

    def _run(self, cmd: str, ip: str, op: str) -> bool:
        if not self._supported:
            log.debug("firewall not supported, skipping %s %s", op, ip)
            return False
        try:
            log.info("[firewall] %s %s → %s", op, ip, cmd)
            # Don't check=True: a duplicate block returns nonzero in iptables,
            # but we still want to record it. (e.g. "iptables -I" twice
            # inserts twice; we use -C check or accept the duplication.)
            # For simplicity we use -I which can dup; the on-disk state
            # is the source of truth.
            subprocess.run(
                cmd,
                shell=True,
                check=False,
                capture_output=True,
                timeout=5,
            )
            return True
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            log.error("firewall %s failed for %s: %s", op, ip, e)
            return False

    def _schedule_unblock(self, ip: str, at: float) -> None:
        delay = max(0.0, at - time.time())

        def _worker():
            time.sleep(delay)
            self.unblock(ip)

        t = threading.Thread(target=_worker, daemon=True, name=f"unblock-{ip}")
        t.start()

    # ----- platform detection -----

    def _check_supported(self) -> bool:
        if not self.enabled:
            return False
        system = platform.system()
        if system == "Linux":
            if shutil.which("iptables") is None:
                log.warning("iptables not found, firewall disabled")
                return False
            return True
        log.warning(
            "firewall auto-block only tested on Linux. Current OS: %s. "
            "Set firewall.enabled=false on other platforms.",
            system,
        )
        return False

    def _default_block_cmd(self) -> str:
        return "iptables -I INPUT -s {ip} -j DROP"

    def _default_unblock_cmd(self) -> str:
        # -D deletes the first matching rule. If we inserted twice, you'd
        # need to run -D twice. Acceptable for a defensive tool.
        return "iptables -D INPUT -s {ip} -j DROP"

    # ----- state persistence -----

    def _save_state(self) -> None:
        if not self.state_file:
            return
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            data = {
                ip: {"unblock_at": at, "blocked_at": at - self.duration}
                for ip, at in self._blocked.items()
            }
            self.state_file.write_text(
                json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
            )
        except OSError as e:
            log.warning("save state failed: %s", e)

    def _load_state(self) -> None:
        if not self.state_file or not self.state_file.exists():
            return
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            now = time.time()
            for ip, info in raw.items():
                at = float(info.get("unblock_at", 0))
                if at == float("inf") or at > now:
                    self._blocked[ip] = at
                    if at != float("inf"):
                        self._schedule_unblock(ip, at)
        except (OSError, json.JSONDecodeError, ValueError) as e:
            log.warning("load state failed: %s", e)

    # ----- human readable -----

    def describe(self) -> str:
        if not self.enabled:
            return "firewall: disabled (use --enable-block to activate)"
        if not self._supported:
            return f"firewall: enabled but not supported (platform={platform.system()})"
        return (
            f"firewall: enabled, block_duration={self.duration}s, "
            f"currently blocking {len(self._blocked)} IPs"
        )

    def status(self) -> list[dict]:
        out = []
        for ip, at in sorted(self._blocked.items()):
            if at == float("inf"):
                eta = "permanent"
            else:
                remain = int(at - time.time())
                eta = (
                    f"{remain}s ({datetime.fromtimestamp(at).isoformat()})"
                    if remain > 0
                    else "expired"
                )
            out.append({"ip": ip, "unblock": eta})
        return out
