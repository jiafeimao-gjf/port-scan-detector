"""
Alert dispatcher: console (with ANSI color), JSON file, optional webhook.
"""
from __future__ import annotations

import json
import logging
import sys
import threading
from datetime import datetime
from pathlib import Path
from typing import TextIO

import requests

from .detector import Alert

log = logging.getLogger("psd.notifier")


# ANSI color codes
_RESET = "\033[0m"
_COLORS = {
    "info": "\033[36m",      # cyan
    "warning": "\033[33m",   # yellow
    "critical": "\033[31;1m",  # bold red
}
_EMOJI = {
    "info": "ℹ️ ",
    "warning": "⚠️ ",
    "critical": "🚨",
}


class Notifier:
    """Multi-channel alert sink. Thread-safe for file + webhook."""

    def __init__(self, config: dict):
        cfg = config or {}
        self.console = cfg.get("console", True)
        self.log_file: Path | None = (
            Path(cfg["log_file"]).expanduser() if cfg.get("log_file") else None
        )
        self.webhook_url = cfg.get("webhook_url") or None
        self.webhook_timeout = float(cfg.get("webhook_timeout", 3))
        self._lock = threading.Lock()
        self._fp: TextIO | None = None
        if self.log_file:
            self.log_file.parent.mkdir(parents=True, exist_ok=True)
            # append mode so historical alerts survive restarts
            self._fp = open(self.log_file, "a", encoding="utf-8", buffering=1)

    def close(self) -> None:
        if self._fp:
            with self._lock:
                self._fp.close()
                self._fp = None

    def send(self, alert: Alert) -> None:
        if self.console:
            self._print_console(alert)
        if self._fp:
            self._write_file(alert)
        if self.webhook_url:
            # webhook on a separate thread so a slow webhook doesn't stall
            # the sniffer
            t = threading.Thread(
                target=self._post_webhook, args=(alert,), daemon=True
            )
            t.start()

    # ----- channels -----

    def _print_console(self, alert: Alert) -> None:
        ts = datetime.fromtimestamp(alert.timestamp).strftime("%Y-%m-%d %H:%M:%S")
        color = _COLORS.get(alert.severity, "")
        emoji = _EMOJI.get(alert.severity, "")
        rule_str = ", ".join(alert.rules)
        # Build a compact details line
        parts = []
        for rule, info in alert.details.items():
            kvs = ", ".join(f"{k}={v}" for k, v in info.items())
            parts.append(f"{rule}({kvs})")
        details_str = " | ".join(parts)

        with self._lock:
            sys.stdout.write(
                f"{color}{emoji} {ts}  {alert.source_ip:<15}  "
                f"{alert.severity:<8}  {rule_str}\n"
                f"      └─ {details_str}{_RESET}\n"
            )
            sys.stdout.flush()

    def _write_file(self, alert: Alert) -> None:
        with self._lock:
            if self._fp:
                self._fp.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    def _post_webhook(self, alert: Alert) -> None:
        # Generic "message card" format compatible with most webhook receivers.
        # Works for: Slack incoming webhooks, Discord, Feishu/Lark custom bot,
        # WeChat Work bot, generic JSON receivers. Receivers ignore unknown fields.
        try:
            ts = datetime.fromtimestamp(alert.timestamp).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            rule_str = ", ".join(alert.rules)
            payload = {
                "msg_type": "text",  # feishu
                "text": (
                    f"🚨 Port Scan Detected\n"
                    f"Time: {ts}\n"
                    f"Source: {alert.source_ip}\n"
                    f"Severity: {alert.severity.upper()}\n"
                    f"Rules: {rule_str}\n"
                    f"Details: {json.dumps(alert.details, ensure_ascii=False)}"
                ),
                # Slack/Discord: still useful as fallback
                "content": (
                    f"🚨 **Port Scan Detected**\n"
                    f"`{ts}` **{alert.source_ip}** `{alert.severity}`\n"
                    f"Rules: {rule_str}"
                ),
            }
            requests.post(
                self.webhook_url,
                json=payload,
                timeout=self.webhook_timeout,
            )
        except Exception as e:  # never crash on webhook failure
            log.warning("webhook post failed: %s", e)
