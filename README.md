# Port Scan Detector (psd)

> 实时检测针对本机的端口扫描 —— 看清谁在扫你

一个用 Python + Scapy 写的轻量级蓝队工具。**完全被动**，只听不发。
支持识别多种扫描手法，可选地自动阻断攻击源（iptables）。

## 它能识别什么

| 扫描手法 | 识别规则 | 严重度 |
|---------|---------|-------|
| **SYN 半开扫描**（nmap -sS） | 端口多样性 + SYN 速率 + 低握手成功率 | info → critical |
| **NULL 扫描**（nmap -sN） | TCP 标志位全 0 | **critical** |
| **Xmas 扫描**（nmap -sX） | FIN+PSH+URG 同时置位 | **critical** |
| **FIN 扫描**（nmap -sF） | 仅 FIN 标志 | **critical** |
| **UDP 扫描**（nmap -sU） | UDP 流量 + 端口多样性 | info → critical |
| **Connect 扫描** | 端口多样性 + 高流量 | info |
| **端口清扫**（ping sweep / port sweep） | 多端口 + 短时间 | info |

隐蔽扫描（NULL / Xmas / FIN）默认直接判为 critical —— 因为这些扫描几乎只会由攻击者使用，正常协议栈不会产生。

## 快速开始

```bash
# 1. 准备环境
cd port-scan-detector
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2. 离线 demo（无需 root，会分析一个内置的合成 pcap）
./run.sh demo

# 3. 实时监听（需要 root）
sudo ./run.sh live

# 4. 实时监听 + 自动阻断（Linux iptables）
sudo ./run.sh live --enable-block

# 5. 跑全部测试
./run.sh test
```

## 配置

复制 `config.yaml.example` 为 `config.yaml`，按需调整：

```bash
cp config.yaml.example config.yaml
```

主要可调项：
- `interface` —— 监听网卡（macOS 默认 `en0`，Linux 默认 `eth0`）
- `window_seconds` —— 滑动窗口长度（默认 60s）
- `thresholds` —— 各规则的触发阈值
- `whitelist` —— 永不告警的 IP/CIDR（默认包含私网 + loopback）
- `notifier.webhook_url` —— Slack / Discord / 飞书 / 企业微信 自定义机器人 URL
- `firewall.enabled` —— 是否启用 iptables 自动阻断

## 输出

每次告警会：
1. 打印到终端（彩色 + emoji + 时间戳 + 触发规则 + 关键指标）
2. 追加到 `alerts.jsonl`（JSON Lines 格式，方便后续接入 ELK / SIEM）
3. （可选）POST 到 Webhook —— 飞书/Slack/Discord 通用格式

告警示例：
```
🚨 2026-06-07 16:15:11  203.0.113.20    critical  stealth_null
   └─ stealth_null(null_packets=8, threshold=3)
```

## 用真实流量做端到端验证

`generate_test_pcap.py` 会生成 92 个包的合成 pcap，模拟 4 种典型扫描 + 1 个正常客户端。
然后 `psd pcap ...` 会离线跑一遍检测器，验证它能不能正确区分敌友。

```
$ ./run.sh demo
reading pcap: tests/fixtures/synthetic_scan.pcap
loaded 92 packets

🚨 2026-06-07 16:15:11  203.0.113.20     critical  stealth_null
   └─ stealth_null(null_packets=3, threshold=3)
🚨 2026-06-07 16:15:11  203.0.113.30     critical  stealth_xmas
   └─ stealth_xmas(xmas_packets=3, threshold=3)
ℹ️  2026-06-07 16:15:11  203.0.113.10     info      port_diversity
   └─ port_diversity(unique_ports=10, threshold=10)
ℹ️  2026-06-07 16:15:11  203.0.113.40     info      port_diversity
   └─ port_diversity(unique_ports=10, threshold=10)

[done] 4 alerts
```

## 项目结构

```
port-scan-detector/
├── README.md
├── requirements.txt
├── config.yaml.example
├── run.sh                       # 便捷启动脚本
├── generate_test_pcap.py        # 生成合成 pcap
├── psd/
│   ├── __init__.py
│   ├── detector.py              # 核心检测引擎（规则 + 滑动窗口）
│   ├── notifier.py              # 终端 + JSON + Webhook
│   ├── firewall.py              # 可选 iptables 阻断
│   └── cli.py                   # CLI 入口（live / pcap / status）
└── tests/
    ├── __init__.py
    ├── test_detector.py         # 19 个测试（规则/分类/严重度/冷却/集成）
    └── fixtures/
        └── synthetic_scan.pcap  # 合成扫描样本
```

## 检测算法要点

- **滑动窗口**：每个源 IP 一个 `SourceState`，窗口内累计端口数 + 各类型包数 + 时间戳队列
- **多规则并联**：单条规则触发即告警，但 N 条同时触发会升级严重度
- **告警冷却**：同一 IP 触发后 5 分钟内不重复告警（避免日志爆炸）
- **白名单前置**：loopback / RFC1918 私网段在 packet 进入时直接 skip，零开销
- **后台 GC**：超过 2 个窗口无活动的源 IP 自动从内存清除
- **Webhook 异步**：webhook POST 走独立线程，慢 webhook 不会卡住抓包循环

## 平台注意

| 平台 | live 模式 | iptables 阻断 |
|------|----------|--------------|
| Linux | ✅ 完整 | ✅ 完整 |
| macOS | ✅ 监听可用（`sudo ./run.sh live`） | ⚠️ 脚本会警告但不发 iptables 命令 |
| Windows | ⚠️ 需要 Npcap + scapy 适配 | ❌ |

macOS 上想要自动阻断可以改 `config.yaml` 里的 `block_cmd` 为 `pfctl` 命令。

## 安全 / 合规提示

本工具是**纯防御性**的 —— 它不发送任何攻击流量，只被动观察进入本机的数据包。
请只在以下场景使用：
- 你自己的服务器 / 个人电脑
- 已被书面授权的安全监控场景
- 教学/靶机环境

不要在未授权的系统上部署本工具，更不要把它"对准"别人的机器。

## 进阶玩法

- **接入 SIEM**：`alerts.jsonl` 是标准 JSON Lines，可以直接 `tail -f | jq` 或导入 Splunk / Elastic
- **自定义规则**：在 `psd/detector.py` 的 `ScanDetector.rules` 列表里加一个 `RuleFn`
- **联动 fail2ban**：用 `psd` 的 webhook 输出做 fail2ban 的 input
- **Docker 化**：把 `.venv/bin/python -m psd.cli live -i eth0` 写进 ENTRYPOINT
- **远端集中监控**：在多台机器上跑 psd，统一把 webhook 推到同一个 Slack 频道

## License

MIT
