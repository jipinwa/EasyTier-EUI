# 通用广播中继（二层发现）

> 适用于发布 Release 时填入说明，或复制到「设置 → 关于 → 新版本更新内容」。

## 一句话

EasyTier 是 TUN 三层隧道，`255.255.255.255` 广播、子网定向广播与组播帧原本都无法跨虚拟网。本版本提供一个只做一件事的广播中继：**把本机局域网的任意 UDP 广播 / 组播搬到对端局域网，再把设备应答搬回来**。

## 新增

- **「广播」页面**：中继所有 UDP 广播与组播，覆盖摄像头搜索（SADP / 大华 / ONVIF）、SSDP / UPnP / DLNA、mDNS / Bonjour、LLMNR、NetBIOS、打印机 / NAS、投屏与智能家居、局域网游戏等，不区分协议、不需要端口清单
- **捕获方式自动选择**：
  - 有管理员 / root 权限时用原始套接字抓取网卡上全部 UDP 广播 / 组播帧，不受端口限制，还能捕获广播触发的单播应答
  - Windows 上原始套接字默认只收「发往本机」的包，收不到本机自己发出的搜索请求，因此每块网卡都会开启混杂模式（SIO_RCVALL，仅 UDP）以拿到出站副本——这是 Windows 端能搜到摄像头的前提
  - 无权限时自动退回端口跟随：枚举本机 UDP 监听端口（忽略 ≥49152 的临时端口）并每 3 秒刷新
  - 端口跟随模式下额外常驻绑定标准发现端口（37020 SADP、3702 ONVIF、1900 SSDP、5353 mDNS、5355 LLMNR、137/138 NetBIOS、546 DHCPv6）：本机其它程序发出的广播 / 组播会被内核回环给同端口 socket，这样「本机发出的搜索请求」才能被抓到（Android、非管理员 Windows 依赖这条）
- **自动适配物理网络**：自动加入 SSDP / mDNS / LLMNR / SLP 标准组播组并同步系统新增组，自动按网卡掩码计算子网定向广播（如 `192.168.1.255`）
- **稳定性**：隧道包 HMAC-SHA256 校验、序号与源节点标记，payload 去重 + 重放抑制防环路；超大广播包自动分片 / 重组；多节点场景下应答按发起节点定向回传，不会串答；内置速率上限防广播风暴
- **可观测**：页面展示捕获方式、跟随端口数、组播组与定向广播数、转发 / 接收 / 应答 / 丢弃统计、在线对端、已发现设备与中继日志

## 精简

- 配置只剩 4 项：启用开关、随应用自启、隧道端口（默认 15999）、共享密钥
- **对端全自动**：运行期间读取 EasyTier 节点列表，把广播转发给同一虚拟网内的全部节点，无需填写任何对端 IP
- 去掉协议预设、三种捕获模式、自定义端口、排除端口、转发限速、设备角色、网卡选择、源地址伪装等选项；旧配置文件自动兼容（不认识的字段直接忽略）
- 单页更短、无二级切换，打开即可用

## 使用提示

1. 两端加入同一个 EasyTier 虚拟网络，打开「广播」页面
2. 打开「启用广播中继」，保持相同的共享密钥与隧道端口；对端无需填写，会自动发现虚拟网内的全部节点
3. 状态显示运行中，「转发对端」里会出现虚拟网内的其它节点
4. 在任意发现工具中刷新即可看到对端设备；若要**直接访问**设备地址，请在设备侧配置「子网代理」共享其网段（广播中继负责发现，子网代理负责连通）

## 排障：已发出很多 / 已收到 0 / 在线对端为空

两端页面都显示运行中，一端「已发出」持续增长、「已收到」一直是 0、「在线对端」是 `-`，说明包发得出去但进不来。按顺序检查：

1. **隧道端口被残留实例占用（最常见）**。Windows 允许多个进程用 `SO_REUSEADDR` 共绑同一个 UDP 端口，但只有最早绑定的那个真正收包。之前手工 / 调试启动过 `broadcast_relay.py` 而没退出，正式中继就只能发不能收。新版本隧道端口改成了**独占绑定**，第二个实例启动会直接报错并给出占用端口的进程；老版本请先结束残留进程（任务管理器里找 `python.exe` / `EasyTier-EUI.exe --broadcast-daemon`），或直接重启客户端。
2. **Windows 防火墙拦了入站 UDP**。中继启动时会自动添加 `EasyTier-EUI Broadcast Relay (UDP <端口>)` 的入站放行规则；没有管理员权限时页面会显示黄色提示与一键放行按钮，也可在管理员 CMD 手动执行：
   `netsh advfirewall firewall add rule name="EasyTier-EUI Broadcast Relay (UDP 15999)" dir=in action=allow protocol=UDP localport=15999 profile=any`
3. **两端共享密钥不一致**。密钥不同时包能到但校验失败，「已丢弃」会增长而「已收到」不涨。
4. **对端没启用中继**。心跳包发出去了，对端没有进程监听该端口，自然没有回包。

定位手段：中继启动日志会打印 `防火墙: ...`；运行中每 60 秒一条摘要，未收到包时会附带防火墙处置建议；`status.json` 里的 `firewall` 字段给出当前放行状态。

## 说明

- 该页面在 Windows / Linux / macOS / fnOS / Android 提供；Android 上中继运行在应用进程内的线程里（不起子进程），无需 root，低端口（<1024）可能因系统权限无法跟随
- Android 要求 EasyTier 以「仅代理虚拟网段」方式运行（默认即是）；若配置了 0.0.0.0/0 全局接管，应用自身会被排除出 VPN，广播中继将无法到达对端
- Windows 建议以管理员运行以启用原始套接字捕获；否则走端口跟随，可能与发现工具争抢端口。Windows 端的原始套接字会为每块网卡开启混杂模式（仅 UDP）才能抓到本机发出的广播
- 通过 GitHub Actions 自行构建 fnOS 包时，如未配置签名证书会产出 `*-unsigned.fpk`（仅供测试，正式安装请使用签名版本）

---

# Universal Broadcast Relay (Layer-2 Discovery)

EasyTier uses a TUN (layer-3) tunnel, so `255.255.255.255` broadcasts, subnet-directed broadcasts and multicast frames cannot cross the virtual network. This release ships a relay that does exactly one thing: **move any UDP broadcast / multicast from the local LAN to the peer LAN and bring device replies back**.

- **Broadcast page**: relays all UDP broadcast / multicast — camera search (SADP / Dahua / ONVIF), SSDP / UPnP / DLNA, mDNS / Bonjour, LLMNR, NetBIOS, printers / NAS, casting, smart home, LAN games and more. No protocol list, no port list
- **Capture chosen automatically**: raw sockets sniff every broadcast / multicast frame (no port limit, also catches unicast replies to broadcasts) when admin / root; otherwise the relay falls back to following local UDP listener ports (≥49152 ephemeral ports skipped, refreshed every 3 s)
- **Automatic LAN adaptation**: joins SSDP / mDNS / LLMNR / SLP multicast groups, syncs newly joined groups, derives subnet-directed broadcast addresses from interface masks
- **Robustness**: HMAC-SHA256 verified tunnel packets with sequence numbers and origin markers, payload de-duplication and replay suppression against loops, fragmentation for oversized broadcasts, per-initiator reply routing in multi-node setups, built-in rate cap against broadcast storms
- **Observability**: capture method, followed port count, multicast / directed broadcast counts, sent / received / replies / dropped counters, online peers, discovered devices and relay log

**Simplified**: configuration is down to four items — enable, start with app, tunnel port (15999), shared secret. Peers are discovered automatically from the EasyTier node list and broadcasts are forwarded to every node in the same virtual network. Protocol presets, capture modes, custom / excluded ports, rate limit, device role, interface selection and source spoofing are gone; old config files are read safely (unknown fields ignored).

Usage: join both ends to the same virtual network and open the Broadcast page, keep the same secret and tunnel port, then enable the relay — peer nodes are discovered from the EasyTier node list automatically, no IP to enter. To actually reach a discovered device, enable Subnet Proxy on the device side.

Notes: available on Windows / Linux / macOS / fnOS / Android. On Android the relay runs in a thread inside the app process (no subprocess, no root); ports below 1024 may not be followable due to system permissions. Without raw-socket capture the relay permanently binds the standard discovery ports (37020 SADP, 3702 ONVIF, 1900 SSDP, 5353 mDNS, 5355 LLMNR, 137/138 NetBIOS, 546 DHCPv6), because the kernel loops locally sent broadcast / multicast back to a socket bound to the same port - the only way to capture a search request sent by another app without root. On Android the tunnel must proxy specific subnets (the default); with 0.0.0.0/0 full-tunnel the app itself is excluded from the VPN and the relay cannot reach peers. When building the fnOS package via GitHub Actions without signing certificates, an `*-unsigned.fpk` is produced for testing only.

**Troubleshooting — a lot sent, 0 received, no online peers**: both sides show running, "sent" keeps growing but "received" stays 0 and "online peers" is `-`, which means packets leave but never arrive. Check in order: (1) the tunnel port is still held by a leftover relay instance — Windows lets several processes bind the same UDP port with `SO_REUSEADDR`, but only the first one receives; the tunnel port is now bound exclusively and a second instance fails with the offending process named, so on older builds just end the stray `broadcast_relay.py` / `--broadcast-daemon` process or restart the client; (2) Windows Firewall blocks inbound UDP — the relay adds the allow rule on start, and the page shows a one-click button plus the manual `netsh advfirewall firewall add rule ...` command when it lacks admin rights; (3) the shared secret differs, in which case "dropped" grows while "received" stays 0; (4) the peer never enabled the relay, so nothing answers the heartbeat.
