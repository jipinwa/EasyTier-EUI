# 通用广播中继（二层发现）

> 适用于发布 Release 时填入说明，或复制到「设置 → 关于 → 新版本更新内容」。

## 一句话

EasyTier 是 TUN 三层隧道，`255.255.255.255` 广播、子网定向广播与组播帧原本都无法跨虚拟网。本版本提供一个只做一件事的广播中继：**把本机局域网的任意 UDP 广播 / 组播搬到对端局域网，再把设备应答搬回来**。

## 新增

- **「广播」页面**：中继所有 UDP 广播与组播，覆盖摄像头搜索（SADP / 大华 / ONVIF）、SSDP / UPnP / DLNA、mDNS / Bonjour、LLMNR、NetBIOS、打印机 / NAS、投屏与智能家居、局域网游戏等，不区分协议、不需要端口清单
- **捕获方式自动选择**：
  - 有管理员 / root 权限时用原始套接字抓取网卡上全部 UDP 广播 / 组播帧，不受端口限制，还能捕获广播触发的单播应答
  - 无权限时自动退回端口跟随：枚举本机 UDP 监听端口（忽略 ≥49152 的临时端口）并每 3 秒刷新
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

## 说明

- 该页面在 Windows / Linux / macOS / fnOS / Android 提供；Android 上中继运行在应用进程内的线程里（不起子进程），无需 root，低端口（<1024）可能因系统权限无法跟随
- Windows 建议以管理员运行以启用原始套接字捕获；否则走端口跟随，可能与发现工具争抢端口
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

Notes: available on Windows / Linux / macOS / fnOS / Android. On Android the relay runs in a thread inside the app process (no subprocess, no root); ports below 1024 may not be followable due to system permissions. When building the fnOS package via GitHub Actions without signing certificates, an `*-unsigned.fpk` is produced for testing only.
