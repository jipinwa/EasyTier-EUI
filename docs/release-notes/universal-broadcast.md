# 通用广播中继（二层发现）

> 适用于发布 Release 时填入说明，或复制到「设置 → 关于 → 新版本更新内容」。

## 一句话

EasyTier 是 TUN 三层隧道，`255.255.255.255` 广播、子网定向广播与组播帧原本都无法跨虚拟网。本版本把广播中继升级为**通用**中继：**任意 UDP 广播 / 组播都能跨网**，不再局限于摄像头协议。

## 新增

- **「广播」页面**：跨虚拟网中继任意 UDP 广播与组播，覆盖摄像头、ONVIF、SSDP / UPnP / DLNA、mDNS / Bonjour、LLMNR、NetBIOS、打印机、NAS、投屏、智能家居、Syncthing、Minecraft LAN、Steam 串流发现等场景
- **三种捕获模式**：
  - `自动全端口`（默认）：自动跟随本机 UDP 监听表，端口随发现工具启停动态增减；跨平台、无需管理员
  - `仅预设端口`：只监听所选协议预设与自定义端口，资源占用最低
  - `原始抓包`：直接抓取网卡上全部 UDP 广播 / 组播帧，不受端口限制，还能捕获广播触发的单播应答；需管理员 / root，权限不足自动降级
- **自动适配物理网络**：自动加入 IGMP 组播组（默认含 SSDP / mDNS / LLMNR / SLP 常用组），自动按网卡掩码计算子网定向广播（如 `192.168.1.255`）
- **协议预设分类化**：安防（SADP、大华、ONVIF）、通用发现（SSDP、mDNS、LLMNR、NetBIOS、WSD、SLP）、网络服务（SNMP、DHCP、NTP）、媒体家居（Syncthing、打印机、Sonos）、游戏（Minecraft、Steam），共 19 项，另支持任意自定义端口
- **稳定性与安全**：隧道包 HMAC-SHA256 校验、序号与源节点标记，payload 去重 + 重放抑制防环路；超大广播包自动分片 / 重组；端口排除（默认屏蔽 DNS / DHCP / NTP / SNMP / Syslog）与转发速率上限（默认 500 包/秒）防广播风暴
- **可观测**：页面展示捕获 / 转发 / 重放 / 限速丢弃 / 分片统计、自动端口、在线对端与已发现设备列表、中继日志

## 使用提示

1. 两端加入同一个 EasyTier 虚拟网络，打开「广播」页面
2. 保持相同的共享密钥、隧道端口（默认 15999）与捕获模式；「对端节点」互相填写对方的虚拟 IP（可点「从节点列表填充」）
3. 保持默认 `自动全端口` 即可覆盖任意协议，无需勾选预设；两端点「启动」
4. 在任意发现工具中点击刷新即可看到对端设备；若要**直接访问**设备地址，请在对端配置「子网代理」共享其网段（广播中继负责发现，子网代理负责连通）

## 说明

- 该页面在 Windows / Linux / macOS / fnOS 提供；Android 版本受系统权限与 VPN 服务限制，暂不提供
- Windows 下若发现工具与易组网争抢同一 UDP 端口，可改用「原始抓包」（需管理员）或将中继部署在同网段另一台设备
- 通过 GitHub Actions 自行构建 fnOS 包时，如未配置签名证书会产出 `*-unsigned.fpk`（仅供测试，正式安装请使用签名版本）

---

# Universal Broadcast Relay (Layer-2 Discovery)

EasyTier uses a TUN (layer-3) tunnel, so `255.255.255.255` broadcasts, subnet-directed broadcasts and multicast frames cannot cross the virtual network. This release makes the relay **universal**: **any UDP broadcast / multicast** can now cross the network, not just camera protocols.

- **Broadcast page**: relays any UDP broadcast / multicast — cameras, ONVIF, SSDP / UPnP / DLNA, mDNS / Bonjour, LLMNR, NetBIOS, printers, NAS, casting, smart home, Syncthing, Minecraft LAN, Steam discovery and more
- **Three capture modes**: `Auto (all ports)` follows local UDP listeners dynamically (cross-platform, no admin); `Preset ports only` for lowest overhead; `Raw capture` sniffs every broadcast / multicast frame with no port limitation and can also catch unicast replies (admin / root required, falls back to auto)
- **Automatic LAN adaptation**: joins IGMP multicast groups (SSDP / mDNS / LLMNR / SLP by default) and derives subnet-directed broadcast addresses from interface masks
- **Categorised presets**: security (SADP, Dahua, ONVIF), discovery (SSDP, mDNS, LLMNR, NetBIOS, WSD, SLP), network services (SNMP, DHCP, NTP), media & home (Syncthing, printers, Sonos), gaming (Minecraft, Steam) — 19 entries plus custom ports
- **Robustness**: HMAC-SHA256 verified tunnel packets, sequence numbers and origin markers, payload de-duplication and replay suppression to prevent loops; fragmentation for oversized broadcasts; port exclusions (DNS / DHCP / NTP / SNMP / Syslog by default) and a forward rate limit (500 pkt/s) against broadcast storms
- **Observability**: capture / forward / replay / rate-limited / fragment counters, auto ports, online peers, discovered devices and relay logs

Usage: join both ends to the same virtual network, open the Broadcast page, keep the same secret / tunnel port / capture mode, fill in each other's virtual IP, then start. Keep `Auto (all ports)` to cover any protocol. To actually reach a discovered device, enable Subnet Proxy on the peer side.

Notes: available on Windows / Linux / macOS / fnOS; Android is not supported (system permission and VPN service limits). When building the fnOS package via GitHub Actions without signing certificates, an `*-unsigned.fpk` is produced for testing only.
