#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EasyTier-EUI 通用广播中继 / 二层发现守护进程 (LAN Broadcast Relay)

EasyTier 使用 TUN 三层隧道，虚拟网卡不会转发 255.255.255.255 / 子网定向广播 /
组播帧，因此所有依赖二层广播的局域网协议（摄像头搜索、ONVIF、SSDP/UPnP、
mDNS/Bonjour、LLMNR、NetBIOS、打印机 / NAS / 游戏 / 投屏 / 智能家居发现等）
都无法跨虚拟网工作。

本模块用应用层中继模拟同一个二层广播域，中继的是「任意 UDP 广播与组播」，
不局限于摄像头协议、也不局限于预置端口：

  [局域网设备/搜索端] --任意 UDP 广播--> [EUI 节点 A] ==单播隧道(虚拟 IP)==> [EUI 节点 B] --广播重放--> [对端局域网]
  [搜索端] <--应答注入-- [EUI 节点 A] <=========== 应答回传 ============ [EUI 节点 B] <--设备应答--

三种捕获模式：
  auto    自动发现本机所有 UDP 监听端口并加入捕获，端口随软件启停动态变化（默认，跨平台）
  presets 只监听协议预设 + 自定义端口（省资源，等同旧版行为）
  raw     原始套接字抓取网卡上所有 UDP 广播/组播帧，完全不受端口限制（需管理员/root）

特性：
  * 纯标准库，Windows / Linux / macOS 均可运行，无需 pcap / TAP 驱动
  * 自动定向广播地址与组播组发现，覆盖 255.255.255.255 之外的子网广播
  * 设备应答（广播或单播）回传并在搜索侧重新注入，保留设备真实 IP
  * 隧道包带 HMAC-SHA256 校验、序号、源节点，配合 payload 去重彻底避免广播环路
  * 超大广播包自动分片 / 重组，端口排除与速率限制避免广播风暴
  * 心跳检测对端在线状态，输出状态 JSON 与日志，供 Web UI 展示
  * 可选 Linux raw socket 源地址伪装（spoof_source），让应答的 IP 头也显示为设备真实 IP

独立运行：
  python broadcast_relay.py --config <config.json>
打包环境由主程序入口透传 --broadcast-daemon --config <config.json>。
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import os
import selectors
import socket
import struct
import sys
import time
from collections import OrderedDict

# ---------------------------------------------------------------- 协议常量
MAGIC = b'ETBR'
VERSION = 2
MSG_DISCOVERY = 1   # 本机局域网捕获到的广播/组播发现请求
MSG_RESPONSE = 2    # 设备侧捕获到的设备应答（广播、组播或单播）
MSG_HEARTBEAT = 3   # 节点存活心跳
MSG_FRAGMENT = 4    # 超大广播包分片

# magic, ver, type, node_id, seq, origin_node, src_ip, src_port, dst_ip, dst_port, payload_len
HEADER = struct.Struct('!4sBB8sI8s4sH4sHH')
FRAG_META = struct.Struct('!QHHB')   # frag_id, index, total, 原始消息类型
MAC_LEN = 16
MAX_PACKET = 1400          # 小于 EasyTier 默认 MTU(1380) 量级，避免隧道分片
MAX_PAYLOAD = MAX_PACKET - HEADER.size - MAC_LEN
MAX_FRAG_DATA = MAX_PAYLOAD - FRAG_META.size
MAX_LOCAL_PAYLOAD = 65507       # UDP 载荷理论上限，超出隧道 MTU 的部分自动分片
DEDUP_TTL = 5.0            # 环路去重窗口
INJECT_TTL = 3.0           # 本地重放抑制窗口
RESPONSE_WINDOW = 15.0     # 收到远端发现请求后，允许回传本地设备应答的时间窗
HEARTBEAT_INTERVAL = 10.0
DYNAMIC_TTL = 60.0
MAX_DYNAMIC_SOCKETS = 64
MAX_AUTO_SOCKETS = 256      # 自动端口监听上限
EPHEMERAL_PORT_START = 49152  # IANA 动态/临时端口起点，默认不自动绑定这类高噪声端口
PORT_SCAN_INTERVAL = 3.0    # 自动端口/组播组刷新间隔
FRAG_TTL = 8.0
DEFAULT_SECRET = 'easytier-eui-broadcast'
DEFAULT_TUNNEL_PORT = 15999

# 默认排除的高噪声/高风险系统端口（DHCP、DNS、NTP、Syslog 等）。
# 若用户显式勾选了对应预设或加入自定义端口，则该端口自动放行。
DEFAULT_EXCLUDE_PORTS = [53, 67, 68, 123, 161, 162, 514, 520]
# 标准局域网组播发现组，默认加入以覆盖 SSDP / mDNS / LLMNR / SLP 等任意协议
COMMON_MULTICAST_GROUPS = ['239.255.255.250', '224.0.0.251',
                           '224.0.0.252', '239.255.255.253']

CAPTURE_MODES = [
    {'key': 'auto', 'desc_key': 'broadcast.capture_auto',
     'hint': '自动发现本机所有 UDP 监听端口并随软件启停动态增减，跨平台、无需管理员权限'},
    {'key': 'presets', 'desc_key': 'broadcast.capture_presets',
     'hint': '仅监听所选协议预设与自定义端口，资源占用最低'},
    {'key': 'raw', 'desc_key': 'broadcast.capture_raw',
     'hint': '原始套接字抓取网卡上全部 UDP 广播/组播帧，不受端口限制，需管理员/root 权限'},
]

# 预设只是常用协议的快捷方式（自动加入端口与组播组）；auto / raw 模式覆盖任意端口。
# category: camera 安防 / discovery 通用发现 / network 网络服务 / media 媒体与家居 / game 游戏
PRESET_CATEGORIES = [
    {'key': 'camera', 'name': '安防 / 摄像头'},
    {'key': 'discovery', 'name': '通用设备与服务发现'},
    {'key': 'network', 'name': '网络与系统服务'},
    {'key': 'media', 'name': '媒体 / 打印 / 智能家居'},
    {'key': 'game', 'name': '局域网游戏与工具'},
    {'key': 'custom', 'name': '自定义'},
]
PRESETS = [
    {'key': 'all', 'name': '全部 UDP 广播（自动发现端口）', 'category': 'custom',
     'ports': [], 'groups': [],
     'desc': '不依赖端口清单，自动跟随本机正在监听的 UDP 端口；配合 auto / raw 捕获模式覆盖任意协议'},
    {'key': 'sadp', 'name': '海康威视 SADP / iVMS-4200', 'category': 'camera',
     'ports': [37020], 'groups': ['239.255.255.250'],
     'desc': '海康摄像机、NVR 的 SADP 搜索，UDP 37020 广播 / 239.255.255.250 组播'},
    {'key': 'dahua', 'name': '大华 ConfigTool / 设备搜索', 'category': 'camera',
     'ports': [37810], 'groups': [],
     'desc': '大华摄像机、NVR 设备搜索，UDP 37810 广播'},
    {'key': 'onvif', 'name': 'ONVIF WS-Discovery', 'category': 'camera',
     'ports': [3702], 'groups': ['239.255.255.250'],
     'desc': 'ONVIF 标准设备发现，UDP 3702 组播 239.255.255.250'},
    {'key': 'ssdp', 'name': 'SSDP / UPnP / DLNA', 'category': 'discovery',
     'ports': [1900], 'groups': ['239.255.255.250'],
     'desc': 'UPnP、DLNA、投屏与路由器发现，UDP 1900 组播'},
    {'key': 'mdns', 'name': 'mDNS / Bonjour / Chromecast', 'category': 'discovery',
     'ports': [5353], 'groups': ['224.0.0.251'],
     'desc': 'Apple Bonjour、打印机、NAS、投屏设备发现，UDP 5353 组播 224.0.0.251'},
    {'key': 'llmnr', 'name': 'LLMNR / 本地名称解析', 'category': 'discovery',
     'ports': [5355], 'groups': ['224.0.0.252'],
     'desc': 'Windows 局域网名称解析，UDP 5355 组播 224.0.0.252'},
    {'key': 'netbios', 'name': 'NetBIOS / SMB 邻居发现', 'category': 'discovery',
     'ports': [137, 138], 'groups': [],
     'desc': '网上邻居、Windows 共享主机发现，UDP 137/138 广播'},
    {'key': 'wsd', 'name': 'WS-Discovery / WSD 设备', 'category': 'discovery',
     'ports': [3702], 'groups': ['239.255.255.250'],
     'desc': 'WSD 打印机与扫描仪发现，与 ONVIF 共用 UDP 3702 组播'},
    {'key': 'slp', 'name': 'SLP 服务定位协议', 'category': 'discovery',
     'ports': [427], 'groups': ['239.255.255.253'],
     'desc': '打印机/网络服务定位，UDP 427 组播 239.255.255.253'},
    {'key': 'snmp', 'name': 'SNMP 广播扫描 / 网络设备', 'category': 'network',
     'ports': [161, 162], 'groups': [],
     'desc': '交换机、路由器、UPS 的 SNMP 发现与 Trap（默认端口被排除，勾选后放行）'},
    {'key': 'dhcp', 'name': 'DHCP 广播（谨慎）', 'category': 'network',
     'ports': [67, 68], 'groups': [],
     'desc': '跨网重放 DHCP 请求可能导致地址分配异常，仅在明确需要时启用'},
    {'key': 'ntp', 'name': 'NTP 广播 / 时间同步', 'category': 'network',
     'ports': [123], 'groups': [],
     'desc': 'NTP 广播模式时间同步（默认端口被排除，勾选后放行）'},
    {'key': 'syncthing', 'name': 'Syncthing 本地发现', 'category': 'media',
     'ports': [21027], 'groups': [],
     'desc': 'Syncthing / 部分同步工具局域网节点发现，UDP 21027 广播'},
    {'key': 'printer', 'name': '打印机 / 扫描仪广播搜索', 'category': 'media',
     'ports': [9100, 3289, 8610, 8612], 'groups': [],
     'desc': '部分厂商打印机工具使用的 UDP 广播发现端口'},
    {'key': 'sonos', 'name': 'Sonos / 智能音箱发现', 'category': 'media',
     'ports': [1900, 6969], 'groups': ['239.255.255.250'],
     'desc': '音箱与智能家居设备的 SSDP / 厂商广播发现'},
    {'key': 'minecraft', 'name': 'Minecraft LAN 世界', 'category': 'game',
     'ports': [4445], 'groups': ['224.0.0.251'],
     'desc': 'Minecraft 局域网世界公告，UDP 4445 组播 224.0.0.251'},
    {'key': 'steam', 'name': 'Steam / 局域网串流发现', 'category': 'game',
     'ports': [27036], 'groups': [],
     'desc': 'Steam 家庭串流与部分游戏大厅广播发现端口'},
    {'key': 'custom', 'name': '通用 / 自定义端口', 'category': 'custom',
     'ports': [], 'groups': [],
     'desc': '在「自定义端口」中添加任意其它厂商工具使用的 UDP 端口'},
]
PRESET_MAP = {p['key']: p for p in PRESETS}
CAPTURE_MODE_MAP = {m['key']: m for m in CAPTURE_MODES}

logger = logging.getLogger('broadcast-relay')


# ---------------------------------------------------------------- 工具函数
def _now() -> float:
    return time.time()


def _ip_to_bytes(ip: str) -> bytes:
    try:
        return socket.inet_aton(ip)
    except OSError:
        return b'\x00\x00\x00\x00'


def _bytes_to_ip(raw: bytes) -> str:
    try:
        return socket.inet_ntoa(raw)
    except OSError:
        return '0.0.0.0'


def _hash8(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=8).digest()


def _is_multicast(ip: str) -> bool:
    try:
        import ipaddress
        return ipaddress.ip_address(ip).is_multicast
    except ValueError:
        return False


def local_ipv4s() -> set:
    """收集本机所有 IPv4（含虚拟网卡），用于区分"本机发出"与"外部设备应答"。"""
    ips = {'127.0.0.1', '0.0.0.0'}
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET and a.address:
                    ips.add(a.address)
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('223.5.5.5', 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return ips


def list_interfaces() -> list:
    """供 Web UI 选择物理网卡（返回 IP / 掩码 / 广播地址）。"""
    result = []
    try:
        import psutil
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family != socket.AF_INET or not a.address:
                    continue
                if a.address.startswith('127.'):
                    continue
                broadcast = a.broadcast or ''
                result.append({
                    'name': name, 'ip': a.address,
                    'netmask': a.netmask or '', 'broadcast': broadcast,
                })
    except Exception:
        for ip in sorted(local_ipv4s() - {'127.0.0.1', '0.0.0.0'}):
            result.append({'name': ip, 'ip': ip, 'netmask': '', 'broadcast': ''})
    return result


def explicit_port_set(cfg: dict) -> set:
    """用户显式指定的端口（预设 + 自定义），显式端口不受排除列表限制。"""
    ports = set()
    for key in cfg.get('presets') or []:
        for port in PRESET_MAP.get(key, {}).get('ports', []):
            ports.add(int(port))
    for port in cfg.get('custom_ports') or []:
        try:
            ports.add(int(port))
        except (TypeError, ValueError):
            continue
    return ports


def excluded_ports(cfg: dict) -> set:
    ex = set()
    raw = cfg.get('exclude_ports')
    if raw is None:
        raw = DEFAULT_EXCLUDE_PORTS
    for p in raw or []:
        try:
            ex.add(int(p))
        except (TypeError, ValueError):
            continue
    try:
        ex.add(int(cfg.get('tunnel_port') or DEFAULT_TUNNEL_PORT))
    except (TypeError, ValueError):
        pass
    return ex - explicit_port_set(cfg)


def should_capture_port(cfg: dict, port: int, excluded: set = None) -> bool:
    if not (1 <= int(port) <= 65535):
        return False
    ex = excluded if excluded is not None else excluded_ports(cfg)
    return int(port) not in ex


def resolve_ports(cfg: dict) -> dict:
    """把预设 + 自定义端口展开成 {port: [preset_key, ...]}，并应用端口排除。"""
    out = {}
    for key in cfg.get('presets') or []:
        for port in PRESET_MAP.get(key, {}).get('ports', []):
            out.setdefault(int(port), []).append(key)
    for port in cfg.get('custom_ports') or []:
        try:
            out.setdefault(int(port), []).append('custom')
        except (TypeError, ValueError):
            continue
    ex = excluded_ports(cfg)
    return {p: v for p, v in out.items() if p not in ex}


def groups_for_port(port: int) -> list:
    """按协议预设推断某个端口可能使用的组播组，用于精确重放。"""
    out = []
    for p in PRESETS:
        if int(port) not in [int(x) for x in p['ports']]:
            continue
        for g in p['groups']:
            if g not in out:
                out.append(g)
    return out


def resolve_groups(cfg: dict) -> list:
    groups = []
    for key in cfg.get('presets') or []:
        for g in PRESET_MAP.get(key, {}).get('groups', []):
            if g not in groups:
                groups.append(g)
    for g in cfg.get('multicast_groups') or []:
        if g and g not in groups:
            groups.append(g)
    if cfg.get('auto_groups', True):
        for g in igmp_groups():
            if g not in groups:
                groups.append(g)
    return groups


def udp_listen_ports() -> set:
    """枚举本机所有 UDP 绑定端口。

    任何局域网发现工具都要先 bind 一个 UDP 端口来接收应答，因此自动跟随
    本机 UDP 监听表就等于自动覆盖「任意协议的广播」，无需穷举端口清单。
    """
    ports = set()
    try:
        import psutil
        for c in psutil.net_connections(kind='udp'):
            if c.laddr and getattr(c.laddr, 'port', 0):
                ports.add(int(c.laddr.port))
    except Exception as e:
        logger.debug(f'psutil 枚举 UDP 端口失败: {e}')
    if not ports and sys.platform.startswith('linux'):
        # 无 psutil 时读取 /proc/net/udp 与 /proc/net/udp6 中的本地端口（十六进制）
        for path in ('/proc/net/udp', '/proc/net/udp6'):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if len(parts) > 1 and ':' in parts[1]:
                            ports.add(int(parts[1].rsplit(':', 1)[1], 16))
            except Exception:
                pass
    return {p for p in ports if 1 <= p <= 65535}


def igmp_groups() -> list:
    """Linux 下读取本机已加入的组播组（/proc/net/igmp），让组播也自动覆盖。"""
    groups = []
    if not sys.platform.startswith('linux'):
        return groups
    try:
        with open('/proc/net/igmp', 'r', encoding='utf-8') as f:
            for line in f:
                token = line.strip().split()[0] if line.strip() else ''
                if len(token) == 8:
                    try:
                        raw = bytes.fromhex(token)
                        ip = socket.inet_ntoa(bytes(reversed(raw)))
                        if _is_multicast(ip) and ip not in groups:
                            groups.append(ip)
                    except (ValueError, OSError):
                        pass
    except OSError:
        pass
    return groups


def directed_broadcasts(interfaces: list = None) -> list:
    """根据网卡掩码算出子网定向广播（如 192.168.1.255），补齐 255.255.255.255 之外的广播。"""
    out = []
    ifaces = interfaces if interfaces is not None else list_interfaces()
    for it in ifaces:
        b = it.get('broadcast') or ''
        if b and b not in out and _valid_ipv4(b):
            out.append(b)
        try:
            import ipaddress
            ip = it.get('ip') or ''
            mask = it.get('netmask') or ''
            if ip and mask:
                net = ipaddress.IPv4Network(f'{ip}/{mask}', strict=False)
                bc = str(net.broadcast_address)
                if bc not in out:
                    out.append(bc)
        except Exception:
            pass
    return out


def _valid_ipv4(value: str) -> bool:
    try:
        import ipaddress
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_broadcast_ip(ip: str, directed: list = None) -> bool:
    if ip == '255.255.255.255' or ip == '0.0.0.0':
        return True
    if _is_multicast(ip):
        return True
    return bool(directed and ip in directed)


def parse_ipv4_udp(frame: bytes, link: str) -> dict | None:
    """从以太网帧或裸 IP 包中解析 UDP，供 raw 捕获模式使用。"""
    try:
        ip = frame
        if link == 'eth':
            if len(frame) < 14 or frame[12:14] != b'\x08\x00':
                return None
            ip = frame[14:]
        if len(ip) < 20 or (ip[0] >> 4) != 4 or ip[9] != 17:
            return None
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack('!H', ip[2:4])[0]
        if ihl < 20 or total < ihl + 8:
            return None
        src_ip = socket.inet_ntoa(ip[12:16])
        dst_ip = socket.inet_ntoa(ip[16:20])
        udp = ip[ihl:total]
        if len(udp) < 8:
            return None
        src_port, dst_port, ulen = struct.unpack('!HHH', udp[:6])
        if ulen < 8 or ulen > len(udp):
            ulen = len(udp)
        return {'src_ip': src_ip, 'src_port': src_port, 'dst_ip': dst_ip,
                'dst_port': dst_port, 'payload': udp[8:ulen]}
    except (struct.error, IndexError, OSError):
        return None


class RawCapture:
    """可选原始套接字捕获后端：抓取网卡上所有 UDP 广播/组播帧，不受端口限制。"""

    def __init__(self, interfaces: list = None):
        self.sock = None
        self.link = ''
        self.error = ''
        if sys.platform.startswith('linux'):
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
                s.setblocking(False)
                self.sock, self.link = s, 'eth'
            except Exception as e:
                self.error = f'AF_PACKET 不可用（需 root）: {e}'
        elif sys.platform == 'win32':
            # Windows 的 raw UDP socket 必须 bind 到真实存在的本地 IP；
            # 逐个尝试用户指定网卡 / 本机网卡，最后退回 0.0.0.0（所有接口）。
            candidates = [c for c in (interfaces or [])
                          if _valid_ipv4(c) and not c.startswith('127.')]
            for it in list_interfaces():
                ip = it.get('ip') or ''
                if ip and ip not in candidates and not ip.startswith('127.'):
                    candidates.append(ip)
            candidates.append('0.0.0.0')
            err = ''
            for ip in candidates:
                s = None
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
                    s.bind((ip, 0))
                    s.setblocking(False)
                    try:
                        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                    except OSError:
                        pass
                    self.sock, self.link = s, 'ip'
                    break
                except Exception as e:
                    err = str(e)
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass
            if self.sock is None:
                self.error = f'Windows raw socket 不可用（需管理员）: {err}'
        else:
            self.error = '当前平台不支持标准库 raw 捕获，请使用 auto 模式'
        if self.error:
            logger.warning(self.error)

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


def _atomic_json(path: str, data: dict):
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except Exception as e:
        logger.warning(f'写状态文件失败: {e}')


def _setup_logging(log_file: str, level: str = 'info'):
    logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    logger.handlers.clear()
    fmt = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s', '%Y-%m-%d %H:%M:%S')
    if log_file:
        try:
            os.makedirs(os.path.dirname(log_file), exist_ok=True)
            if os.path.exists(log_file) and os.path.getsize(log_file) > 1024 * 1024:
                os.replace(log_file, log_file + '.1')
            fh = logging.FileHandler(log_file, encoding='utf-8')
            fh.setFormatter(fmt)
            logger.addHandler(fh)
        except Exception as e:
            print(f'日志文件打开失败: {e}', file=sys.stderr)
    if getattr(sys, 'stderr', None) is not None:
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(fmt)
        logger.addHandler(sh)


# ---------------------------------------------------------------- 隧道封包
class Tunnel:
    def __init__(self, cfg: dict):
        self.secret = (cfg.get('secret') or DEFAULT_SECRET).encode('utf-8')
        self.key = hashlib.sha256(self.secret).digest()
        self.node_id = hashlib.blake2b(
            (cfg.get('node_id') or socket.gethostname() + str(os.getpid())).encode(),
            digest_size=8).digest()
        self.seq = 0

    def pack(self, msg_type: int, origin_node: bytes, src_ip: str, src_port: int,
             dst_ip: str, dst_port: int, payload: bytes = b'') -> bytes:
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        header = HEADER.pack(
            MAGIC, VERSION, msg_type, self.node_id, self.seq, origin_node,
            _ip_to_bytes(src_ip), int(src_port) & 0xFFFF,
            _ip_to_bytes(dst_ip), int(dst_port) & 0xFFFF, len(payload))
        body = header + payload
        mac = hmac.new(self.key, body, hashlib.sha256).digest()[:MAC_LEN]
        return body + mac

    def unpack(self, data: bytes) -> dict | None:
        if len(data) < HEADER.size + MAC_LEN:
            return None
        body, mac = data[:-MAC_LEN], data[-MAC_LEN:]
        expect = hmac.new(self.key, body, hashlib.sha256).digest()[:MAC_LEN]
        if not hmac.compare_digest(mac, expect):
            return None
        try:
            (magic, ver, msg_type, node_id, seq, origin_node,
             src_ip, src_port, dst_ip, dst_port, plen) = HEADER.unpack(body[:HEADER.size])
        except struct.error:
            return None
        if magic != MAGIC or ver != VERSION or plen != len(body) - HEADER.size:
            return None
        if msg_type not in (MSG_DISCOVERY, MSG_RESPONSE, MSG_HEARTBEAT, MSG_FRAGMENT):
            return None
        return {
            'type': msg_type, 'node_id': node_id, 'seq': seq, 'origin_node': origin_node,
            'src_ip': _bytes_to_ip(src_ip), 'src_port': src_port,
            'dst_ip': _bytes_to_ip(dst_ip), 'dst_port': dst_port,
            'payload': body[HEADER.size:],
        }


# ---------------------------------------------------------------- 源地址伪装（可选）
class RawInjector:
    """Linux raw socket：构造 IP/UDP 头，让重放应答的源 IP 显示为摄像头真实 IP。
    Windows 无 IP_HDRINCL 语义时自动降级为普通 UDP 单播，不影响功能。"""

    def __init__(self):
        self.sock = None
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        except Exception as e:
            logger.warning(f'源地址伪装不可用，降级为普通 UDP 重放: {e}')
            self.sock = None

    @staticmethod
    def _checksum(data: bytes) -> int:
        if len(data) % 2:
            data += b'\x00'
        total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return (~total) & 0xFFFF

    def send(self, payload: bytes, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> bool:
        if self.sock is None:
            return False
        try:
            udp_len = 8 + len(payload)
            udp = struct.pack('!HHHH', src_port, dst_port, udp_len, 0) + payload
            pseudo = _ip_to_bytes(src_ip) + _ip_to_bytes(dst_ip) + struct.pack('!BBH', 0, 17, udp_len)
            csum = self._checksum(pseudo + udp)
            udp = udp[:6] + struct.pack('!H', csum) + udp[8:]
            total_len = 20 + udp_len
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, int(_now()) & 0xFFFF,
                             0, 32, 17, 0, _ip_to_bytes(src_ip), _ip_to_bytes(dst_ip))
            ip = ip[:10] + struct.pack('!H', self._checksum(ip)) + ip[12:]
            self.sock.sendto(ip + udp, (dst_ip, dst_port))
            return True
        except Exception as e:
            logger.debug(f'raw 注入失败: {e}')
            return False

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


# ---------------------------------------------------------------- 中继引擎
class ListenerCtx:
    def __init__(self, kind: str, port: int, presets: list, created: float = None):
        self.kind = kind              # 'tunnel' | 'tunnel-out' | 'static' | 'dynamic'
        self.port = port
        self.presets = presets or []
        self.created = created or _now()
        self.last_used = self.created


class RelayEngine:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.tunnel = Tunnel(cfg)
        self.role = self._normalize_role(cfg.get('role') or 'auto')
        self.tunnel_port = int(cfg.get('tunnel_port') or DEFAULT_TUNNEL_PORT)
        self.peers = [p.strip() for p in (cfg.get('peers') or []) if p and p.strip()]
        self.broadcast_addr = cfg.get('broadcast_addr') or '255.255.255.255'
        self.capture_mode = cfg.get('capture_mode') or 'auto'
        if self.capture_mode not in CAPTURE_MODE_MAP:
            self.capture_mode = 'auto'
        self.auto_listen_ports = bool(cfg.get('auto_listen_ports', True))
        self.include_ephemeral = bool(cfg.get('include_ephemeral_ports', False))
        self.auto_groups = bool(cfg.get('auto_groups', True))
        self.auto_broadcast = bool(cfg.get('auto_broadcast', True))
        self.groups = resolve_groups(cfg)
        self.port_map = resolve_ports(cfg)
        self.excluded = excluded_ports(cfg)
        self.interfaces = [i for i in (cfg.get('interfaces') or []) if i]
        self.directed = directed_broadcasts() if self.auto_broadcast else []
        self.rate_limit = max(0, int(cfg.get('rate_limit') or 0))
        self.status_file = cfg.get('status_file') or ''
        self.spoof_source = bool(cfg.get('spoof_source'))
        self.local_ips = local_ipv4s()

        self.sel = selectors.DefaultSelector()
        self.sockets = {}             # socket -> ListenerCtx
        self.static_by_port = {}      # port -> socket（预设/自定义）
        self.auto_by_port = {}        # port -> socket（自动发现）
        self.dynamic_by_port = {}     # port -> socket（应答源端口）
        self.tunnel_sock = None
        self.inject_sock = None      # 仅用于本地应答重放的临时端口 socket
        self.inject_port = 0
        self.raw_capture = None
        self.raw_active = False
        self.raw_error = ''
        self.stop_event = None
        self.dedup = OrderedDict()    # (node_id, seq, hash8) / local hash -> ts
        self.injected = OrderedDict() # payload hash -> ts
        self.devices = OrderedDict()  # 'ip:port:preset' -> device dict
        self.peers_online = {}
        self.fragments = OrderedDict()  # frag_id -> {'parts', 'ts', 'meta'}
        self.stats = {k: 0 for k in ('captured', 'forwarded', 'received', 'replayed',
                                     'responses_sent', 'responses_replayed', 'errors',
                                     'dropped', 'rate_limited', 'fragments')}
        self.last_error = ''
        self.last_remote_discovery = 0.0
        self.last_heartbeat = 0.0
        self.last_status_write = 0.0
        self.last_port_scan = 0.0
        self.rate_bucket = [0.0, 0]   # [窗口起始时间, 窗口内已转发包数]
        self.started_at = time.strftime('%Y-%m-%d %H:%M:%S')
        # 最近发起发现请求的远端节点：node_id -> (搜索工具 IP, 端口, 时间戳)
        self.remote_origins = {}
        self.raw = RawInjector() if self.spoof_source else None

    @staticmethod
    def _normalize_role(role: str) -> str:
        # 兼容旧配置中的摄像头侧命名
        return 'device' if role in ('camera', 'device') else role

    # ------------------------------------------------------------ socket 管理
    def _make_udp(self, port: int, join_groups: bool = False) -> socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if sys.platform.startswith('linux') and hasattr(socket, 'SO_REUSEPORT'):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:
            pass
        s.bind(('', port))
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, struct.pack('B', 2))
        except OSError:
            pass
        if self.interfaces:
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                             _ip_to_bytes(self.interfaces[0]))
            except OSError:
                pass
        if join_groups:
            self._join_groups(s)
        s.setblocking(False)
        return s

    def _join_group(self, s: socket, group: str) -> bool:
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         _ip_to_bytes(group) + _ip_to_bytes('0.0.0.0'))
            return True
        except OSError as e:
            logger.debug(f'加入组播组 {group} 失败: {e}')
            return False

    def _join_groups(self, s: socket):
        for g in self.groups:
            self._join_group(s, g)

    def _add_group(self, group: str):
        """运行时发现新组播组，广播加入所有监听 socket。"""
        if group in self.groups or not _is_multicast(group):
            return
        self.groups.append(group)
        for s, ctx in list(self.sockets.items()):
            if ctx.kind in ('static', 'auto'):
                self._join_group(s, group)
        if self.inject_sock:
            self._join_group(self.inject_sock, group)
        logger.info(f'自动加入组播组 {group}')

    def _register(self, s: socket, ctx: ListenerCtx):
        self.sockets[s] = ctx
        self.sel.register(s, selectors.EVENT_READ, ctx)

    def _unregister(self, s: socket):
        try:
            self.sel.unregister(s)
        except Exception:
            pass
        ctx = self.sockets.pop(s, None)
        if ctx is not None:
            for table in (self.static_by_port, self.auto_by_port, self.dynamic_by_port):
                if table.get(ctx.port) is s:
                    table.pop(ctx.port, None)
        try:
            s.close()
        except Exception:
            pass

    def _get_sender(self, port: int) -> socket | None:
        """复用静态监听 socket，或按需创建绑定到原源端口的动态 socket 用于接收设备应答。"""
        if port in self.static_by_port:
            return self.static_by_port[port]
        if port in self.auto_by_port:
            s = self.auto_by_port[port]
            self.sockets[s].last_used = _now()
            return s
        if port in self.dynamic_by_port:
            s = self.dynamic_by_port[port]
            self.sockets[s].last_used = _now()
            return s
        if len(self.dynamic_by_port) >= MAX_DYNAMIC_SOCKETS:
            return None
        try:
            s = self._make_udp(port)
            ctx = ListenerCtx('dynamic', port, ['custom'])
            self._register(s, ctx)
            self.dynamic_by_port[port] = s
            logger.debug(f'创建动态应答 socket: {port}')
            return s
        except OSError as e:
            logger.debug(f'绑定动态源端口 {port} 失败: {e}')
            return None

    # ------------------------------------------------------------ 启动 / 停止
    def start(self):
        self.local_ips = local_ipv4s()
        self.tunnel_sock = self._make_udp(self.tunnel_port)
        self._register(self.tunnel_sock, ListenerCtx('tunnel', self.tunnel_port, []))
        self.inject_sock = self._make_udp(0)
        self.join_groups(self.inject_sock)
        try:
            self.inject_port = self.inject_sock.getsockname()[1]
        except OSError:
            self.inject_port = 0

        for port, presets in sorted(self.port_map.items()):
            try:
                s = self._make_udp(port, join_groups=True)
                self._register(s, ListenerCtx('static', port, presets))
                self.static_by_port[port] = s
            except OSError as e:
                self.stats['errors'] += 1
                self.last_error = f'监听 UDP {port} 失败: {e}'
                logger.error(self.last_error)

        if self.capture_mode == 'raw':
            self._start_raw_capture()
        self._refresh_auto_ports()
        if self.auto_groups:
            self._refresh_auto_groups()

        logger.info('=' * 60)
        logger.info(f'通用广播中继已启动 role={self.role} capture_mode={self.capture_mode} '
                    f'tunnel_port={self.tunnel_port}')
        logger.info(f'本机 IP: {sorted(self.local_ips)}')
        logger.info(f'预设/自定义端口: {sorted(self.port_map)} 自动端口: {sorted(self.auto_by_port)}')
        logger.info(f'组播组: {self.groups} 定向广播: {self.directed}')
        logger.info(f'排除端口: {sorted(self.excluded)} 临时端口: {"包含" if self.include_ephemeral else "忽略"} '
                    f'速率上限: {self.rate_limit or "不限"} 包/秒')
        logger.info(f'对端节点: {self.peers or "(未配置，仅接收)"} 广播地址: {self.broadcast_addr}')
        logger.info('=' * 60)

    def join_groups(self, s: socket):
        """注入 socket 也加入组播组，便于组播应答重放。"""
        for g in self.groups:
            self._join_group(s, g)

    def _start_raw_capture(self):
        self.raw_capture = RawCapture(self.interfaces)
        self.raw_active = bool(self.raw_capture.sock)
        if self.raw_active:
            self._register(self.raw_capture.sock, ListenerCtx('raw', 0, ['all']))
            logger.info(f'raw 捕获已启用 ({self.raw_capture.link})')
        else:
            self.raw_error = self.raw_capture.error or 'raw 捕获不可用'
            self.last_error = self.raw_error
            self.stats['errors'] += 1
            logger.error(f'raw 捕获不可用，自动降级为 auto 端口捕获: {self.raw_error}')
            self.capture_mode = 'auto'

    def _refresh_auto_ports(self):
        """自动跟踪本机 UDP 监听端口，实现「任意协议广播」覆盖。"""
        if self.capture_mode != 'auto' or not self.auto_listen_ports:
            return
        try:
            ports = udp_listen_ports()
        except Exception as e:
            logger.debug(f'枚举 UDP 监听端口失败: {e}')
            return
        occupied = (set(self.static_by_port) | set(self.auto_by_port)
                    | set(self.dynamic_by_port) | {self.tunnel_port, self.inject_port})
        for p in sorted(ports):
            if p in occupied or len(self.auto_by_port) >= MAX_AUTO_SOCKETS:
                continue
            if not should_capture_port(self.cfg, p, self.excluded):
                continue
            if not self.include_ephemeral and p >= EPHEMERAL_PORT_START:
                continue
            try:
                s = self._make_udp(p, join_groups=True)
                self._register(s, ListenerCtx('auto', p, ['all']))
                self.auto_by_port[p] = s
                logger.info(f'自动监听 UDP {p}')
            except OSError as e:
                logger.debug(f'自动监听 UDP {p} 失败: {e}')
        for p in [x for x in self.auto_by_port if x not in ports]:
            s = self.auto_by_port.get(p)
            if s is not None:
                self._unregister(s)
                logger.info(f'自动监听 UDP {p} 已释放')

    def _refresh_auto_groups(self):
        for g in igmp_groups():
            self._add_group(g)
        if self.auto_broadcast:
            self.directed = directed_broadcasts()

    def stop(self):
        for s in list(self.sockets.keys()):
            self._unregister(s)
        if self.inject_sock:
            try:
                self.inject_sock.close()
            except Exception:
                pass
            self.inject_sock = None
        try:
            self.sel.close()
        except Exception:
            pass
        if self.raw:
            self.raw.close()
        if self.raw_capture:
            self.raw_capture.close()
        self._write_status(force=True, running=False)
        logger.info('广播中继已停止')

    def run(self):
        import signal
        self.stop_event = stop_event = __import__('threading').Event()

        def _on_signal(signum, frame):
            stop_event.set()
        for sig in ('SIGINT', 'SIGTERM'):
            try:
                signal.signal(getattr(signal, sig), _on_signal)
            except (ValueError, AttributeError, OSError):
                pass

        try:
            self.start()
            while not stop_event.is_set():
                try:
                    events = self.sel.select(0.5)
                    for key, _ in events:
                        ctx = key.data
                        try:
                            data, addr = key.fileobj.recvfrom(65535)
                        except (BlockingIOError, InterruptedError, OSError):
                            continue
                        if ctx.kind == 'tunnel':
                            self._handle_tunnel(data, addr)
                        elif ctx.kind == 'raw':
                            self._handle_raw_frame(data)
                        else:
                            self._handle_local(data, addr, ctx)
                except OSError as e:
                    self.stats['errors'] += 1
                    self.last_error = str(e)
                    logger.warning(f'select 异常: {e}')
                self._heartbeat()
                self._cleanup()
                self._periodic_scan()
                self._write_status()
        except Exception as e:
            self.last_error = str(e)
            logger.exception(f'中继主循环异常: {e}')
        finally:
            self.stop()

    # ------------------------------------------------------------ 去重 / 清理
    def _seen(self, key, ttl=DEDUP_TTL) -> bool:
        now = _now()
        if key in self.dedup:
            if now - self.dedup[key] < ttl:
                return True
        self.dedup[key] = now
        self.dedup.move_to_end(key)
        while len(self.dedup) > 4096:
            self.dedup.popitem(last=False)
        return False

    def _mark_injected(self, payload: bytes):
        self.injected[_hash8(payload)] = _now()
        self.injected.move_to_end(_hash8(payload))
        while len(self.injected) > 2048:
            self.injected.popitem(last=False)

    def _was_injected(self, payload: bytes) -> bool:
        h = _hash8(payload)
        ts = self.injected.get(h)
        return bool(ts and _now() - ts < INJECT_TTL)

    def _cleanup(self):
        now = _now()
        for cache, ttl in ((self.dedup, DEDUP_TTL), (self.injected, INJECT_TTL)):
            while cache and now - next(iter(cache.values())) > ttl:
                cache.popitem(last=False)
        for port, s in list(self.dynamic_by_port.items()):
            ctx = self.sockets.get(s)
            if ctx is None or now - ctx.last_used > DYNAMIC_TTL:
                self.dynamic_by_port.pop(port, None)
                self._unregister(s)
        for node_id, (_, _, ts) in list(self.remote_origins.items()):
            if now - ts > RESPONSE_WINDOW:
                self.remote_origins.pop(node_id, None)
        for fid, ent in list(self.fragments.items()):
            if now - ent['ts'] > FRAG_TTL:
                self.fragments.pop(fid, None)

    def _periodic_scan(self):
        if _now() - self.last_port_scan < PORT_SCAN_INTERVAL:
            return
        self.last_port_scan = _now()
        try:
            self.local_ips = local_ipv4s()
            self._refresh_auto_ports()
            if self.auto_groups:
                self._refresh_auto_groups()
        except Exception as e:
            logger.debug(f'自动端口/组播刷新失败: {e}')

    def _rate_ok(self) -> bool:
        if self.rate_limit <= 0:
            return True
        now = _now()
        if now - self.rate_bucket[0] >= 1.0:
            self.rate_bucket = [now, 0]
        if self.rate_bucket[1] >= self.rate_limit:
            self.stats['rate_limited'] += 1
            return False
        self.rate_bucket[1] += 1
        return True

    def _heartbeat(self):
        if _now() - self.last_heartbeat < HEARTBEAT_INTERVAL:
            return
        self.last_heartbeat = _now()
        self.local_ips = local_ipv4s()
        for peer in self.peers:
            self._send_tunnel(peer, self.tunnel.pack(MSG_HEARTBEAT, self.tunnel.node_id,
                                                     '0.0.0.0', 0, '0.0.0.0', 0),
                              count_rate=False)
        for peer, ts in list(self.peers_online.items()):
            if _now() - ts > HEARTBEAT_INTERVAL * 3.5:
                self.peers_online.pop(peer, None)

    def _send_tunnel(self, peer: str, packet: bytes, count_rate: bool = True):
        if self.tunnel_sock is None:
            return
        if count_rate and not self._rate_ok():
            return
        try:
            self.tunnel_sock.sendto(packet, (peer, self.tunnel_port))
            self.stats['forwarded'] += 1
        except OSError as e:
            self.stats['errors'] += 1
            self.last_error = f'发送到 {peer}:{self.tunnel_port} 失败: {e}'
            logger.debug(self.last_error)

    def _send_message(self, peer: str, msg_type: int, origin_node: bytes,
                      src_ip: str, src_port: int, dst_ip: str, dst_port: int,
                      payload: bytes):
        """发送一条逻辑消息；超过隧道 MTU 时自动分片。"""
        if len(payload) <= MAX_PAYLOAD:
            self._send_tunnel(peer, self.tunnel.pack(
                msg_type, origin_node, src_ip, src_port, dst_ip, dst_port, payload))
            return
        count = (len(payload) + MAX_FRAG_DATA - 1) // MAX_FRAG_DATA
        if count > 255 or count < 1:
            self.stats['dropped'] += 1
            return
        fid = int.from_bytes(_hash8(payload + struct.pack('!I', self.tunnel.seq)), 'big')
        for i in range(count):
            chunk = FRAG_META.pack(fid, i, count, msg_type) + \
                payload[i * MAX_FRAG_DATA:(i + 1) * MAX_FRAG_DATA]
            self._send_tunnel(peer, self.tunnel.pack(
                MSG_FRAGMENT, origin_node, src_ip, src_port, dst_ip, dst_port, chunk))
            self.stats['fragments'] += 1
        logger.debug(f'广播包分片发送 {len(payload)}B -> {count} 片')

    def _broadcast_message(self, msg_type: int, origin_node: bytes,
                           src_ip: str, src_port: int, dst_ip: str, dst_port: int,
                           payload: bytes):
        for peer in self.peers:
            self._send_message(peer, msg_type, origin_node, src_ip, src_port,
                               dst_ip, dst_port, payload)

    def _assemble_fragment(self, msg: dict) -> dict | None:
        p = msg['payload']
        if len(p) < FRAG_META.size:
            return None
        fid, idx, total, orig_type = FRAG_META.unpack(p[:FRAG_META.size])
        if not (1 <= total <= 255) or idx >= total or orig_type not in (MSG_DISCOVERY, MSG_RESPONSE):
            return None
        ent = self.fragments.get(fid)
        if ent is None:
            ent = {'parts': {}, 'ts': _now(), 'meta': msg}
            self.fragments[fid] = ent
            self.fragments.move_to_end(fid)
            while len(self.fragments) > 64:
                self.fragments.popitem(last=False)
        ent['ts'] = _now()
        ent['parts'][idx] = p[FRAG_META.size:]
        if len(ent['parts']) < total:
            return None
        self.fragments.pop(fid, None)
        full = b''.join(ent['parts'][i] for i in range(total))
        out = dict(ent['meta'])
        out['type'] = orig_type
        out['payload'] = full
        logger.debug(f'广播包分片重组完成 {total} 片 / {len(full)}B')
        return out

    # ------------------------------------------------------------ 本地包处理
    def _handle_raw_frame(self, frame: bytes):
        """raw 捕获模式：解析任意 UDP 帧，只处理广播/组播与设备单播应答。"""
        pkt = parse_ipv4_udp(frame, self.raw_capture.link if self.raw_capture else '')
        if pkt is None:
            return
        self.stats['captured'] += 1
        if not should_capture_port(self.cfg, pkt['dst_port'], self.excluded):
            self.stats['dropped'] += 1
            return
        payload = pkt['payload']
        if not payload or self._was_injected(payload):
            return
        dst_ip, src_ip = pkt['dst_ip'], pkt['src_ip']
        if is_broadcast_ip(dst_ip, self.directed):
            # _handle_local 内部统一负责去重与转发
            ctx = ListenerCtx('raw', pkt['dst_port'], ['all'])
            self._handle_local(payload, (src_ip, pkt['src_port']), ctx, dst_ip=dst_ip)
        elif dst_ip in self.local_ips and src_ip not in self.local_ips:
            # 广播发现触发的单播应答，只有 raw 模式能看到（端口绑定模式收不到）
            if self._seen(('local', _hash8(payload)), ttl=2.0):
                return
            self._relay_response(payload, src_ip, pkt['src_port'], pkt['dst_port'], 'raw')

    def _handle_local(self, data: bytes, addr, ctx: ListenerCtx, dst_ip: str = None):
        if not data or len(data) > MAX_LOCAL_PAYLOAD:
            self.stats['dropped'] += 1
            return
        src_ip, src_port = addr[0], addr[1]
        self.stats['captured'] += 1
        ctx.last_used = _now()
        if not should_capture_port(self.cfg, ctx.port, self.excluded):
            self.stats['dropped'] += 1
            return
        # 本地重放出去的包不能再被当成新广播转发（环路抑制）
        if self._was_injected(data):
            return
        h = _hash8(data)
        if self._seen(('local', h), ttl=2.0):
            return

        if src_ip in self.local_ips:
            # 本机（任意搜索/发现工具或本机重放者）发出的广播、组播发现包
            if self.role in ('auto', 'client'):
                target = dst_ip or self._guess_dst_ip(ctx)
                self._broadcast_message(
                    MSG_DISCOVERY, self.tunnel.node_id, src_ip, src_port,
                    target, ctx.port, data)
                logger.debug(f'转发广播发现包 {src_ip}:{src_port} -> {target}:{ctx.port} ({len(data)}B)')
            return

        # 外部设备发出的包：记录设备并按需回传应答
        preset = (ctx.presets or ['custom'])[0]
        self._relay_response(data, src_ip, src_port, ctx.port, preset)

    def _relay_response(self, data: bytes, src_ip: str, src_port: int,
                        dst_port: int, preset: str):
        self._record_device(src_ip, src_port, dst_port, preset)
        if self.role not in ('auto', 'device') or not self.remote_origins:
            return
        if _now() - self.last_remote_discovery > RESPONSE_WINDOW:
            return
        # 逐个定向回传给最近发起过搜索的节点，多节点场景下不会串答
        for node_id, (tool_ip, tool_port, ts) in list(self.remote_origins.items()):
            if _now() - ts > RESPONSE_WINDOW:
                continue
            self._broadcast_message(
                MSG_RESPONSE, node_id, src_ip, src_port, tool_ip, tool_port, data)
            self.stats['responses_sent'] += 1
            logger.debug(f'回传设备应答 {src_ip}:{src_port} -> {node_id.hex()[:8]} ({len(data)}B)')

    def _guess_dst_ip(self, ctx: ListenerCtx) -> str:
        """按监听端口所属预设推断原始广播/组播目的地址，供对端精确重放。"""
        for key in ctx.presets or []:
            groups = PRESET_MAP.get(key, {}).get('groups') or []
            if groups:
                return groups[0]
        return self.broadcast_addr

    def _record_device(self, ip: str, src_port: int, dst_port: int, preset: str):
        key = f'{ip}:{dst_port}:{preset}'
        self.devices[key] = {
            'ip': ip, 'src_port': src_port, 'port': dst_port,
            'preset': preset, 'last_seen': time.strftime('%Y-%m-%d %H:%M:%S'),
        }
        self.devices.move_to_end(key)
        while len(self.devices) > 200:
            self.devices.popitem(last=False)

    # ------------------------------------------------------------ 隧道包处理
    def _handle_tunnel(self, data: bytes, addr):
        self.stats['received'] += 1
        peer_ip, peer_port = addr[0], addr[1]
        if self.peers and peer_ip not in self.peers and peer_ip not in self.local_ips:
            self.stats['dropped'] += 1
            return
        msg = self.tunnel.unpack(data)
        if msg is None:
            self.stats['dropped'] += 1
            logger.debug(f'丢弃非法隧道包 from {peer_ip}')
            return
        self.peers_online[peer_ip] = _now()
        if msg['type'] == MSG_HEARTBEAT:
            return
        if self._seen(('tunnel', msg['node_id'], msg['seq'], _hash8(msg['payload']))):
            return
        if msg['type'] == MSG_FRAGMENT:
            msg = self._assemble_fragment(msg)
            if msg is None:
                return
            if self._seen(('reasm', msg['node_id'], _hash8(msg['payload']))):
                return
        if msg['type'] == MSG_DISCOVERY:
            if self.role in ('auto', 'device'):
                self.last_remote_discovery = _now()
                self.remote_origins[msg['node_id']] = (msg['src_ip'], msg['src_port'], _now())
                self._replay(msg, is_response=False)
        elif msg['type'] == MSG_RESPONSE:
            if msg['origin_node'] != self.tunnel.node_id:
                return
            if self.role in ('auto', 'client'):
                self._record_device(msg['src_ip'], msg['src_port'], msg['dst_port'], 'remote')
                self._replay(msg, is_response=True)

    # ------------------------------------------------------------ 本地重放
    def _replay(self, msg: dict, is_response: bool):
        payload = msg['payload']
        if not payload:
            return
        self._mark_injected(payload)
        self.stats['replayed'] += 1
        if is_response:
            self.stats['responses_replayed'] += 1

        # 应答需要送回搜索工具的监听端口；发现请求需要送回原来的目标端口
        if is_response:
            target_port = msg['dst_port'] or msg['src_port']
            targets = []
            if msg['dst_ip'] not in ('0.0.0.0', '255.255.255.255', '127.0.0.1'):
                targets.append(msg['dst_ip'])
            targets += ['127.0.0.1', self.broadcast_addr] + self.directed
            targets = list(dict.fromkeys(targets))
            if self.spoof_source and self.raw and msg['src_ip'] not in ('0.0.0.0',):
                for dst in targets:
                    if self.raw.send(payload, msg['src_ip'], msg['src_port'], dst, target_port):
                        continue
                    self._send_local(payload, dst, target_port, sock=self.inject_sock)
                return
            for dst in targets:
                self._send_local(payload, dst, target_port, sock=self.inject_sock)
            return

        target_port = msg['dst_port']
        dst_ip = msg['dst_ip']
        sender = self._get_sender(msg['src_port'])
        if sender is None:
            sender = self.static_by_port.get(target_port) or self.auto_by_port.get(target_port)
        # 精确重放原始目的地址（组播组或子网定向广播），并补齐全局广播与各子网广播
        targets = []
        if dst_ip not in ('0.0.0.0', '255.255.255.255'):
            targets.append(dst_ip)
        targets += [self.broadcast_addr] + self.directed
        if not _is_multicast(dst_ip):
            # 端口绑定模式无法获知原始组播目的地址，按协议预设补齐常用组播组
            targets += groups_for_port(target_port)
        for dst in dict.fromkeys(targets):
            self._send_local(payload, dst, target_port, sock=sender)

    def _send_local(self, payload: bytes, dst_ip: str, dst_port: int,
                    src_port: int = 0, sock: socket = None):
        if dst_port <= 0:
            return
        s = sock
        if s is None:
            s = self._get_sender(src_port or dst_port) or self.static_by_port.get(dst_port)
        if s is None:
            try:
                s = self._make_udp(0)
                try:
                    s.sendto(payload, (dst_ip, dst_port))
                finally:
                    s.close()
            except OSError as e:
                self.stats['errors'] += 1
                self.last_error = f'本地重放失败 {dst_ip}:{dst_port}: {e}'
            return
        try:
            s.sendto(payload, (dst_ip, dst_port))
        except OSError as e:
            self.stats['errors'] += 1
            self.last_error = f'本地重放失败 {dst_ip}:{dst_port}: {e}'
            logger.debug(self.last_error)

    # ------------------------------------------------------------ 状态输出
    def _write_status(self, force=False, running=True):
        if not self.status_file:
            return
        if not force and _now() - self.last_status_write < 1.0:
            return
        self.last_status_write = _now()
        _atomic_json(self.status_file, {
            'running': running,
            'pid': os.getpid(),
            'started_at': self.started_at,
            'role': self.role,
            'tunnel_port': self.tunnel_port,
            'capture_mode': self.capture_mode,
            'raw_active': self.raw_active,
            'raw_error': self.raw_error,
            'listen_ports': sorted(set(self.port_map) | set(self.auto_by_port)),
            'preset_ports': sorted(self.port_map),
            'auto_ports': sorted(self.auto_by_port),
            'include_ephemeral_ports': self.include_ephemeral,
            'presets': self.cfg.get('presets') or [],
            'multicast_groups': self.groups,
            'broadcast_addr': self.broadcast_addr,
            'directed_broadcasts': self.directed,
            'excluded_ports': sorted(self.excluded),
            'rate_limit': self.rate_limit,
            'peers': self.peers,
            'peers_online': {ip: int(ts) for ip, ts in self.peers_online.items()},
            'stats': dict(self.stats),
            'devices': list(self.devices.values()),
            'last_error': self.last_error,
            'updated_at': time.strftime('%Y-%m-%d %H:%M:%S'),
        })


# ---------------------------------------------------------------- CLI
DEFAULT_CONFIG = {
    'enabled': False,
    'autostart': False,
    'role': 'auto',
    'capture_mode': 'auto',
    'auto_listen_ports': True,
    'include_ephemeral_ports': False,
    'auto_groups': True,
    'auto_broadcast': True,
    'tunnel_port': DEFAULT_TUNNEL_PORT,
    'secret': '',
    'peers': [],
    'broadcast_addr': '255.255.255.255',
    'multicast_groups': list(COMMON_MULTICAST_GROUPS),
    'presets': ['all'],
    'custom_ports': [],
    'exclude_ports': list(DEFAULT_EXCLUDE_PORTS),
    'rate_limit': 500,
    'interfaces': [],
    'spoof_source': False,
    'log_level': 'info',
}


def load_config(path: str) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            cfg.update(json.load(f) or {})
    except FileNotFoundError:
        pass
    return cfg


def main(argv=None):
    parser = argparse.ArgumentParser(description='EasyTier-EUI 广播中继')
    parser.add_argument('--config', required=True, help='配置文件绝对路径 (JSON)')
    parser.add_argument('--broadcast-daemon', action='store_true', help='打包主程序透传标记')
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    _setup_logging(cfg.get('log_file') or '', cfg.get('log_level') or 'info')
    mode = cfg.get('capture_mode') or 'auto'
    if mode == 'presets' and not resolve_ports(cfg):
        logger.error('仅预设模式未配置任何监听端口，请选择协议预设、添加自定义端口或改用 auto / raw 模式')
        return 2
    engine = RelayEngine(cfg)
    engine.run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
