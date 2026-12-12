#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""EasyTier-EUI 广播中继守护进程（中继所有 UDP 广播 / 组播）

EasyTier 是 TUN 三层隧道，虚拟网卡不转发 255.255.255.255 广播、子网定向广播
和组播帧，所以所有依赖二层广播的局域网发现协议（摄像头搜索、ONVIF、SSDP/UPnP、
mDNS/Bonjour、LLMNR/NetBIOS、打印机、NAS、投屏、智能家居、局域网游戏……）
都无法跨虚拟网发现设备。

本模块只做一件事：把本机局域网的任意 UDP 广播 / 组播搬到对端局域网，再把对端
设备的应答搬回来，模拟同一个二层广播域。

  [搜索工具] --广播--> [节点A] ==单播隧道==> [节点B] --广播--> [设备]
  [搜索工具] <--应答注入-- [节点A] <=== 应答回传 === [节点B] <--设备应答--

不区分协议、不需要端口清单、不需要勾选预设：
  * 原始套接字（Linux AF_PACKET / Windows SOCK_RAW）抓取网卡上全部 UDP 广播帧
  * 没有权限时自动退回「端口跟随」：枚举本机 UDP 监听端口逐个捕获
  * 自动加入本机已加入的组播组，自动计算各网卡子网定向广播
  * 隧道包 HMAC-SHA256 校验 + payload 去重，避免广播环路；超 MTU 自动分片重组
  * 心跳维持对端在线状态，状态 JSON 与日志供 Web UI 展示

独立运行：
  python broadcast_relay.py --config <config.json>
打包环境由主程序入口透传 --broadcast-daemon --config <config.json>。
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import OrderedDict

# ---------------------------------------------------------------- 协议常量
MAGIC = b'ETBR'
VERSION = 3
MSG_DISCOVERY = 1   # 本机捕获到的广播 / 组播请求
MSG_RESPONSE = 2    # 设备侧捕获到的应答（广播、组播或单播）
MSG_HEARTBEAT = 3   # 节点存活
MSG_FRAGMENT = 4    # 超大广播包分片

# magic, ver, type, node_id, seq, origin_node, src_ip, src_port, dst_ip, dst_port, payload_len
HEADER = struct.Struct('!4sBB8sI8s4sH4sHH')
FRAG_META = struct.Struct('!QHHB')   # frag_id, index, total, 原始消息类型
MAC_LEN = 16
MAX_PACKET = 1400           # 小于 EasyTier 默认 MTU，避免隧道二次分片
MAX_PAYLOAD = MAX_PACKET - HEADER.size - MAC_LEN
MAX_FRAG_DATA = MAX_PAYLOAD - FRAG_META.size
MAX_LOCAL_PAYLOAD = 65507
DEDUP_TTL = 5.0
INJECT_TTL = 3.0
RESPONSE_WINDOW = 20.0      # 收到远端搜索请求后允许回传设备应答的时间窗
HEARTBEAT_INTERVAL = 10.0
DYNAMIC_TTL = 60.0
MAX_DYNAMIC_SOCKETS = 64
MAX_PORT_SOCKETS = 256      # 端口跟随上限
EPHEMERAL_START = 49152     # 临时端口起点：这类端口噪声大且多为其它程序私有，不跟随
PORT_SCAN_INTERVAL = 3.0
FRAG_TTL = 8.0
RATE_LIMIT = 1000           # 每秒最多转发包数，防广播风暴（固定值，不暴露配置）
DEFAULT_SECRET = 'easytier-eui-broadcast'
DEFAULT_TUNNEL_PORT = 15999

# 标准局域网组播发现组，无论如何都加入
COMMON_MULTICAST_GROUPS = ['239.255.255.250', '224.0.0.251',
                           '224.0.0.252', '239.255.255.253']

# 没有原始套接字时（Android / 非管理员 Windows）主动绑定的标准发现端口。
# 内核会把本机发出的广播 / 组播回环给同样绑定该端口的 socket，这是无 root
# 环境下唯一能抓到「本机搜索请求」的办法（否则只能看到发往本机的包）。
FIXED_DISCOVERY_PORTS = [37020,   # 海康 SADP / 大华等私有发现协议
                         3702,    # ONVIF / WS-Discovery
                         1900,    # SSDP / UPnP
                         5353,    # mDNS
                         5355,    # LLMNR
                         137, 138,  # NetBIOS 名称 / 数据报
                         546]     # DHCPv6 客户端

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


def _valid_ipv4(value: str) -> bool:
    try:
        import ipaddress
        return isinstance(ipaddress.ip_address(str(value)), ipaddress.IPv4Address)
    except ValueError:
        return False


_CGNAT = ipaddress.ip_network('100.64.0.0/10')


def android_bind_tunnel_socket(sock) -> str:
    """安卓：把隧道 socket 显式绑到当前 VPN 网络。

    安卓 socket 默认锁在「创建时的默认网络」；EasyTier 每次重建虚拟网卡都会换默认
    网络，旧 socket 再往 172.16.x.x 发送会被 netd 拒绝（EPERM）。绑定到 VPN 的
    Network 后只要网络还在就一直可发；同时把「是否被排除在 VPN 外」暴露出来。
    """
    try:
        from java import jclass          # 仅 Chaquopy 环境存在
    except Exception:
        return ''
    try:
        MainActivity = jclass('com.github.u710850609.easytiereui.MainActivity')
        msg = str(MainActivity.bindSocketToVpn(sock.fileno()))
    except Exception as e:
        logger.warning(f'绑定 VPN 网络失败: {e}')
        return f'error: {e}'
    if msg != 'ok':
        logger.warning(f'隧道 socket 未绑定到 VPN 网络: {msg}')
    else:
        logger.info('隧道 socket 已绑定到 VPN 网络')
    return msg


def android_net_diag(peer: str, port: int) -> str:
    """安卓一次性网络体检：sdk/target/vpn 网络数/是否全局代理/本地网络权限/UDP 探测。"""
    try:
        from java import jclass
    except Exception:
        return ''
    try:
        MainActivity = jclass('com.github.u710850609.easytiereui.MainActivity')
        return str(MainActivity.androidNetDiag(peer, int(port)))
    except Exception as e:
        return f'diag-error: {e}'


def is_private_ip(ip: str) -> bool:
    """局域网地址判定：用于过滤 DNS 等公网单播流量，避免污染设备列表。"""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    if addr.version != 4 or addr.is_loopback:
        return False
    return bool(addr.is_private or addr.is_link_local or addr in _CGNAT)


def local_ipv4s() -> set:
    """本机 IPv4（含虚拟网卡），用于区分「本机发出」与「外部设备应答」。"""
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
    return ips


def list_interfaces() -> list:
    """本机网卡（IP / 掩码 / 广播地址），用于计算子网定向广播。"""
    result = []
    try:
        import psutil
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family != socket.AF_INET or not a.address:
                    continue
                if a.address.startswith('127.'):
                    continue
                result.append({'name': name, 'ip': a.address,
                               'netmask': a.netmask or '',
                               'broadcast': a.broadcast or ''})
    except Exception:
        for ip in sorted(local_ipv4s() - {'127.0.0.1', '0.0.0.0'}):
            result.append({'name': ip, 'ip': ip, 'netmask': '', 'broadcast': ''})
    return result


def directed_broadcasts() -> list:
    """子网定向广播（如 192.168.1.255），补齐 255.255.255.255 之外的广播。"""
    out = []
    for it in list_interfaces():
        b = it.get('broadcast') or ''
        if b and b not in out and _valid_ipv4(b):
            out.append(b)
        try:
            import ipaddress
            ip, mask = it.get('ip') or '', it.get('netmask') or ''
            if ip and mask:
                bc = str(ipaddress.IPv4Network(f'{ip}/{mask}', strict=False).broadcast_address)
                if bc not in out:
                    out.append(bc)
        except Exception:
            pass
    return out


def udp_listen_ports() -> set:
    """枚举本机所有 UDP 绑定端口。

    任何局域网发现工具都必须 bind 一个 UDP 端口才能收到应答，跟着本机 UDP
    监听表走，就等价于自动覆盖「任意协议的广播」，不需要端口清单。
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
    """Linux 下读取本机已加入的组播组，让组播自动覆盖。"""
    groups = []
    if not sys.platform.startswith('linux'):
        return groups
    try:
        with open('/proc/net/igmp', 'r', encoding='utf-8') as f:
            for line in f:
                token = line.strip().split()[0] if line.strip() else ''
                if len(token) == 8:
                    try:
                        ip = socket.inet_ntoa(bytes(reversed(bytes.fromhex(token))))
                        if _is_multicast(ip) and ip not in groups:
                            groups.append(ip)
                    except (ValueError, OSError):
                        pass
    except OSError:
        pass
    return groups


def is_broadcast_ip(ip: str, directed: list = None) -> bool:
    if ip in ('255.255.255.255', '0.0.0.0'):
        return True
    if _is_multicast(ip):
        return True
    return bool(directed and ip in directed)


def parse_ipv4_udp(frame: bytes, link: str) -> dict | None:
    """从以太网帧或裸 IP 包里解析 UDP。"""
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
    """原始套接字捕获：抓网卡上所有 UDP 广播 / 组播帧，不受端口限制。

    Windows 上 `SOCK_RAW/IPPROTO_UDP` 默认只能收到「发往本机」的包，收不到本机
    自身发出的广播 / 组播——而摄像头搜索（SADP / ONVIF）、SSDP、mDNS 的请求恰恰
    是本机发出的。因此这里为每块网卡单独开一个 socket 并启用 SIO_RCVALL
    混杂模式，才能拿到出站副本。Linux 用 AF_PACKET 本来就收双向。
    """

    def __init__(self):
        self.sock = None
        self.socks = []          # Windows：每块网卡一个 RCVALL socket
        self.link = ''
        self.error = ''
        if sys.platform.startswith('linux'):
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
                s.setblocking(False)
                self.sock, self.link = s, 'eth'
                self.socks = [s]
            except Exception as e:
                self.error = f'AF_PACKET 不可用（需 root）: {e}'
        elif sys.platform == 'win32':
            self._open_windows()
        else:
            self.error = '当前平台不支持标准库 raw 捕获，使用端口跟随'
        if self.error:
            logger.info(self.error)

    def _open_windows(self):
        """为每块网卡开混杂模式，既能收本机发出的广播，也能收入站广播。"""
        candidates = []
        for it in list_interfaces():
            ip = (it.get('ip') or '').strip()
            if not ip or ip.startswith('127.') or ip.startswith('169.254.'):
                continue
            if ip not in candidates:
                candidates.append(ip)
        err = ''
        rcvall_ok = 0
        for ip in candidates:
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
                s.bind((ip, 0))
                try:
                    s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                    rcvall_ok += 1
                except (AttributeError, OSError) as e:
                    err = f'RCVALL 失败 {ip}: {e}'
                    s.close()
                    continue
                s.setblocking(False)
                try:
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                except OSError:
                    pass
                self.socks.append(s)
            except Exception as e:
                err = str(e)
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
        if self.socks:
            self.sock = self.socks[0]
            self.link = 'ip'
            # RCVALL 会收到该网卡上的全部 IP 包（含 TCP），解析时按协议号丢弃
            logger.info(f'Windows 混杂捕获已启用（{len(self.socks)} 块网卡，RCVALL {rcvall_ok}）')
        else:
            self.error = f'Windows raw socket 不可用（需管理员）: {err}'

    def close(self):
        targets = list(self.socks)
        if self.sock is not None and self.sock not in targets:
            targets.append(self.sock)
        for s in targets:
            try:
                if sys.platform == 'win32':
                    try:
                        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                    except Exception:
                        pass
                s.close()
            except Exception:
                pass
        self.socks = []
        self.sock = None


# ---------------------------------------------------------------- 防火墙放行
FIREWALL_RULE_NAME = 'EasyTier-EUI Broadcast Relay'


def is_admin() -> bool:
    try:
        if sys.platform == 'win32':
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def _run_hidden(cmd: list, timeout: float = 10.0):
    """执行系统命令（Windows 下不弹黑框），返回 (returncode, 输出文本)。"""
    kwargs = {}
    if sys.platform == 'win32':
        kwargs['creationflags'] = 0x08000000        # CREATE_NO_WINDOW
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0                          # SW_HIDE
        kwargs['startupinfo'] = si
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, **kwargs)
        return p.returncode, (p.stdout or b'').decode('utf-8', 'ignore').strip()
    except FileNotFoundError:
        return 127, f'{cmd[0]} 不存在'
    except subprocess.TimeoutExpired:
        return 124, '命令执行超时'
    except Exception as e:
        return 1, str(e)


def firewall_rule_name(port: int) -> str:
    return f'{FIREWALL_RULE_NAME} (UDP {port})'


def firewall_rule_exists(port: int) -> bool:
    if not sys.platform.startswith('win'):
        return True
    code, out = _run_hidden(['netsh', 'advfirewall', 'firewall', 'show', 'rule',
                             f'name={firewall_rule_name(port)}'])
    if code != 0:
        return False
    text = out.lower()
    return 'no rules match' not in text and '没有与指定条件匹配的规则' not in text


def firewall_rule_command(port: int) -> str:
    return ('netsh advfirewall firewall add rule name="%s" dir=in action=allow '
            'protocol=UDP localport=%d profile=any'
            % (firewall_rule_name(port), int(port)))


def ensure_firewall_rule(port: int = DEFAULT_TUNNEL_PORT) -> dict:
    """放行隧道端口的入站 UDP。

    Windows 防火墙默认拒绝入站 UDP：不加规则时本机能正常发包（日志里「已发出」
    持续增长），却一个对端隧道包都收不到（「已收到 0」），页面显示「在线对端 -」。
    这里优先 netsh 添加，失败再试 PowerShell New-NetFirewallRule；两者都需要
    管理员权限（原始套接字捕获本来也需要管理员）。
    """
    port = int(port or DEFAULT_TUNNEL_PORT)
    res = {'supported': False, 'ok': False, 'exists': False, 'port': port,
           'rule': firewall_rule_name(port), 'message': '',
           'command': firewall_rule_command(port)}
    if not sys.platform.startswith('win'):
        res.update(supported=False, ok=True, exists=True,
                   message='非 Windows 平台，无需处理防火墙')
        return res
    res['supported'] = True
    if firewall_rule_exists(port):
        res.update(ok=True, exists=True, message=f'入站 UDP {port} 已放行')
        return res
    if not is_admin():
        res['message'] = f'需要以管理员身份运行才能放行入站 UDP {port}'
        return res
    code, out = _run_hidden(['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                             f'name={firewall_rule_name(port)}', 'dir=in',
                             'action=allow', 'protocol=UDP', f'localport={port}',
                             'profile=any'])
    # netsh 的成功提示随系统语言变化（Ok. / 确定。），一律以规则是否真的存在为准
    if firewall_rule_exists(port):
        res.update(ok=True, exists=True, message=f'已放行入站 UDP {port}')
        return res
    ps = ('New-NetFirewallRule -DisplayName "%s" -Direction Inbound -Action Allow '
          '-Protocol UDP -LocalPort %d -Profile Any' % (firewall_rule_name(port), port))
    code2, out2 = _run_hidden(['powershell', '-NoProfile', '-NonInteractive',
                               '-Command', ps])
    if firewall_rule_exists(port):
        res.update(ok=True, exists=True, message=f'已放行入站 UDP {port}（PowerShell）')
        return res
    res['message'] = ('放行入站 UDP %d 失败：%s %s'
                      % (port, out or '', out2 or '')).strip()
    return res


def udp_port_owners(port: int) -> str:
    """列出占用某个 UDP 端口的进程，便于直接告诉用户「是谁占着端口」。"""
    port = int(port)
    owners = []
    try:
        if sys.platform == 'win32':
            code, out = _run_hidden(['netstat', '-ano', '-p', 'UDP'])
            if code != 0:
                return ''
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0].upper() == 'UDP' \
                        and parts[1].endswith(f':{port}'):
                    if parts[-1] not in owners:
                        owners.append(parts[-1])
            named = []
            for pid in owners:
                code2, out2 = _run_hidden(['tasklist', '/FI', f'PID eq {pid}',
                                           '/NH', '/FO', 'CSV'])
                name = ''
                if code2 == 0 and out2:
                    name = out2.split(',')[0].strip('"')
                named.append(f'{pid}{"(" + name + ")" if name else ""}')
            return ', '.join(named)
        code, out = _run_hidden(['ss', '-lunp', f'sport = :{port}'])
        if code == 0 and out:
            for line in out.splitlines()[1:]:
                m = re.search(r'pid=(\d+)', line)
                if m and m.group(1) not in owners:
                    owners.append(m.group(1))
            return ', '.join(owners)
    except Exception:
        pass
    return ''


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
            (cfg.get('node_id') or
             '%s|%s|%s' % (socket.gethostname(), os.getpid(),
                           os.urandom(4).hex())).encode(),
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


class Ctx:
    __slots__ = ('kind', 'port', 'last_used')

    def __init__(self, kind: str, port: int):
        self.kind = kind            # tunnel / raw / port / dynamic
        self.port = port
        self.last_used = _now()


# ---------------------------------------------------------------- 中继引擎
class RelayEngine:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.tunnel = Tunnel(cfg)
        self.tunnel_port = int(cfg.get('tunnel_port') or DEFAULT_TUNNEL_PORT)
        self.peers = [p.strip() for p in (cfg.get('peers') or []) if p and p.strip()]
        # 对端自动发现：管理端把 EasyTier 节点列表写入 peers.json，这里按 mtime 热加载
        self.peers_file = cfg.get('peers_file') or ''
        self._peers_mtime = 0.0
        self.status_file = cfg.get('status_file') or ''
        self.local_ips = local_ipv4s()
        self.directed = directed_broadcasts()
        self.groups = list(dict.fromkeys(COMMON_MULTICAST_GROUPS + igmp_groups()))

        self.sel = selectors.DefaultSelector()
        self.sockets = {}          # socket -> Ctx
        self.port_socks = {}       # port -> socket（端口跟随）
        self.dynamic_socks = {}    # port -> socket（应答源端口）
        self.tunnel_sock = None
        self.inject_sock = None
        self.inject_port = 0
        self.raw_capture = None
        self.raw_active = False
        self.raw_error = ''
        self.firewall = {}
        self.vpn_bind = ''               # 安卓：隧道 socket 绑定 VPN 网络的结果
        self.net_diag = ''               # 安卓一次性网络体检
        self.peer_probe = ''             # 对端 TCP 连通性自检结果
        self.last_probe = 0.0
        self._last_sock_rebuild = 0.0   # 隧道 socket 重建节流（安卓 VPN 重建后句柄失效）

        self.dedup = OrderedDict()
        self.injected = OrderedDict()
        self.devices = OrderedDict()
        self.fragments = OrderedDict()   # frag_id -> {'parts', 'ts', 'meta'}
        self.peers_online = {}
        self.learned_peers = set()       # 从隧道包里动态学到的对端（节点列表为空时也能双向）
        self.last_pong = {}              # peer_ip -> 上次回心跳时间
        self.remote_origins = {}         # node_id -> (tool_ip, tool_port, ts)
        self.stats = {k: 0 for k in ('captured', 'forwarded', 'received', 'replayed',
                                     'responses', 'errors', 'dropped')}
        self.rate_bucket = [0.0, 0]
        self.last_error = ''
        self.last_heartbeat = 0.0
        self.last_status_write = 0.0
        self.last_scan = 0.0
        self.last_diag = 0.0
        self.last_peers_check = 0.0
        self.last_remote_discovery = 0.0
        self.started_at = time.strftime('%Y-%m-%d %H:%M:%S')
        self.stop_event = threading.Event()
        self._closed = False

    # ------------------------------------------------------------ socket
    def _make_udp(self, port: int, join_groups: bool = False,
                  exclusive: bool = False) -> socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if exclusive:
            # Windows 上 SO_REUSEADDR 允许多个 socket 共绑同一端口，但只有最早绑定
            # 的那个真正收包。隧道端口必须独占：否则残留的旧实例会把包全吞掉，
            # 表现为「已发出很多 / 已收到 0」。独占后第二个实例 bind 直接失败。
            # Linux 同理：不设 REUSEADDR / REUSEPORT，端口被占用时 bind 直接报错。
            if sys.platform == 'win32' and hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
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
        if join_groups:
            self._join_groups(s)
        s.setblocking(False)
        return s

    def _join_group(self, s: socket, group: str):
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         _ip_to_bytes(group) + _ip_to_bytes('0.0.0.0'))
        except OSError as e:
            logger.debug(f'加入组播组 {group} 失败: {e}')

    def _join_groups(self, s: socket):
        for g in self.groups:
            self._join_group(s, g)

    def _register(self, s: socket, ctx: Ctx):
        self.sockets[s] = ctx
        self.sel.register(s, selectors.EVENT_READ, ctx)

    def _unregister(self, s: socket):
        try:
            self.sel.unregister(s)
        except Exception:
            pass
        ctx = self.sockets.pop(s, None)
        if ctx is not None:
            for table in (self.port_socks, self.dynamic_socks):
                if table.get(ctx.port) is s:
                    table.pop(ctx.port, None)
        try:
            s.close()
        except Exception:
            pass

    def _sender_for(self, port: int) -> socket | None:
        """优先复用已绑定的端口，其次按需临时绑定，让重放包带着原源端口出门。"""
        s = self.port_socks.get(port) or self.dynamic_socks.get(port)
        if s is not None:
            self.sockets[s].last_used = _now()
            return s
        if port <= 0 or port in (self.tunnel_port, self.inject_port):
            return self.inject_sock
        if len(self.dynamic_socks) >= MAX_DYNAMIC_SOCKETS:
            return self.inject_sock
        try:
            s = self._make_udp(port)
            self._register(s, Ctx('dynamic', port))
            self.dynamic_socks[port] = s
            return s
        except OSError as e:
            logger.debug(f'绑定动态源端口 {port} 失败: {e}')
            return self.inject_sock

    # ------------------------------------------------------------ 启停
    def start(self):
        self.local_ips = local_ipv4s()
        self.directed = directed_broadcasts()
        try:
            self.tunnel_sock = self._make_udp(self.tunnel_port, exclusive=True)
        except OSError as e:
            hint = ''
            users = udp_port_owners(self.tunnel_port)
            if users:
                hint = f'，占用进程: {users}'
            self.last_error = (f'隧道端口 UDP {self.tunnel_port} 已被占用（{e}）{hint}；'
                               f'请结束占用该端口的进程，或改用其它隧道端口')
            logger.error(self.last_error)
            # 不写 status.json：另一个实例可能正在用同一个状态文件
            raise
        self._register(self.tunnel_sock, Ctx('tunnel', self.tunnel_port))
        # 不要把这个 socket 绑到 VPN 的 Network：本应用是被排除出 VPN 的，
        # 绑上去之后发包会稳定 EPERM；保持默认网络反而能经虚拟网卡到达 172.16.x.x
        self.vpn_bind = ''
        self.inject_sock = self._make_udp(0)
        self._join_groups(self.inject_sock)
        try:
            self.inject_port = self.inject_sock.getsockname()[1]
        except OSError:
            self.inject_port = 0
        self._start_raw()
        self._scan_ports()
        self._sync_peers(force=True)
        if self.peers:
            diag = android_net_diag(self.peers[0], self.tunnel_port)
            if diag:
                self.net_diag = diag
                logger.info(f'安卓网络体检: {diag}')
        self._ensure_firewall()

        logger.info('=' * 60)
        logger.info(f'广播中继已启动（中继所有 UDP 广播/组播） tunnel_port={self.tunnel_port}')
        logger.info(f'捕获方式: {"原始套接字" if self.raw_active else "端口跟随"}')
        logger.info(f'本机 IP: {sorted(self.local_ips)}')
        logger.info(f'端口跟随: {sorted(self.port_socks)}')
        logger.info(f'组播组: {self.groups}')
        logger.info(f'定向广播: {self.directed}')
        logger.info(f'转发对端: {self.peers or "(等待节点列表，当前仅接收)"}')
        if (self.firewall or {}).get('supported'):
            logger.info(f"防火墙: {(self.firewall or {}).get('message') or '-'}")
        logger.info('=' * 60)
        self._write_status(force=True)

    def _sync_peers(self, force: bool = False):
        """热加载管理端写入的 EasyTier 节点列表，实现「转发给全部设备」。"""
        if not self.peers_file:
            return
        try:
            mtime = os.path.getmtime(self.peers_file)
        except OSError:
            return
        if not force and mtime <= self._peers_mtime:
            return
        try:
            with open(self.peers_file, 'r', encoding='utf-8') as f:
                data = json.load(f) or {}
        except Exception as e:
            logger.debug(f'读取节点列表失败: {e}')
            return
        self._peers_mtime = mtime
        peers, ignored = [], 0
        for p in data.get('peers') or []:
            p = str(p).strip()
            if not p or p in peers:
                continue
            # 绝不能把本机地址当成对端：否则会把广播发给自己，看起来像「自己上线」
            if p in self.local_ips or p.startswith('127.') or p in ('0.0.0.0', '255.255.255.255'):
                ignored += 1
                continue
            peers.append(p)
        if ignored:
            logger.debug(f'节点列表中有 {ignored} 个本机地址已忽略')
        # 合并动态学到的对端：节点列表短暂为空时，双向转发不会中断
        learned = sorted(x for x in self.learned_peers
                         if x not in self.local_ips and not x.startswith('127.'))
        merged = list(dict.fromkeys(peers + learned))
        if merged != self.peers:
            self.peers = merged
            logger.info(f'对端列表已更新（{len(merged)} 个）: {merged or "(无其他节点)"}')

    def _ensure_firewall(self):
        """Windows：启动时自动放行隧道端口入站 UDP（否则「已收到」永远是 0）。"""
        try:
            self.firewall = ensure_firewall_rule(self.tunnel_port)
        except Exception as e:
            self.firewall = {'supported': sys.platform.startswith('win'), 'ok': False,
                             'port': self.tunnel_port, 'message': f'防火墙处理失败: {e}',
                             'command': firewall_rule_command(self.tunnel_port)}
        fw = self.firewall or {}
        if not fw.get('supported'):
            return
        if fw.get('ok'):
            logger.info(f"防火墙: {fw.get('message')}")
        else:
            logger.warning(f"防火墙: {fw.get('message')}")
            logger.warning(f'请手动执行（管理员 CMD）：{fw.get("command")}')

    def _start_raw(self):
        if os.environ.get('ETBR_NO_RAW'):
            self.raw_error = 'ETBR_NO_RAW=1，跳过原始套接字'
            return
        self.raw_capture = RawCapture()
        if not self.raw_capture.socks:
            self.raw_error = self.raw_capture.error
            return
        self.raw_active = True
        for s in self.raw_capture.socks:
            self._register(s, Ctx('raw', 0))
        logger.info(f'原始套接字捕获已启用（{self.raw_capture.link}，{len(self.raw_capture.socks)} 个句柄）')

    def _scan_ports(self):
        """跟随本机 UDP 监听端口，覆盖「任意协议」的广播。"""
        try:
            ports = udp_listen_ports()
        except Exception as e:
            logger.debug(f'枚举 UDP 监听端口失败: {e}')
            ports = set()
        if self.raw_active:
            # 原始套接字已经能拿到网卡上全部 UDP（广播、组播、单播应答），
            # 不需要再跟随端口。跟随反而会「抢占」本机其它程序的端口：
            # Windows 上后绑定的 socket 会收走该端口的单播包，于是 SADP / ONVIF
            # 搜索工具（海康 IPC 维护工具、iVMS、SADP）自己收不到摄像头应答，
            # 表现为「中继一切正常，但搜索工具里一台设备都没有」。
            for p in list(self.port_socks):
                self._unregister(self.port_socks[p])
            return
        occupied = set(self.port_socks) | set(self.dynamic_socks) | {
            self.tunnel_port, self.inject_port}
        for p in sorted(ports):
            if p in occupied or p >= EPHEMERAL_START \
                    or len(self.port_socks) >= MAX_PORT_SOCKETS:
                continue
            try:
                s = self._make_udp(p, join_groups=True)
                self._register(s, Ctx('port', p))
                self.port_socks[p] = s
                logger.info(f'跟随 UDP {p}')
            except OSError as e:
                logger.debug(f'跟随 UDP {p} 失败: {e}')
        # 没有原始套接字（Android / 非管理员）时，监听表里根本看不到别的 App
        # 的端口（Android 10+ 的 /proc/net 只暴露本进程），必须主动绑定标准
        # 发现端口：本机其它程序发出的 255.255.255.255 / 组播广播会被内核回
        # 环给同样绑定该端口的 socket，这是无 root 环境下唯一的捕获途径。
        keep = set()
        if not self.raw_active:
            for p in FIXED_DISCOVERY_PORTS:
                if p in (self.tunnel_port, self.inject_port):
                    continue
                keep.add(p)
                if p in self.port_socks:
                    continue
                if len(self.port_socks) >= MAX_PORT_SOCKETS:
                    break
                try:
                    s = self._make_udp(p, join_groups=True)
                    self._register(s, Ctx('port', p))
                    self.port_socks[p] = s
                    logger.info(f'固定发现端口 UDP {p}')
                except OSError as e:
                    # 端口被别的程序独占时下一轮再试
                    logger.debug(f'固定发现端口 UDP {p} 暂不可用: {e}')
        for p in [x for x in self.port_socks if x not in ports and x not in keep]:
            self._unregister(self.port_socks[p])

    def stop(self):
        if self._closed:
            return
        self._closed = True
        self.stop_event.set()
        for s in list(self.sockets.keys()):
            self._unregister(s)
        for s in (self.inject_sock,):
            if s:
                try:
                    s.close()
                except Exception:
                    pass
        self.inject_sock = None
        try:
            self.sel.close()
        except Exception:
            pass
        if self.raw_capture:
            self.raw_capture.close()
        self._write_status(force=True, running=False)
        logger.info('广播中继已停止')

    def run(self):
        import signal

        def _on_signal(signum, frame):
            self.stop_event.set()
        for sig in ('SIGINT', 'SIGTERM'):
            try:
                signal.signal(getattr(signal, sig), _on_signal)
            except (ValueError, AttributeError, OSError):
                pass

        try:
            self.start()
            while not self.stop_event.is_set():
                try:
                    for key, _ in self.sel.select(0.5):
                        ctx = key.data
                        try:
                            data, addr = key.fileobj.recvfrom(65535)
                        except (BlockingIOError, InterruptedError, OSError):
                            continue
                        if ctx.kind == 'tunnel':
                            self._handle_tunnel(data, addr)
                        elif ctx.kind == 'raw':
                            self._handle_raw(data)
                        else:
                            self._handle_local(data, addr, ctx)
                except OSError as e:
                    self.stats['errors'] += 1
                    self.last_error = str(e)
                    logger.warning(f'select 异常: {e}')
                self._heartbeat()
                self._probe_peer()
                self._cleanup()
                if _now() - self.last_peers_check >= 2.0:
                    self.last_peers_check = _now()
                    self._sync_peers()
                if _now() - self.last_diag >= 60.0:
                    self.last_diag = _now()
                    self._log_diag()
                if _now() - self.last_scan >= PORT_SCAN_INTERVAL:
                    self.last_scan = _now()
                    self.local_ips = local_ipv4s()
                    self.directed = directed_broadcasts()
                    if not self.raw_active:
                        self._scan_ports()
                self._write_status()
        except Exception as e:
            self.last_error = str(e)
            logger.exception(f'中继主循环异常: {e}')
        finally:
            self.stop()

    # ------------------------------------------------------------ 去重 / 清理
    def _seen(self, key, ttl=DEDUP_TTL) -> bool:
        now = _now()
        if key in self.dedup and now - self.dedup[key] < ttl:
            return True
        self.dedup[key] = now
        self.dedup.move_to_end(key)
        while len(self.dedup) > 4096:
            self.dedup.popitem(last=False)
        return False

    def _mark_injected(self, payload: bytes):
        h = _hash8(payload)
        self.injected[h] = _now()
        while len(self.injected) > 2048:
            self.injected.popitem(last=False)

    def _was_injected(self, payload: bytes) -> bool:
        ts = self.injected.get(_hash8(payload))
        return bool(ts and _now() - ts < INJECT_TTL)

    def _cleanup(self):
        now = _now()
        for cache, ttl in ((self.dedup, DEDUP_TTL), (self.injected, INJECT_TTL)):
            while cache and now - next(iter(cache.values())) > ttl:
                cache.popitem(last=False)
        for port, s in list(self.dynamic_socks.items()):
            ctx = self.sockets.get(s)
            if ctx is None or now - ctx.last_used > DYNAMIC_TTL:
                self._unregister(s)
        for node_id, (_, _, ts) in list(self.remote_origins.items()):
            if now - ts > RESPONSE_WINDOW:
                self.remote_origins.pop(node_id, None)
        for fid, ent in list(self.fragments.items()):
            if now - ent['ts'] > FRAG_TTL:
                self.fragments.pop(fid, None)

    def _rate_ok(self) -> bool:
        now = _now()
        if now - self.rate_bucket[0] >= 1.0:
            self.rate_bucket = [now, 0]
        if self.rate_bucket[1] >= RATE_LIMIT:
            self.stats['dropped'] += 1
            return False
        self.rate_bucket[1] += 1
        return True

    # ------------------------------------------------------------ 隧道发送
    def _log_diag(self):
        """每分钟一条摘要：用户能据此判断「对端到底有没有在跑中继」。"""
        if not self.peers:
            logger.info('暂无转发对端（EasyTier 节点列表里只有本机，或尚未连接对端）')
            return
        if not self.peers_online:
            extra = ''
            fw = self.firewall or {}
            if fw.get('supported') and not fw.get('ok'):
                extra = (f'｜本机 Windows 防火墙未放行入站 UDP {self.tunnel_port}，'
                         f'对端隧道包会被静默丢弃（这正是「已收到 0」的常见原因）。'
                         f'请在管理员 CMD 执行：{fw.get("command")}')
            logger.info(f'已向 {len(self.peers)} 个对端发送，但还没收到任何对端隧道包：'
                        '请确认对端设备也启用了广播中继，且隧道端口与共享密钥一致'
                        + extra)
            return
        logger.info(f'对端 {len(self.peers)} 个，在线 {len(self.peers_online)} 个: '
                    f'{sorted(self.peers_online)}')
        if self.stats.get('captured', 0) == 0:
            if self.raw_active:
                hint = '原始套接字已启用，但仍未抓到广播：请确认设备发现工具已经在发送搜索'
            else:
                busy = [p for p in sorted(self.port_socks) if p in FIXED_DISCOVERY_PORTS]
                hint = (f'没有原始套接字（无 root / 非管理员），靠绑定标准发现端口捕获。'
                        f'当前已绑定: {busy or "无"}；'
                        f'若列表为空说明端口被其它程序独占，请先启动本中继再打开搜索工具，'
                        f'或确认已授予局域网 / 组播权限')
            logger.info('尚未捕获到任何本机广播：' + hint)

    def _probe_peer(self):
        """定期用 TCP 探一下对端 Web 端口，判断「本机到底能不能到对端」。

        UDP 发送成功不代表包到了对端：安卓上包可能直接进了错误的网络。TCP 能
        建连才算真的通，所以这里用它给页面一个明确答案。
        """
        if not self.peers or self.last_probe and _now() - self.last_probe < 30.0:
            return
        self.last_probe = _now()
        peer = self.peers[0]
        result = 'unknown'
        for port in (5666, self.tunnel_port):
            try:
                sock = socket.create_connection((peer, port), timeout=2.0)
                sock.close()
                result = f'ok({port})'
                break
            except socket.timeout:
                result = 'timeout'
            except OSError as e:
                result = f'{e.errno}:{e.strerror}'
        if result != self.peer_probe:
            self.peer_probe = result
            if result.startswith('ok'):
                logger.info(f'对端连通自检: {peer} -> {result}')
            else:
                logger.warning(f'对端连通自检失败: {peer} -> {result}'
                               '（本机到对端的网络不通，中继发出的包到不了对端）')

    def _heartbeat(self):
        if _now() - self.last_heartbeat < HEARTBEAT_INTERVAL:
            return
        self.last_heartbeat = _now()
        for peer in self.peers:
            self._send_raw(peer, self.tunnel.pack(
                MSG_HEARTBEAT, self.tunnel.node_id, '0.0.0.0', 0, '0.0.0.0', 0),
                count_rate=False)
        for peer, ts in list(self.peers_online.items()):
            if _now() - ts > HEARTBEAT_INTERVAL * 3.5:
                self.peers_online.pop(peer, None)

    def _rebuild_tunnel_sock(self, force: bool = False):
        """安卓：EasyTier 重建虚拟网卡后，旧 socket 绑定的网络句柄失效，再往
        172.16.x.x 发送会被内核拒绝（EPERM / ENETUNREACH）。

        重建失败时必须把 tunnel_sock 置空并允许下一轮再试：否则它指向一个已关闭
        的 socket，之后所有发送都退化成 EBADF，中继就再也不会自救了。
        """
        if not force and _now() - self._last_sock_rebuild < 5.0:
            return
        self._last_sock_rebuild = _now()
        old = self.tunnel_sock
        self.tunnel_sock = None
        if old is not None:
            try:
                self._unregister(old)
            except Exception:
                pass
        new, last_error = None, None
        for _ in range(5):
            try:
                new = self._make_udp(self.tunnel_port, exclusive=True)
                break
            except OSError as e:
                last_error = e
                time.sleep(0.2)
        if new is None:
            logger.warning(f'重建隧道 socket 失败，稍后重试: {last_error}')
            return
        self.tunnel_sock = new
        self._register(new, Ctx('tunnel', self.tunnel_port))
        logger.info(f'隧道 socket 已重建（tunnel_port={self.tunnel_port}）')

    def _send_raw(self, peer: str, packet: bytes, count_rate: bool = True):
        if self.tunnel_sock is None:
            self._rebuild_tunnel_sock(force=True)
        if self.tunnel_sock is None:
            return
        if count_rate and not self._rate_ok():
            return
        try:
            self.tunnel_sock.sendto(packet, (peer, self.tunnel_port))
            self.stats['forwarded'] += 1
        except OSError as e:
            self.stats['errors'] += 1
            errno_ = getattr(e, 'errno', None)
            hint = ''
            if errno_ in (1, 9, 13, 101, 113):   # EPERM / EBADF / EACCES / ENETUNREACH / EHOSTUNREACH
                hint = '（隧道 socket 已失效，正在重建）'
            self.last_error = f'发送到 {peer}:{self.tunnel_port} 失败: {e}{hint}'
            logger.debug(self.last_error)
            if errno_ in (1, 9, 13, 101, 113):
                self._rebuild_tunnel_sock()

    def _send_message(self, peer: str, msg_type: int, origin_node: bytes,
                      src_ip: str, src_port: int, dst_ip: str, dst_port: int, payload: bytes):
        """发送一条逻辑消息；超过隧道 MTU 时自动分片。"""
        if peer in self.local_ips:
            return  # 兜底：绝不把中继包发给本机
        if len(payload) <= MAX_PAYLOAD:
            self._send_raw(peer, self.tunnel.pack(
                msg_type, origin_node, src_ip, src_port, dst_ip, dst_port, payload))
            return
        count = (len(payload) + MAX_FRAG_DATA - 1) // MAX_FRAG_DATA
        if not (1 <= count <= 255):
            self.stats['dropped'] += 1
            return
        fid = int.from_bytes(_hash8(payload + struct.pack('!I', self.tunnel.seq)), 'big')
        for i in range(count):
            chunk = FRAG_META.pack(fid, i, count, msg_type) + \
                payload[i * MAX_FRAG_DATA:(i + 1) * MAX_FRAG_DATA]
            self._send_raw(peer, self.tunnel.pack(
                MSG_FRAGMENT, origin_node, src_ip, src_port, dst_ip, dst_port, chunk))
        logger.debug(f'广播包分片 {len(payload)}B -> {count} 片')

    def _broadcast_message(self, msg_type: int, origin_node: bytes, src_ip: str,
                           src_port: int, dst_ip: str, dst_port: int, payload: bytes):
        for peer in self.peers:
            self._send_message(peer, msg_type, origin_node, src_ip, src_port,
                               dst_ip, dst_port, payload)

    def _assemble(self, msg: dict) -> dict | None:
        p = msg['payload']
        if len(p) < FRAG_META.size:
            return None
        fid, idx, total, orig_type = FRAG_META.unpack(p[:FRAG_META.size])
        if not (1 <= total <= 255) or idx >= total or \
                orig_type not in (MSG_DISCOVERY, MSG_RESPONSE):
            return None
        ent = self.fragments.get(fid)
        if ent is None:
            ent = {'parts': {}, 'ts': _now(), 'meta': msg}
            self.fragments[fid] = ent
            while len(self.fragments) > 64:
                self.fragments.popitem(last=False)
        ent['ts'] = _now()
        ent['parts'][idx] = p[FRAG_META.size:]
        if len(ent['parts']) < total:
            return None
        self.fragments.pop(fid, None)
        out = dict(ent['meta'])
        out['type'] = orig_type
        out['payload'] = b''.join(ent['parts'][i] for i in range(total))
        logger.debug(f'分片重组完成 {total} 片 / {len(out["payload"])}B')
        return out

    # ------------------------------------------------------------ 本地包处理
    def _handle_raw(self, frame: bytes):
        pkt = parse_ipv4_udp(frame, self.raw_capture.link if self.raw_capture else '')
        if pkt is None:
            return
        payload = pkt['payload']
        if not payload or self._was_injected(payload):
            return
        if is_broadcast_ip(pkt['dst_ip'], self.directed):
            self._handle_local(payload, (pkt['src_ip'], pkt['src_port']),
                              Ctx('raw', pkt['dst_port']), dst_ip=pkt['dst_ip'])
        elif pkt['dst_ip'] in self.local_ips and pkt['src_ip'] not in self.local_ips:
            # 广播探测触发的单播应答，端口跟随模式看不到，只有 raw 能感知。
            # DNS / NTP 等公网单播与局域网发现无关，一律忽略；没有远端搜索时也不回传。
            if not is_private_ip(pkt['src_ip']):
                return
            if _now() - self.last_remote_discovery > RESPONSE_WINDOW:
                return
            if not self._seen(('raw-uni', _hash8(payload), pkt['src_port']), ttl=2.0):
                self._relay_response(payload, pkt['src_ip'], pkt['src_port'], pkt['dst_port'])

    def _handle_local(self, data: bytes, addr, ctx: Ctx, dst_ip: str = None):
        if not data or len(data) > MAX_LOCAL_PAYLOAD:
            self.stats['dropped'] += 1
            return
        src_ip, src_port = addr[0], addr[1]
        self.stats['captured'] += 1
        ctx.last_used = _now()
        if self._was_injected(data):
            return
        if self._seen(('local', _hash8(data), src_port, ctx.port), ttl=2.0):
            return
        if src_ip in self.local_ips:
            # 本机任意工具发出的广播 / 组播探测包 → 搬到对端
            target = dst_ip or self.broadcast_addr()
            self._broadcast_message(MSG_DISCOVERY, self.tunnel.node_id, src_ip,
                                    src_port, target, ctx.port, data)
            logger.debug(f'转发广播 {src_ip}:{src_port} -> {target}:{ctx.port} ({len(data)}B)')
            return
        # 对端设备发出的包 → 记录并回传给正在搜索的节点
        self._relay_response(data, src_ip, src_port, ctx.port)

    def broadcast_addr(self) -> str:
        return '255.255.255.255'

    def _relay_response(self, data: bytes, src_ip: str, src_port: int, dst_port: int):
        self._record_device(src_ip, src_port, dst_port)
        if not self.remote_origins or _now() - self.last_remote_discovery > RESPONSE_WINDOW:
            return
        for node_id, (tool_ip, tool_port, ts) in list(self.remote_origins.items()):
            if _now() - ts > RESPONSE_WINDOW:
                continue
            self._broadcast_message(MSG_RESPONSE, node_id, src_ip, src_port,
                                    tool_ip, tool_port, data)
            self.stats['responses'] += 1
            logger.debug(f'回传设备应答 {src_ip}:{src_port} -> {node_id.hex()[:8]}')

    def _record_device(self, ip: str, src_port: int, dst_port: int):
        if not is_private_ip(ip):
            return  # 公网单播（DNS 等）不是局域网设备
        if ip in self.local_ips:
            return  # 本机虚拟 IP（对端重放回来的包源地址仍是本机）不是远端设备
        key = f'{ip}:{dst_port}'
        self.devices[key] = {
            'ip': ip, 'src_port': src_port, 'port': dst_port,
            'last_seen': time.strftime('%Y-%m-%d %H:%M:%S'),
        }
        self.devices.move_to_end(key)
        while len(self.devices) > 200:
            self.devices.popitem(last=False)

    # ------------------------------------------------------------ 隧道包处理
    def _handle_tunnel(self, data: bytes, addr):
        self.stats['received'] += 1
        peer_ip = addr[0]
        if self.peers and not self.peers_file and peer_ip not in self.peers \
                and peer_ip not in self.local_ips:
            self.stats['dropped'] += 1
            return
        msg = self.tunnel.unpack(data)
        if msg is None:
            self.stats['dropped'] += 1
            return
        if msg['node_id'] == self.tunnel.node_id:
            # 自己发出的包被系统回环回来（例如对端列表拿到的是本机地址），不计在线
            self.stats['dropped'] += 1
            return
        self.peers_online[peer_ip] = _now()
        if peer_ip not in self.local_ips and not peer_ip.startswith('127.'):
            if peer_ip not in self.peers:
                self.learned_peers.add(peer_ip)
                self.peers = list(dict.fromkeys(self.peers + [peer_ip]))
                logger.info(f'动态发现对端 {peer_ip}（收到隧道包，已加入转发目标）')
            # 对方能发给我，说明它在跑中继；回一个心跳让它也看见我。
            # 30 秒节流，避免心跳乒乓。
            if _now() - self.last_pong.get(peer_ip, 0.0) > 30.0:
                self.last_pong[peer_ip] = _now()
                self._send_message(peer_ip, MSG_HEARTBEAT, self.tunnel.node_id,
                                   '0.0.0.0', 0, '0.0.0.0', 0, b'')
        if msg['type'] == MSG_HEARTBEAT:
            return
        if self._seen(('tunnel', msg['node_id'], msg['seq'], _hash8(msg['payload']))):
            return
        if msg['type'] == MSG_FRAGMENT:
            msg = self._assemble(msg)
            if msg is None:
                return
            if self._seen(('reasm', msg['node_id'], _hash8(msg['payload']))):
                return
        if msg['type'] == MSG_DISCOVERY:
            self.last_remote_discovery = _now()
            self.remote_origins[msg['node_id']] = (msg['src_ip'], msg['src_port'], _now())
            self._replay(msg, is_response=False)
        elif msg['type'] == MSG_RESPONSE:
            if msg['origin_node'] != self.tunnel.node_id:
                return
            self._record_device(msg['src_ip'], msg['src_port'], msg['dst_port'])
            self._replay(msg, is_response=True)

    # ------------------------------------------------------------ 本地重放
    def _replay(self, msg: dict, is_response: bool):
        payload = msg['payload']
        if not payload:
            return
        self._mark_injected(payload)
        self.stats['replayed'] += 1

        if is_response:
            port = msg['dst_port'] or msg['src_port']
            targets = []
            if msg['dst_ip'] not in ('0.0.0.0', '255.255.255.255', '127.0.0.1'):
                targets.append(msg['dst_ip'])
            targets += ['127.0.0.1', self.broadcast_addr()] + self.directed
            for dst in dict.fromkeys(targets):
                self._send_local(payload, dst, port, sock=self.inject_sock)
            return

        port = msg['dst_port']
        sender = self._sender_for(msg['src_port'])
        targets = []
        if msg['dst_ip'] not in ('0.0.0.0', '255.255.255.255'):
            targets.append(msg['dst_ip'])
        targets += [self.broadcast_addr()] + self.directed
        for dst in dict.fromkeys(targets):
            self._send_local(payload, dst, port, sock=sender)

    def _send_local(self, payload: bytes, dst_ip: str, dst_port: int,
                    sock: socket = None):
        if dst_port <= 0:
            return
        # 广播 / 定向广播目标可能因为网卡未就绪而不可达（如 169.254.255.255），
        # 这类失败无害且高频，只记 debug，不要覆盖页面上真正需要关注的 last_error
        quiet = (dst_ip == '255.255.255.255' or dst_ip.endswith('.255')
                 or dst_ip in self.directed)
        s = sock or self._sender_for(dst_port)
        if s is None:
            try:
                s = self._make_udp(0)
                try:
                    s.sendto(payload, (dst_ip, dst_port))
                finally:
                    s.close()
            except OSError as e:
                self.stats['errors'] += 1
                if not quiet:
                    self.last_error = f'本地重放失败 {dst_ip}:{dst_port}: {e}'
                return
            return
        try:
            s.sendto(payload, (dst_ip, dst_port))
        except OSError as e:
            self.stats['errors'] += 1
            msg = f'本地重放失败 {dst_ip}:{dst_port}: {e}'
            if not quiet:
                self.last_error = msg
            logger.debug(msg)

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
            'tunnel_port': self.tunnel_port,
            'capture': 'raw' if self.raw_active else 'port',
            'raw_active': self.raw_active,
            'raw_error': self.raw_error,
            'firewall': self.firewall or {},
            'listen_ports': sorted(self.port_socks),
            'port_count': len(self.port_socks),
            'multicast_groups': self.groups,
            'directed_broadcasts': self.directed,
            'peers': self.peers,
            'peers_auto': bool(self.peers_file),
            'learned_peers': sorted(self.learned_peers),
            'peers_online': sorted(self.peers_online),
            'vpn_bind': self.vpn_bind,
            'net_diag': self.net_diag,
            'peer_probe': self.peer_probe,
            'stats': dict(self.stats),
            'devices': list(self.devices.values()),
            'last_error': self.last_error,
            'updated_at': time.strftime('%Y-%m-%d %H:%M:%S'),
        })


# ---------------------------------------------------------------- CLI
DEFAULT_CONFIG = {
    'enabled': False,
    'autostart': False,
    'tunnel_port': DEFAULT_TUNNEL_PORT,
    'secret': '',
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
    logger.info(f'中继所有 UDP 广播 / 组播（协议版本 {VERSION}）')
    RelayEngine(cfg).run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
