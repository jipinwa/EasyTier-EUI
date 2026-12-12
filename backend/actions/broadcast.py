#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""广播中继管理接口。

中继只做一件事：把本机局域网的任意 UDP 广播 / 组播搬到对端局域网，再把对端
设备应答搬回来。不需要协议预设、端口清单或模式选择。

配置与状态保存在 data_dir/broadcast/ 下，中继本体是独立常驻进程
（broadcast_relay.py），因此 CGI / 飞牛 / 桌面 / Docker 各种运行模式都适用，
Web 服务关闭后中继仍继续工作，与 EasyTier 内核行为一致。
"""
import ipaddress
import json
import logging
import os
import socket
import sys
import threading
import time

import broadcast_relay
from http_dispatcher.dispatcher import HttpException
from locales import get_message
from utils import process_util, run_configs

logger = logging.getLogger(__name__)

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_peer_thread = None
_peer_lock = threading.Lock()
_PEER_SYNC_INTERVAL = 5.0

# Android（Chaquopy）不能 fork 子进程，中继直接在 Web 服务进程内的线程里跑
_inline_engine = None
_inline_thread = None
_inline_lock = threading.Lock()


def _dir() -> str:
    return os.path.join(run_configs.data_dir(), 'broadcast')


def _config_file() -> str:
    return os.path.join(_dir(), 'broadcast.json')


def _status_file() -> str:
    return os.path.join(_dir(), 'status.json')


def _peers_file() -> str:
    return os.path.join(_dir(), 'peers.json')


def _log_file() -> str:
    return os.path.join(run_configs.log_dir(), 'broadcast', 'relay.log')


def _pid_file() -> str:
    return os.path.join(_dir(), 'relay.pid')


def _runtime_paths() -> dict:
    return {'status_file': _status_file(), 'log_file': _log_file(),
            'peers_file': _peers_file()}


def _load_config() -> dict:
    cfg = dict(broadcast_relay.DEFAULT_CONFIG)
    path = _config_file()
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f) or {}
            # 只保留当前版本认识的字段，旧版预设 / 模式等配置自动丢弃
            cfg.update({k: v for k, v in data.items() if k in cfg})
        except Exception as e:
            logger.warning(f'读取广播中继配置失败: {e}')
    cfg.update(_runtime_paths())
    return cfg


def _save_config(cfg: dict) -> dict:
    os.makedirs(_dir(), exist_ok=True)
    data = {k: v for k, v in cfg.items() if not k.startswith('_')}
    data.update(_runtime_paths())
    tmp = _config_file() + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, _config_file())
    return data


def _read_status() -> dict:
    path = _status_file()
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _pm() -> process_util.ProcessManager:
    return process_util.ProcessManager(_pid_file())


def _inline_alive() -> bool:
    with _inline_lock:
        t = _inline_thread
    return bool(t is not None and t.is_alive())


def _is_running() -> bool:
    if run_configs.IS_ANDROID:
        return _inline_alive()
    return _pm().status()


def _run_engine(cfg: dict):
    """Android：在当前进程的线程里跑中继引擎。"""
    global _inline_engine
    engine = None
    try:
        engine = broadcast_relay.RelayEngine(cfg)
        with _inline_lock:
            _inline_engine = engine
        engine.run()
    except Exception as e:
        logger.exception(f'广播中继线程异常: {e}')
    finally:
        with _inline_lock:
            _inline_engine = None


def _set_multicast_lock(enable: bool) -> str:
    """安卓：Wi-Fi 驱动默认过滤组播 / 广播帧，必须持有 MulticastLock 才收得到。

    返回一句人话描述，写进中继日志，方便用户判断「没抓到包」是不是权限问题。
    """
    if not run_configs.IS_ANDROID:
        return ''
    try:
        from java import jclass
        MainActivity = jclass(run_configs.ANDROID_MAIN_ACTIVITY)
        if enable:
            ok = bool(MainActivity.acquireMulticastLock())
            return ('Wi-Fi 组播锁已获取' if ok
                    else 'Wi-Fi 组播锁获取失败，组播/广播可能收不到')
        MainActivity.releaseMulticastLock()
        return ''
    except Exception as e:
        logger.warning(f'设置 Wi-Fi 组播锁失败: {e}')
        return f'Wi-Fi 组播锁异常: {e}'


def _start_inline(cfg: dict) -> dict:
    global _inline_thread
    if _inline_alive():
        return {'success': True, 'already_running': True}
    # 先拿组播锁再起引擎：否则绑定端口后收不到 Wi-Fi 上的组播 / 广播帧
    lock_msg = _set_multicast_lock(True)
    if lock_msg:
        logger.info(lock_msg)
    t = threading.Thread(target=_run_engine, args=(cfg,), daemon=True,
                         name='broadcast-relay')
    with _inline_lock:
        _inline_thread = t
    t.start()
    for _ in range(30):
        if _read_status().get('running'):
            break
        time.sleep(0.1)
    return {'success': True, 'status': status(), 'multicast_lock': lock_msg}


def _stop_inline():
    with _inline_lock:
        engine = _inline_engine
        t = _inline_thread
    if engine is not None:
        try:
            engine.stop()
        except Exception as e:
            logger.debug(f'停止内嵌中继失败: {e}')
    if t is not None and t.is_alive() and t is not threading.current_thread():
        t.join(timeout=3)
    _set_multicast_lock(False)


def _daemon_cmd() -> list:
    """PyInstaller 打包模式复用主 exe 的 --broadcast-daemon 入口；
    开发模式与 CGI（飞牛 / Docker-CGI）直接运行 backend/broadcast_relay.py。"""
    if run_configs.IS_ANDROID:
        return []
    if getattr(sys, 'frozen', False):
        return [sys.executable, '--broadcast-daemon', '--config', _config_file()]
    return [sys.executable, os.path.join(_BACKEND_DIR, 'broadcast_relay.py'),
            '--config', _config_file()]


# ------------------------------------------------------------------ 入口钩子
def maybe_run_daemon(argv=None):
    """主程序启动时调用：命中 --broadcast-daemon 则以守护进程身份运行。"""
    argv = list(sys.argv[1:] if argv is None else argv)
    if '--broadcast-daemon' not in argv:
        return None
    return broadcast_relay.main(argv)


# ------------------------------------------------------------------ 校验
def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def _validate(data: dict) -> dict:
    cfg = _load_config()
    for key in broadcast_relay.DEFAULT_CONFIG:
        if key in (data or {}):
            cfg[key] = data[key]

    try:
        port = int(cfg.get('tunnel_port') or 0)
    except (TypeError, ValueError):
        port = 0
    if not (1 <= port <= 65535):
        raise HttpException(get_message('broadcast.invalid_tunnel_port'))
    cfg['tunnel_port'] = port

    # 对端不再由用户配置：运行期自动写入 peers.json（EasyTier 节点列表）
    cfg.pop('peers', None)
    cfg['secret'] = str(cfg.get('secret') or '')
    cfg['enabled'] = bool(cfg.get('enabled'))
    cfg['autostart'] = bool(cfg.get('autostart'))
    cfg['log_level'] = str(cfg.get('log_level') or 'info').lower()
    if cfg['log_level'] not in ('debug', 'info', 'warning', 'error'):
        cfg['log_level'] = 'info'
    return cfg


# ------------------------------------------------------------------ API
def get_config(params=None, *args, **kwargs):
    cfg = _load_config()
    # 页面打开时确保节点列表同步线程在跑（CGI / Android 没有常驻启动钩子）
    if cfg.get('enabled'):
        _ensure_peer_sync()
        _sync_peers_once(0)
    if cfg.get('autostart') and cfg.get('enabled') and not _is_running():
        start_enable()
    return {
        'config': cfg,
        'status': status(),
        'platform': 'android' if run_configs.IS_ANDROID else sys.platform,
        'default_secret': broadcast_relay.DEFAULT_SECRET,
        'version': broadcast_relay.VERSION,
        'raw_capable': _raw_capable(),
    }


def save_config(data=None, *args, **kwargs):
    cfg = _validate(data or {})
    _save_config(cfg)
    restarted = False
    if _is_running() and cfg.get('enabled'):
        stop()
        start()
        restarted = True
    return {'success': True, 'restarted': restarted, 'config': cfg}


def _raw_capable() -> bool:
    """原始套接字捕获需要管理员 / root；不可用时自动退回端口跟随。"""
    try:
        return broadcast_relay.is_admin()
    except Exception:
        return False


_fw_cache = {'ts': 0.0, 'data': {}}


def _firewall_state(cfg: dict) -> dict:
    """状态文件里没有 firewall 字段时（未运行 / 旧进程）实时检测一次，供页面提示。"""
    global _fw_cache
    port = int(cfg.get('tunnel_port') or broadcast_relay.DEFAULT_TUNNEL_PORT)
    cached = _fw_cache.get('data') or {}
    if cached and _fw_cache.get('port') == port \
            and time.time() - float(_fw_cache.get('ts') or 0) < 30:
        return cached
    if not sys.platform.startswith('win'):
        data = {'supported': False, 'ok': True, 'exists': True, 'port': port,
                'message': '非 Windows 平台，无需处理防火墙'}
    else:
        exists = broadcast_relay.firewall_rule_exists(port)
        data = {
            'supported': True,
            'ok': exists,
            'exists': exists,
            'port': port,
            'rule': broadcast_relay.firewall_rule_name(port),
            'command': broadcast_relay.firewall_rule_command(port),
            'message': (f'入站 UDP {port} 已放行' if exists else
                        f'入站 UDP {port} 未放行：Windows 防火墙会丢弃对端隧道包'
                        f'（表现为「已收到 0」、在线对端为空）'),
        }
    _fw_cache = {'ts': time.time(), 'port': port, 'data': data}
    return data


def fix_firewall(params=None, *args, **kwargs):
    """手动放行隧道端口入站 UDP（页面「一键放行」按钮）。"""
    global _fw_cache
    cfg = _load_config()
    port = int(cfg.get('tunnel_port') or broadcast_relay.DEFAULT_TUNNEL_PORT)
    res = broadcast_relay.ensure_firewall_rule(port)
    _fw_cache = {'ts': time.time(), 'port': port, 'data': res}
    if res.get('ok'):
        logger.info(f'防火墙: {res.get("message")}')
    else:
        logger.warning(f'防火墙: {res.get("message")}')
    return res


def _is_local_item(item: dict) -> bool:
    """节点列表里的「本机」条目：cost 为 Local / 0。"""
    cost = item.get('cost')
    if isinstance(cost, (int, float)) and not isinstance(cost, bool):
        return cost == 0
    return str(cost or '').strip().lower() == 'local'


def _self_identity(profiles: list, items_by_profile: dict):
    """提取本机身份：虚拟 IP、peer_id、主机名，用于把自身排除出转发目标。"""
    ips, ids, hosts = set(), set(), set()
    for pf in profiles:
        for item in items_by_profile.get(pf) or []:
            if not _is_local_item(item):
                continue
            ip = str(item.get('ipv4') or '').strip().split('/')[0]
            if ip:
                ips.add(ip)
            pid = str(item.get('id') or '').strip()
            if pid:
                ids.add(pid)
            host = str(item.get('hostname') or '').strip().lower()
            if host:
                hosts.add(host)
    try:
        host = (socket.gethostname() or '').strip().lower()
        if host and host not in ('localhost', 'localhost.localdomain'):
            hosts.add(host)
    except Exception:
        pass
    try:
        ips |= {x for x in broadcast_relay.local_ipv4s() if x}
    except Exception:
        pass
    return ips, ids, hosts


def _collect_peer_items(profile: str = None) -> list:
    """从 EasyTier 节点列表取出所有对端虚拟 IP（本机 / 公共共享节点除外）。"""
    from actions import monitor, configs as configs_action
    if profile:
        profiles = [profile]
    else:
        try:
            status = configs_action.list_config_status()
        except Exception as e:
            logger.debug(f'读取配置列表失败: {e}')
            return []
        running = [p['profile'] for p in status if p.get('running')]
        profiles = running or [p['profile'] for p in status]

    items_by_profile = {}
    for pf in profiles:
        try:
            items_by_profile[pf] = monitor.list({'profile': pf, 'proxy_info': 'false'}) or []
        except Exception as e:
            logger.debug(f'读取节点列表失败 {pf}: {e}')

    self_ips, self_ids, self_hosts = _self_identity(profiles, items_by_profile)

    result, seen = [], set()
    for pf, items in items_by_profile.items():
        for item in items:
            ip = str(item.get('ipv4') or '').strip().split('/')[0]
            if not ip or ip in seen or not _valid_ip(ip):
                continue
            if _is_local_item(item) or ip in self_ips:
                continue  # 本机条目：绝不能当成转发目标
            if str(item.get('id') or '').strip() in self_ids:
                continue
            host = str(item.get('hostname') or '').strip().lower()
            if host and host in self_hosts:
                continue  # 本机虚拟 IP 缺失时，按主机名兜底
            if item.get('peer_uri'):
                continue  # 公共共享节点只做中转，不作为转发目标
            seen.add(ip)
            result.append({'ip': ip, 'hostname': item.get('hostname') or '', 'profile': pf})
    return result


def _collect_peers() -> list:
    return [x['ip'] for x in _collect_peer_items()]


def _filter_peers(peers: list) -> list:
    """剔除非法地址与本机地址，避免把广播转发给自己。"""
    try:
        local = broadcast_relay.local_ipv4s()
    except Exception:
        local = set()
    clean = []
    for p in peers:
        p = str(p).strip()
        if not p or p in clean or p in local:
            continue
        if p.startswith('127.') or p in ('0.0.0.0', '255.255.255.255'):
            continue
        if not _valid_ip(p):
            continue
        clean.append(p)
    return clean


def _write_peers(peers: list):
    os.makedirs(_dir(), exist_ok=True)
    clean = _filter_peers(peers)
    try:
        if os.path.exists(_peers_file()):
            with open(_peers_file(), 'r', encoding='utf-8') as f:
                if (json.load(f) or {}).get('peers') == clean:
                    return
    except Exception:
        pass
    data = {'updated_at': time.strftime('%Y-%m-%d %H:%M:%S'), 'peers': clean}
    tmp = _peers_file() + '.tmp'
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, _peers_file())
    except Exception as e:
        logger.debug(f'写入节点列表失败: {e}')


def _peer_sync_loop():
    """中继运行期间持续把节点列表写盘，broadcast_relay 依据 mtime 热加载。"""
    last = None
    while True:
        try:
            cfg = _load_config()
            if _is_running() or cfg.get('enabled'):
                peers = _collect_peers()
                if peers != last:
                    _write_peers(peers)
                    last = peers
        except Exception as e:
            logger.debug(f'自动发现对端失败: {e}')
        time.sleep(_PEER_SYNC_INTERVAL)


_last_sync_at = 0.0
_sync_lock = threading.Lock()


def _sync_peers_once(min_interval: float = 3.0):
    """同步一次节点列表。

    CGI（飞牛 / Docker-CGI）每次请求都是新进程，后台线程随请求结束消失，
    因此 status() 这类高频接口必须自己刷一次，否则对端列表会一直是启动时的快照。
    """
    global _last_sync_at
    now = time.time()
    with _sync_lock:
        if now - _last_sync_at < min_interval:
            return
        _last_sync_at = now
    try:
        _write_peers(_collect_peers())
    except Exception as e:
        logger.debug(f'同步节点列表失败: {e}')


def _ensure_peer_sync():
    global _peer_thread
    with _peer_lock:
        if _peer_thread is not None and _peer_thread.is_alive():
            return
        _peer_thread = threading.Thread(target=_peer_sync_loop, daemon=True,
                                        name='broadcast-peers')
        _peer_thread.start()


def suggest_peers(params=None, *args, **kwargs):
    """从已运行的 EasyTier 实例节点列表中提取对端虚拟 IP（保留接口，页面已改为自动）。"""
    return {'peers': _collect_peer_items((params or {}).get('profile'))}


def _last_error_from_log(limit: int = 12) -> str:
    """从日志尾部找出启动失败的真实原因（端口占用等），供页面直接展示。"""
    path = _log_file()
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            lines = [x.strip() for x in f.readlines()[-limit:]]
    except OSError:
        return ''
    for line in reversed(lines):
        if '[ERROR]' in line:
            return line.split('[ERROR]', 1)[1].strip()
    return ''


def start(params=None, *args, **kwargs):
    cfg = _load_config()
    if not cfg.get('enabled'):
        raise HttpException(get_message('broadcast.not_enabled'))
    _save_config(cfg)
    if _is_running():
        return {'success': True, 'already_running': True}
    # 先落一次节点列表，避免中继刚启动时没有可转发目标
    try:
        _write_peers(_collect_peers())
    except Exception as e:
        logger.debug(f'启动前同步节点列表失败: {e}')
    _ensure_peer_sync()
    if run_configs.IS_ANDROID:
        return _start_inline(cfg)
    cmd = _daemon_cmd()
    logger.info(f'启动广播中继: {cmd}')
    try:
        _pm().start(cmd, wait_seconds=1)
    except Exception as e:
        raise HttpException(get_message('broadcast.start_failed', error=str(e)))
    # 守护进程可能因为端口被占用等原因立刻退出，这里必须把真实原因抛给页面，
    # 否则界面只会显示「已启动」，实际却「已收到 0」
    for _ in range(15):
        if _pm().status():
            break
        time.sleep(0.2)
    if not _pm().status():
        detail = _last_error_from_log()
        raise HttpException(detail or get_message('broadcast.start_failed', error='中继进程未能启动'))
    return {'success': True, 'status': status()}


def stop(params=None, *args, **kwargs):
    if run_configs.IS_ANDROID:
        _stop_inline()
    else:
        _pm().stop(timeout=3)
    st = _read_status()
    st['running'] = False
    try:
        with open(_status_file(), 'w', encoding='utf-8') as f:
            json.dump(st, f, ensure_ascii=False, indent=2)
    except Exception:
        pass
    return {'success': True, 'status': status()}


def status(params=None, *args, **kwargs):
    cfg = _load_config()
    if cfg.get('enabled'):
        _sync_peers_once()
    st = _read_status()
    st['running'] = _is_running()
    st['firewall'] = st.get('firewall') or _firewall_state(cfg)
    st['config'] = {'enabled': cfg.get('enabled'), 'autostart': cfg.get('autostart')}
    st['platform'] = 'android' if run_configs.IS_ANDROID else sys.platform
    return st


def discovered(params=None, *args, **kwargs):
    return {'devices': _read_status().get('devices') or []}


def logs(params=None, *args, **kwargs):
    path = _log_file()
    lines = int((params or {}).get('lines') or 200)
    lines = max(10, min(lines, 2000))
    if not os.path.exists(path):
        return {'lines': [], 'log_file': path}
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.readlines()[-lines:]
        return {'lines': [x.rstrip('\r\n') for x in content], 'log_file': path}
    except Exception as e:
        return {'lines': [f'读取日志失败: {e}'], 'log_file': path}


def start_enable(params=None, *args, **kwargs):
    """应用启动时自启（由 main_noui._post_setup 后台线程调用）。"""
    try:
        cfg = _load_config()
        if cfg.get('enabled'):
            _ensure_peer_sync()
        if cfg.get('autostart') and cfg.get('enabled') and not _is_running():
            logger.info('自启广播中继')
            start()
    except Exception as e:
        logger.warning(f'广播中继自启失败: {e}')


def stop_all(params=None, *args, **kwargs):
    """完全卸载 / 退出时调用（默认不随 UI 关闭而停止）。"""
    try:
        stop()
    except Exception as e:
        logger.warning(f'停止广播中继失败: {e}')
