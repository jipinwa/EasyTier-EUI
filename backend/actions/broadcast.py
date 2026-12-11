#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""广播中继（二层发现）管理接口。

配置与状态保存在 data_dir/broadcast/ 下，中继本体是独立常驻进程
（broadcast_relay.py），因此 CGI / 飞牛 / 桌面 / Docker 各种运行模式都适用，
Web 服务关闭后中继仍可继续工作，与 EasyTier 内核行为一致。
"""
import ipaddress
import json
import logging
import os
import socket
import sys
import time

import broadcast_relay
from http_dispatcher.dispatcher import HttpException
from locales import get_message
from utils import process_util, run_configs

logger = logging.getLogger(__name__)

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _dir() -> str:
    return os.path.join(run_configs.data_dir(), 'broadcast')


def _config_file() -> str:
    return os.path.join(_dir(), 'broadcast.json')


def _status_file() -> str:
    return os.path.join(_dir(), 'status.json')


def _log_file() -> str:
    return os.path.join(run_configs.log_dir(), 'broadcast', 'relay.log')


def _pid_file() -> str:
    return os.path.join(_dir(), 'relay.pid')


def _runtime_paths() -> dict:
    return {'status_file': _status_file(), 'log_file': _log_file()}


def _load_config() -> dict:
    cfg = dict(broadcast_relay.DEFAULT_CONFIG)
    path = _config_file()
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                cfg.update(json.load(f) or {})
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


def _daemon_cmd() -> list:
    """PyInstaller 打包模式复用主 exe 的 --broadcast-daemon 入口；
    开发模式与 CGI（飞牛 / Docker-CGI）直接运行 backend/broadcast_relay.py。"""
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
    allowed = set(broadcast_relay.DEFAULT_CONFIG.keys())
    cfg = _load_config()
    for key, value in (data or {}).items():
        if key in allowed:
            cfg[key] = value

    if cfg.get('role') == 'camera':
        cfg['role'] = 'device'      # 兼容旧配置中的「摄像头侧」命名
    if cfg.get('role') not in ('auto', 'device', 'client'):
        raise HttpException(get_message('broadcast.invalid_role'))
    mode = str(cfg.get('capture_mode') or 'auto')
    if mode not in broadcast_relay.CAPTURE_MODE_MAP:
        raise HttpException(get_message('broadcast.invalid_capture_mode'))
    cfg['capture_mode'] = mode
    try:
        port = int(cfg.get('tunnel_port') or 0)
    except (TypeError, ValueError):
        port = 0
    if not (1 <= port <= 65535):
        raise HttpException(get_message('broadcast.invalid_tunnel_port'))
    cfg['tunnel_port'] = port

    addr = str(cfg.get('broadcast_addr') or '')
    if not _valid_ip(addr):
        raise HttpException(get_message('broadcast.invalid_broadcast_addr'))
    cfg['broadcast_addr'] = addr

    groups = []
    for g in cfg.get('multicast_groups') or []:
        g = str(g).strip()
        if not g:
            continue
        if not _valid_ip(g) or not ipaddress.ip_address(g).is_multicast:
            raise HttpException(get_message('broadcast.invalid_multicast', group=g))
        groups.append(g)
    cfg['multicast_groups'] = groups

    valid_presets = {p['key'] for p in broadcast_relay.PRESETS}
    cfg['presets'] = [p for p in (cfg.get('presets') or []) if p in valid_presets]

    ports = []
    for p in cfg.get('custom_ports') or []:
        try:
            p = int(p)
        except (TypeError, ValueError):
            raise HttpException(get_message('broadcast.invalid_port', port=p))
        if not (1 <= p <= 65535):
            raise HttpException(get_message('broadcast.invalid_port', port=p))
        if p not in ports:
            ports.append(p)
    cfg['custom_ports'] = ports

    excludes = []
    for p in cfg.get('exclude_ports') or []:
        try:
            p = int(p)
        except (TypeError, ValueError):
            raise HttpException(get_message('broadcast.invalid_port', port=p))
        if not (1 <= p <= 65535):
            raise HttpException(get_message('broadcast.invalid_port', port=p))
        if p not in excludes:
            excludes.append(p)
    cfg['exclude_ports'] = excludes

    try:
        rate = int(cfg.get('rate_limit') or 0)
    except (TypeError, ValueError):
        raise HttpException(get_message('broadcast.invalid_rate_limit'))
    if not (0 <= rate <= 100000):
        raise HttpException(get_message('broadcast.invalid_rate_limit'))
    cfg['rate_limit'] = rate

    peers = []
    for p in cfg.get('peers') or []:
        p = str(p).strip()
        if not p:
            continue
        # 允许 IP 或可解析域名（如 Magic DNS 名称）
        if not _valid_ip(p):
            try:
                socket.getaddrinfo(p, None, socket.AF_INET)
            except socket.gaierror:
                raise HttpException(get_message('broadcast.invalid_peer', peer=p))
        if p not in peers:
            peers.append(p)
    cfg['peers'] = peers

    cfg['interfaces'] = [str(i) for i in (cfg.get('interfaces') or []) if i]
    cfg['secret'] = str(cfg.get('secret') or '')
    cfg['enabled'] = bool(cfg.get('enabled'))
    cfg['autostart'] = bool(cfg.get('autostart'))
    cfg['spoof_source'] = bool(cfg.get('spoof_source'))
    cfg['auto_listen_ports'] = bool(cfg.get('auto_listen_ports', True))
    cfg['include_ephemeral_ports'] = bool(cfg.get('include_ephemeral_ports', False))
    cfg['auto_groups'] = bool(cfg.get('auto_groups', True))
    cfg['auto_broadcast'] = bool(cfg.get('auto_broadcast', True))
    cfg['log_level'] = str(cfg.get('log_level') or 'info').lower()
    if cfg['log_level'] not in ('debug', 'info', 'warning', 'error'):
        cfg['log_level'] = 'info'
    return cfg


# ------------------------------------------------------------------ API
def get_config(params=None, *args, **kwargs):
    cfg = _load_config()
    # CGI（飞牛 / Docker-CGI）没有常驻启动钩子，打开页面时做一次懒自启检查
    if run_configs.get_run_mode() != 0 and cfg.get('autostart'):
        start_enable()
    return {
        'config': cfg,
        'status': status(),
        'supported': True,
        'platform': sys.platform,
        'default_secret': broadcast_relay.DEFAULT_SECRET,
    }


def save_config(data=None, *args, **kwargs):
    cfg = _validate(data or {})
    _save_config(cfg)
    # 运行中且配置变更 → 自动重启使新配置生效
    restarted = False
    if _pm().status() and cfg.get('enabled'):
        stop()
        start()
        restarted = True
    return {'success': True, 'restarted': restarted, 'config': cfg}


def _raw_capable() -> bool:
    """raw 捕获需要管理员 / root，前端据此给出提示（不做实际提权）。"""
    try:
        if sys.platform == 'win32':
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def presets(params=None, *args, **kwargs):
    return {
        'presets': broadcast_relay.PRESETS,
        'categories': broadcast_relay.PRESET_CATEGORIES,
        'capture_modes': broadcast_relay.CAPTURE_MODES,
        'roles': [
            {'key': 'auto', 'desc_key': 'broadcast.role_auto'},
            {'key': 'device', 'desc_key': 'broadcast.role_device'},
            {'key': 'client', 'desc_key': 'broadcast.role_client'},
        ],
        'native_relay_flag': 'enable_udp_broadcast_relay',
        'tunnel_port_default': broadcast_relay.DEFAULT_TUNNEL_PORT,
        'default_exclude_ports': broadcast_relay.DEFAULT_EXCLUDE_PORTS,
        'common_groups': broadcast_relay.COMMON_MULTICAST_GROUPS,
        'raw_capable': _raw_capable(),
        'max_auto_sockets': broadcast_relay.MAX_AUTO_SOCKETS,
        'ephemeral_port_start': broadcast_relay.EPHEMERAL_PORT_START,
    }


def interfaces(params=None, *args, **kwargs):
    return {'interfaces': broadcast_relay.list_interfaces(),
            'local_ips': sorted(broadcast_relay.local_ipv4s())}


def suggest_peers(params=None, *args, **kwargs):
    """从已运行的 EasyTier 实例节点列表中提取对端虚拟 IP，供一键填充。"""
    from actions import monitor, configs as configs_action
    result = []
    profile = (params or {}).get('profile')
    profiles = [profile] if profile else [p['profile'] for p in configs_action.list_config_status()]
    seen = set()
    for pf in profiles:
        try:
            items = monitor.list({'profile': pf, 'proxy_info': 'false'}) or []
        except Exception as e:
            logger.debug(f'读取节点列表失败 {pf}: {e}')
            continue
        for item in items:
            ip = str(item.get('ipv4') or '').strip()
            if not ip or ip in seen or not _valid_ip(ip):
                continue
            if str(item.get('cost', '')) == 'Local' or item.get('peer_uri'):
                continue  # 本机 / 公共共享节点不作为中继对端
            seen.add(ip)
            result.append({'ip': ip, 'hostname': item.get('hostname') or '', 'profile': pf})
    return {'peers': result}


def start(params=None, *args, **kwargs):
    cfg = _load_config()
    if not cfg.get('enabled'):
        raise HttpException(get_message('broadcast.not_enabled'))
    if (cfg.get('capture_mode') or 'auto') == 'presets' and not broadcast_relay.resolve_ports(cfg):
        raise HttpException(get_message('broadcast.no_ports'))
    if not cfg.get('peers'):
        logger.warning('广播中继未配置对端，仍将启动（仅接收不转发）')
    _save_config(cfg)
    pm = _pm()
    if pm.status():
        return {'success': True, 'already_running': True}
    cmd = _daemon_cmd()
    logger.info(f'启动广播中继: {cmd}')
    try:
        pm.start(cmd, wait_seconds=1)
    except Exception as e:
        raise HttpException(get_message('broadcast.start_failed', error=str(e)))
    # 等待状态文件生成
    for _ in range(10):
        if _read_status().get('running'):
            break
        time.sleep(0.2)
    return {'success': True, 'status': status()}


def stop(params=None, *args, **kwargs):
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
    running = _pm().status()
    st = _read_status()
    cfg = _load_config()
    st['running'] = running
    st['config'] = {'enabled': cfg.get('enabled'), 'autostart': cfg.get('autostart'),
                    'capture_mode': cfg.get('capture_mode') or 'auto'}
    st['platform'] = sys.platform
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
        if cfg.get('autostart') and cfg.get('enabled') and not _pm().status():
            logger.info('自启广播中继')
            start()
    except Exception as e:
        logger.warning(f'广播中继自启失败: {e}')


def stop_all(params=None, *args, **kwargs):
    """完全卸载 / 停组网并退出时调用（默认不随 UI 关闭而停止）。"""
    try:
        stop()
    except Exception as e:
        logger.warning(f'停止广播中继失败: {e}')
