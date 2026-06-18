"""
=============================================================================
  PROCESS MONITOR PRO v3.0
  Monitor Avançado de Processos — UI Web Estilo Apple
=============================================================================
"""

import argparse
import hashlib
import json
import logging
import os
import platform
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from collections import deque, defaultdict
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import psutil

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

VERSION          = "3.0.0"
DEFAULT_PROCESS  = "python.exe" if platform.system() == "Windows" else "python3"
DEFAULT_HOST     = "127.0.0.1"
UI_PORT          = 8888
MONITOR_INTERVAL = 2
MAX_LOG_ENTRIES  = 1000
MAX_ALERT_ENTRIES= 500
BASE_DIR         = Path(__file__).resolve().parent
LOG_DIR          = BASE_DIR / "logs"

SUSPICIOUS_PATHS = [
    "Google\\Chrome","Mozilla\\Firefox","Microsoft\\Edge","Opera","Brave",
    "Discord","Telegram","WhatsApp","Signal","Slack","Teams",
    "\\Passwords","\\password","\\credentials","\\secrets",
    "wallet.dat","seed.txt","private_key","mnemonic","keystore",
    "Login Data","Cookies","Web Data","Autofill","History",
    "\\AppData\\Local\\Microsoft\\Credentials",
    "\\AppData\\Roaming\\Mozilla",
    "\\AppData\\Local\\Google\\Chrome\\User Data",
    "id_rsa","id_ed25519","id_ecdsa",".ssh","known_hosts",
    "KeePass","1Password","Bitwarden","LastPass","Dashlane",
    "\\Steam\\config","\\Steam\\userdata","\\Epic Games",
    ".aws/credentials",".azure","gcloud","kubectl",
    "shadow","passwd","/etc/ssh","sudoers",
    "ntds.dit","sam","system32\\config",
    "\\Recent","\\Downloads",
]

SUSPICIOUS_PORTS = {
    4444:"Metasploit",1337:"C2 common",31337:"Back Orifice",
    9001:"Tor relay",9050:"Tor SOCKS",9150:"Tor Browser",
    6667:"IRC",6666:"IRC",1080:"SOCKS proxy",3389:"RDP",
    5900:"VNC",4899:"Radmin",
}

SUSPICIOUS_DNS_KEYWORDS = [
    "pastebin","raw.githubusercontent","ngrok","serveo","localtunnel",
    "duckdns","no-ip","dynu","freedns","afraid.org",
    "discordapp","webhook","bit.ly","tinyurl",
]

LOG_DIR.mkdir(exist_ok=True)
log_filename = LOG_DIR / f"monitor_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(log_filename, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ]
)
logger = logging.getLogger("ProcessMonitorPro")


# ─────────────────────────────────────────────────
#  CONFIGURAÇÃO PERSISTENTE
# ─────────────────────────────────────────────────

DEFAULT_SETTINGS = {
    "theme":                  "light",
    "accent_color":           "#0071e3",
    "monitor_interval":       2,
    "cpu_alert_threshold":    80,
    "mem_alert_threshold_mb": 500,
    "net_alert_threshold_kbps": 2048,
    "show_env_vars":          False,
    "show_dll_list":          True,
    "show_threads_panel":     True,
    "auto_scroll_alerts":     True,
    "max_alerts_display":     200,
    "highlight_suspicious":   True,
    "compact_mode":           False,
    "notification_level":     "INFO",
    "reverse_dns":            True,
    "track_children":         True,
    "track_files":            True,
    "track_network":          True,
}

SETTINGS_FILE = BASE_DIR / "monitor_settings.json"

def load_settings() -> dict:
    try:
        if os.path.exists(SETTINGS_FILE):
            with open(SETTINGS_FILE) as f:
                saved = json.load(f)
                m = dict(DEFAULT_SETTINGS)
                m.update(saved)
                return m
    except Exception:
        pass
    return dict(DEFAULT_SETTINGS)

def save_settings(s: dict):
    try:
        m = dict(DEFAULT_SETTINGS)
        m.update(s)
        with open(SETTINGS_FILE, "w") as f:
            json.dump(m, f, indent=2)
    except Exception as e:
        logger.error(f"save_settings: {e}")


# ─────────────────────────────────────────────────
#  ESTADO GLOBAL
# ─────────────────────────────────────────────────

class MonitorState:
    def __init__(self):
        self.lock               = threading.RLock()
        self.running            = False
        self.target_process     = DEFAULT_PROCESS
        self.target_pid         = None
        self.process_info       = {}
        self.alerts             = deque(maxlen=MAX_ALERT_ENTRIES)
        self.logs               = deque(maxlen=MAX_LOG_ENTRIES)
        self.cpu_history        = deque(maxlen=120)
        self.mem_history        = deque(maxlen=120)
        self.network_history    = deque(maxlen=120)
        self.io_history         = deque(maxlen=120)
        self.thread_history     = deque(maxlen=120)
        self.fd_history         = deque(maxlen=120)
        self.open_files_cache   = {}
        self.known_connections  = {}
        self.known_children     = {}
        self.alert_count        = defaultdict(int)
        self.start_time         = None
        self.last_net_bytes     = (0, 0)
        self.last_io_bytes      = (0, 0)
        self.last_sample_time   = time.time()
        self.suspicious_file_count = 0
        self.total_connections  = 0
        self.total_alerts       = 0
        self.session_id         = hashlib.md5(str(time.time()).encode()).hexdigest()[:10]
        self.settings           = load_settings()
        self.dns_cache          = {}
        self.binary_hash        = None
        self.binary_size        = None
        self.process_lifetime_start = None
        self.peak_cpu           = 0.0
        self.peak_mem_mb        = 0.0
        self.total_bytes_sent   = 0
        self.total_bytes_recv   = 0
        self.total_disk_read    = 0
        self.total_disk_write   = 0
        self.reconnect_count    = 0
        self.timeline_events    = deque(maxlen=300)

    def add_alert(self, level: str, category: str, message: str, details: dict = None):
        lvl_order = {"INFO":0,"WARNING":1,"CRITICAL":2}
        min_lvl   = self.settings.get("notification_level","INFO")
        if lvl_order.get(level,0) < lvl_order.get(min_lvl,0):
            return
        entry = {
            "id":        self.total_alerts,
            "timestamp": datetime.now().isoformat(),
            "level":     level,
            "category":  category,
            "message":   message,
            "details":   details or {},
        }
        with self.lock:
            self.alerts.appendleft(entry)
            self.alert_count[level] += 1
            self.total_alerts += 1
            self.timeline_events.appendleft({
                "ts":  datetime.now().strftime("%H:%M:%S"),
                "lvl": level, "cat": category,
                "msg": message[:70],
            })
        log_fn = logger.error if level=="CRITICAL" else (logger.warning if level=="WARNING" else logger.info)
        log_fn(f"[{category}] {message}")

    def add_log(self, msg: str, level: str = "INFO"):
        with self.lock:
            self.logs.appendleft({
                "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
                "level": level, "message": msg,
            })

    def get_snapshot(self) -> dict:
        with self.lock:
            uptime = (time.time() - self.start_time) if self.start_time else 0
            proc_up = int(time.time() - self.process_lifetime_start) if self.process_lifetime_start else None
            return {
                "running":             self.running,
                "target":              self.target_process,
                "pid":                 self.target_pid,
                "process_info":        dict(self.process_info),
                "alerts":              list(self.alerts)[:200],
                "logs":                list(self.logs)[:100],
                "cpu_history":         list(self.cpu_history),
                "mem_history":         list(self.mem_history),
                "network_history":     list(self.network_history),
                "io_history":          list(self.io_history),
                "thread_history":      list(self.thread_history),
                "fd_history":          list(self.fd_history),
                "alert_counts":        dict(self.alert_count),
                "total_alerts":        self.total_alerts,
                "suspicious_files":    self.suspicious_file_count,
                "total_connections":   self.total_connections,
                "uptime_seconds":      int(uptime),
                "proc_uptime_seconds": proc_up,
                "session_id":          self.session_id,
                "version":             VERSION,
                "peak_cpu":            self.peak_cpu,
                "peak_mem_mb":         self.peak_mem_mb,
                "total_bytes_sent":    self.total_bytes_sent,
                "total_bytes_recv":    self.total_bytes_recv,
                "total_disk_read":     self.total_disk_read,
                "total_disk_write":    self.total_disk_write,
                "reconnect_count":     self.reconnect_count,
                "binary_hash":         self.binary_hash,
                "binary_size":         self.binary_size,
                "settings":            dict(self.settings),
                "timeline":            list(self.timeline_events)[:80],
                "open_files_count":    len(self.open_files_cache),
                "known_conn_count":    len(self.known_connections),
                "known_children_count":len(self.known_children),
                "log_file":            log_filename,
            }

state = MonitorState()


# ─────────────────────────────────────────────────
#  UTILITÁRIOS
# ─────────────────────────────────────────────────

def get_full_system_info() -> dict:
    try:
        mem    = psutil.virtual_memory()
        swap   = psutil.swap_memory()
        disk   = psutil.disk_usage("/")
        net_io = psutil.net_io_counters()
        boot   = datetime.fromtimestamp(psutil.boot_time())
        cpufreq = None
        try:
            cpufreq = psutil.cpu_freq()
        except Exception:
            pass
        per_cpu = psutil.cpu_percent(percpu=True, interval=None)
        temps = {}
        try:
            for name, entries in (psutil.sensors_temperatures() or {}).items():
                if entries:
                    temps[name] = round(entries[0].current, 1)
        except Exception:
            pass
        bat = None
        try:
            b = psutil.sensors_battery()
            if b:
                bat = {"percent": round(b.percent,1), "charging": b.power_plugged,
                       "secs_left": b.secsleft if b.secsleft != psutil.POWER_TIME_UNLIMITED else -1}
        except Exception:
            pass
        nics = {}
        try:
            stats = psutil.net_if_stats()
            for nic, addrs in psutil.net_if_addrs().items():
                for a in addrs:
                    if a.family == socket.AF_INET:
                        st = stats.get(nic)
                        nics[nic] = {"ip": a.address, "netmask": a.netmask or "",
                                     "speed_mbps": st.speed if st else 0,
                                     "up": st.isup if st else False,
                                     "mtu": st.mtu if st else 0}
                        break
        except Exception:
            pass
        disks = []
        try:
            for part in psutil.disk_partitions():
                try:
                    u = psutil.disk_usage(part.mountpoint)
                    disks.append({"device": part.device, "mountpoint": part.mountpoint,
                                  "fstype": part.fstype, "total_gb": round(u.total/1024**3,1),
                                  "used_gb": round(u.used/1024**3,1), "free_gb": round(u.free/1024**3,1),
                                  "percent": u.percent})
                except Exception:
                    pass
        except Exception:
            pass
        disk_io = {}
        try:
            di = psutil.disk_io_counters()
            disk_io = {"read_mb": round(di.read_bytes/1024**2,1),
                       "write_mb": round(di.write_bytes/1024**2,1),
                       "read_count": di.read_count, "write_count": di.write_count}
        except Exception:
            pass
        load = None
        try:
            load = [round(x,2) for x in os.getloadavg()]
        except Exception:
            pass
        net_conns = 0
        try:
            net_conns = len(psutil.net_connections())
        except Exception:
            pass
        return {
            "os":              platform.system(),
            "os_release":      platform.release(),
            "os_version":      platform.version()[:80],
            "machine":         platform.machine(),
            "hostname":        socket.gethostname(),
            "processor":       platform.processor()[:60] or "N/A",
            "python":          platform.python_version(),
            "cpu_cores_phys":  psutil.cpu_count(logical=False),
            "cpu_cores_log":   psutil.cpu_count(logical=True),
            "cpu_percent":     psutil.cpu_percent(interval=None),
            "cpu_per_core":    per_cpu,
            "cpu_freq_mhz":    round(cpufreq.current) if cpufreq else None,
            "cpu_freq_max_mhz":round(cpufreq.max)     if cpufreq else None,
            "cpu_freq_min_mhz":round(cpufreq.min)     if cpufreq else None,
            "ram_total_gb":    round(mem.total    / 1024**3, 2),
            "ram_used_gb":     round(mem.used     / 1024**3, 2),
            "ram_avail_gb":    round(mem.available/ 1024**3, 2),
            "ram_percent":     mem.percent,
            "ram_cached_gb":   round(getattr(mem,"cached",0)  / 1024**3, 2),
            "ram_buffers_gb":  round(getattr(mem,"buffers",0) / 1024**3, 2),
            "swap_total_gb":   round(swap.total   / 1024**3, 2),
            "swap_used_gb":    round(swap.used    / 1024**3, 2),
            "swap_percent":    swap.percent,
            "disk_total_gb":   round(disk.total   / 1024**3, 1),
            "disk_used_gb":    round(disk.used    / 1024**3, 1),
            "disk_free_gb":    round(disk.free    / 1024**3, 1),
            "disk_percent":    disk.percent,
            "disks":           disks,
            "disk_io":         disk_io,
            "net_bytes_sent":  net_io.bytes_sent,
            "net_bytes_recv":  net_io.bytes_recv,
            "net_packets_sent":net_io.packets_sent,
            "net_packets_recv":net_io.packets_recv,
            "net_errin":       net_io.errin,
            "net_errout":      net_io.errout,
            "net_connections": net_conns,
            "nics":            nics,
            "boot_time":       boot.isoformat(),
            "boot_time_fmt":   boot.strftime("%d/%m/%Y %H:%M"),
            "uptime_hours":    round((time.time()-psutil.boot_time())/3600, 1),
            "process_count":   len(psutil.pids()),
            "temperatures":    temps,
            "battery":         bat,
            "load_avg":        load,
        }
    except Exception as e:
        logger.error(f"get_full_system_info: {e}")
        return {}


def compute_binary_hash(exe_path: str):
    try:
        h = hashlib.sha256()
        size = os.path.getsize(exe_path)
        with open(exe_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        state.binary_hash = h.hexdigest()
        state.binary_size = size
    except Exception as e:
        state.binary_hash = f"erro: {e}"


def reverse_dns(ip: str) -> str:
    if ip in state.dns_cache:
        return state.dns_cache[ip]
    if not state.settings.get("reverse_dns", True):
        return ip
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        state.dns_cache[ip] = hostname
        return hostname
    except Exception:
        state.dns_cache[ip] = ip
        return ip


def is_suspicious_path(path: str):
    pl = path.lower()
    for p in SUSPICIOUS_PATHS:
        if p.lower() in pl:
            return True, p
    return False, ""


def is_suspicious_connection(raddr: str):
    if not raddr:
        return False, ""
    try:
        parts = raddr.rsplit(":",1)
        ip    = parts[0]
        port  = int(parts[1]) if len(parts) > 1 else 0
        if port in SUSPICIOUS_PORTS:
            return True, f"Porta {port}: {SUSPICIOUS_PORTS[port]}"
        hostname = state.dns_cache.get(ip, "")
        for kw in SUSPICIOUS_DNS_KEYWORDS:
            if kw in hostname:
                return True, f"DNS suspeito: {hostname}"
    except Exception:
        pass
    return False, ""


def bytes_human(n):
    for u in ["B","KB","MB","GB","TB"]:
        if abs(n) < 1024:
            return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"


# ─────────────────────────────────────────────────
#  COLETA DE PROCESSO
# ─────────────────────────────────────────────────

def find_process(name: str):
    for proc in psutil.process_iter(["name","pid","status"]):
        try:
            if proc.info["name"].lower() == name.lower():
                return proc
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return None


def collect_process_details(proc: psutil.Process) -> dict:
    d = {}
    try:
        with proc.oneshot():
            d["pid"]         = proc.pid
            d["name"]        = proc.name()
            d["status"]      = proc.status()
            d["cpu_percent"] = proc.cpu_percent(interval=0.1)
            try:
                ct = proc.cpu_times()
                d["cpu_user_s"]   = round(ct.user,   3)
                d["cpu_system_s"] = round(ct.system, 3)
            except Exception:
                pass
            try:
                d["cpu_affinity"] = proc.cpu_affinity()
            except Exception:
                d["cpu_affinity"] = []
            mem = proc.memory_info()
            d["mem_rss_mb"]  = round(mem.rss / 1024**2, 2)
            d["mem_vms_mb"]  = round(mem.vms / 1024**2, 2)
            d["mem_uss_mb"]  = 0
            d["mem_pss_mb"]  = 0
            try:
                mf = proc.memory_full_info()
                d["mem_uss_mb"] = round(mf.uss / 1024**2, 2)
                d["mem_pss_mb"] = round(getattr(mf,"pss",0) / 1024**2, 2)
            except Exception:
                pass
            d["mem_percent"] = round(proc.memory_percent(), 3)
            d["threads_count"] = proc.num_threads()
            try:
                d["threads_detail"] = [
                    {"id": t.id, "user": round(t.user_time,3), "sys": round(t.system_time,3)}
                    for t in proc.threads()
                ]
            except Exception:
                d["threads_detail"] = []
            try:
                io = proc.io_counters()
                d["io_read_bytes"]  = io.read_bytes
                d["io_write_bytes"] = io.write_bytes
                d["io_read_count"]  = io.read_count
                d["io_write_count"] = io.write_count
            except Exception:
                d["io_read_bytes"] = d["io_write_bytes"] = 0
                d["io_read_count"] = d["io_write_count"] = 0
            d["create_time"]   = datetime.fromtimestamp(proc.create_time()).strftime("%d/%m/%Y %H:%M:%S")
            d["create_ts"]     = proc.create_time()
            try:
                d["exe"]           = proc.exe()
            except Exception:
                d["exe"]           = "N/A"
            try:
                d["cmdline"]       = proc.cmdline()
            except Exception:
                d["cmdline"]       = []
            try:
                d["cwd"]           = proc.cwd()
            except Exception:
                d["cwd"]           = "N/A"
            try:
                d["username"]      = proc.username()
            except Exception:
                d["username"]      = "N/A"
            try:
                d["nice"]          = proc.nice()
            except Exception:
                d["nice"]          = 0
            try:
                d["ionice"]        = str(proc.ionice())
            except Exception:
                d["ionice"]        = "N/A"
            try:
                d["fd_count"]      = proc.num_fds()
            except Exception:
                try:
                    d["fd_count"]  = proc.num_handles()
                except Exception:
                    d["fd_count"]  = 0
            try:
                ctx = proc.num_ctx_switches()
                d["ctx_voluntary"]    = ctx.voluntary
                d["ctx_involuntary"]  = ctx.involuntary
            except Exception:
                d["ctx_voluntary"]    = 0
                d["ctx_involuntary"]  = 0
            try:
                d["ppid"]          = proc.ppid()
                pp = psutil.Process(proc.ppid())
                d["parent_name"]   = pp.name()
            except Exception:
                d["ppid"]          = 0
                d["parent_name"]   = "N/A"
            try:
                rl = proc.rlimit(psutil.RLIMIT_NOFILE)
                d["rlimit_files"]  = {"soft": rl[0], "hard": rl[1]}
            except Exception:
                d["rlimit_files"]  = {}
            if state.settings.get("show_env_vars", True):
                try:
                    d["env_vars"]  = proc.environ()
                except Exception:
                    d["env_vars"]  = {}
            else:
                d["env_vars"]      = {"(desativado)": "Configure em Personalizar"}
            try:
                net_connections = (
                    proc.net_connections(kind="all")
                    if hasattr(proc, "net_connections")
                    else proc.connections(kind="all")
                )
                d["connections"]   = [
                    {
                        "fd":     c.fd,
                        "family": str(c.family),
                        "type":   str(c.type),
                        "laddr":  f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                        "raddr":  f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                        "status": c.status,
                    }
                    for c in net_connections
                ]
            except Exception:
                d["connections"]   = []
            try:
                d["open_files"]    = [
                    {"path": f.path, "fd": f.fd, "mode": getattr(f,"mode","?")}
                    for f in proc.open_files()
                ]
            except Exception:
                d["open_files"]    = []
            if state.settings.get("show_dll_list", True):
                try:
                    d["maps"]      = [
                        {"addr": m.addr, "perms": m.perms, "path": m.path,
                         "rss_kb": round(m.rss/1024,1)}
                        for m in proc.memory_maps(grouped=True)
                        if m.path and not m.path.startswith("[")
                    ][:40]
                except Exception:
                    d["maps"]      = []
            else:
                d["maps"]          = []
            if state.settings.get("track_children", True):
                try:
                    children = proc.children(recursive=True)
                    d["children"]  = [
                        {"pid": c.pid, "name": c.name(), "status": c.status(),
                         "cpu": round(c.cpu_percent(interval=None),1),
                         "mem_mb": round(c.memory_info().rss/1024**2,1)}
                        for c in children
                    ]
                except Exception:
                    d["children"]  = []
            else:
                d["children"]      = []
    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
        logger.debug(f"collect_process_details: {e}")
    return d


# ─────────────────────────────────────────────────
#  MONITORES
# ─────────────────────────────────────────────────

def monitor_files(proc, details):
    if not state.settings.get("track_files", True):
        return
    current = {f["path"]: f for f in details.get("open_files", [])}
    new_paths    = set(current.keys()) - set(state.open_files_cache.keys())
    closed_paths = set(state.open_files_cache.keys()) - set(current.keys())
    for path in new_paths:
        sus, reason = is_suspicious_path(path)
        finfo = current[path]
        if sus:
            state.add_alert("CRITICAL","FILE",
                f"Arquivo sensivel: {os.path.basename(path)}",
                {"path": path, "pattern": reason, "fd": finfo.get("fd"),
                 "mode": finfo.get("mode","?")})
            with state.lock:
                state.suspicious_file_count += 1
        else:
            state.add_log(f"Arquivo aberto: {path[:100]}", "INFO")
        state.open_files_cache[path] = {
            "fd": finfo.get("fd"), "mode": finfo.get("mode","?"),
            "first_seen": datetime.now().strftime("%H:%M:%S"),
            "suspicious": sus,
        }
    for path in closed_paths:
        state.add_log(f"Arquivo fechado: {os.path.basename(path)}", "INFO")
        del state.open_files_cache[path]


def monitor_network_conns(details):
    if not state.settings.get("track_network", True):
        return
    for conn in details.get("connections", []):
        raddr  = conn.get("raddr","")
        if not raddr:
            continue
        key = (conn.get("laddr",""), raddr, conn.get("status",""), conn.get("fd",0))
        if key not in state.known_connections:
            ip = raddr.rsplit(":",1)[0] if ":" in raddr else raddr
            if ip:
                threading.Thread(target=reverse_dns, args=(ip,), daemon=True).start()
            sus, reason = is_suspicious_connection(raddr)
            hostname    = state.dns_cache.get(ip, "")
            level = "CRITICAL" if sus else "INFO"
            state.add_alert(level,"NETWORK",
                f"Conexao {conn.get('status','')} -> {raddr}" + (f" [{reason}]" if reason else ""),
                {"remote": raddr, "local": conn.get("laddr",""),
                 "status": conn.get("status",""), "hostname": hostname,
                 "reason": reason, "fd": conn.get("fd",0)})
            with state.lock:
                state.known_connections[key] = {
                    "first_seen": datetime.now().strftime("%H:%M:%S"),
                    "raddr": raddr, "laddr": conn.get("laddr",""),
                    "status": conn.get("status",""),
                    "hostname": hostname, "suspicious": sus,
                }
                state.total_connections += 1


def monitor_children(details):
    if not state.settings.get("track_children", True):
        return
    for child in details.get("children", []):
        if child["pid"] not in state.known_children:
            state.add_alert("WARNING","PROCESS",
                f"Processo filho: {child['name']} (PID {child['pid']})",
                {"child_pid": child["pid"], "child_name": child["name"],
                 "status": child["status"], "cpu": child.get("cpu",0),
                 "mem_mb": child.get("mem_mb",0)})
            with state.lock:
                state.known_children[child["pid"]] = {
                    "name": child["name"],
                    "first_seen": datetime.now().strftime("%H:%M:%S"),
                }


def monitor_resources(details):
    cpu    = details.get("cpu_percent", 0) or 0
    mem_mb = details.get("mem_rss_mb",  0) or 0
    thr    = details.get("threads_count",0) or 0
    fd     = details.get("fd_count",    0) or 0
    io_r   = details.get("io_read_bytes", 0)  or 0
    io_w   = details.get("io_write_bytes",0)  or 0
    ts     = datetime.now().strftime("%H:%M:%S")
    s      = state.settings
    prev_io = state.last_io_bytes
    with state.lock:
        state.cpu_history.append({"t": ts, "v": round(cpu,1)})
        state.mem_history.append({"t": ts, "v": round(mem_mb,1)})
        state.thread_history.append({"t": ts, "v": thr})
        state.fd_history.append({"t": ts, "v": fd})
        if cpu    > state.peak_cpu:    state.peak_cpu    = round(cpu,2)
        if mem_mb > state.peak_mem_mb: state.peak_mem_mb = round(mem_mb,2)
        state.last_io_bytes = (io_r, io_w)
    elapsed = s.get("monitor_interval", MONITOR_INTERVAL)
    if prev_io != (0,0) and elapsed > 0:
        rr = max(0, io_r - prev_io[0]) / elapsed / 1024
        wr = max(0, io_w - prev_io[1]) / elapsed / 1024
        state.io_history.append({"t": ts, "r": round(rr,1), "w": round(wr,1)})
        with state.lock:
            state.total_disk_read  += max(0, io_r - prev_io[0])
            state.total_disk_write += max(0, io_w - prev_io[1])
    if cpu    > s.get("cpu_alert_threshold", 80):
        state.add_alert("WARNING","PROCESS",
            f"CPU elevada: {cpu:.1f}%",
            {"cpu": cpu, "threshold": s.get("cpu_alert_threshold",80),
             "peak": state.peak_cpu})
    if mem_mb > s.get("mem_alert_threshold_mb", 500):
        state.add_alert("WARNING","PROCESS",
            f"Memoria elevada: {mem_mb:.1f} MB",
            {"mem_mb": mem_mb, "threshold": s.get("mem_alert_threshold_mb",500),
             "peak": state.peak_mem_mb})
    if thr > 150:
        state.add_alert("WARNING","PROCESS",
            f"Excesso de threads: {thr}",
            {"threads": thr, "pid": details.get("pid")})
    if fd  > 500:
        state.add_alert("WARNING","PROCESS",
            f"Muitos file descriptors: {fd}",
            {"fd": fd})


def monitor_network_throughput():
    try:
        net  = psutil.net_io_counters()
        now  = time.time()
        prev = state.last_net_bytes
        elapsed = now - state.last_sample_time
        with state.lock:
            state.last_net_bytes  = (net.bytes_sent, net.bytes_recv)
            state.last_sample_time = now
        if elapsed > 0 and prev != (0,0):
            sent_kb = max(0, (net.bytes_sent - prev[0])) / elapsed / 1024
            recv_kb = max(0, (net.bytes_recv - prev[1])) / elapsed / 1024
            ts = datetime.now().strftime("%H:%M:%S")
            state.network_history.append({"t": ts, "sent": round(sent_kb,1), "recv": round(recv_kb,1)})
            with state.lock:
                state.total_bytes_sent += max(0, net.bytes_sent - prev[0])
                state.total_bytes_recv += max(0, net.bytes_recv - prev[1])
            thr = state.settings.get("net_alert_threshold_kbps", 2048)
            if sent_kb > thr:
                state.add_alert("WARNING","NETWORK",
                    f"Upload elevado: {sent_kb:.0f} KB/s",
                    {"sent_kbps": round(sent_kb), "threshold": thr})
    except Exception:
        pass


# ─────────────────────────────────────────────────
#  LOOP PRINCIPAL
# ─────────────────────────────────────────────────

def monitoring_loop():
    logger.info(f"Sessao {state.session_id} | Alvo: {state.target_process}")
    state.add_log(f"Monitor iniciado — sessao {state.session_id}", "INFO")
    proc = None

    while state.running:
        try:
            if proc is None or not proc.is_running():
                proc = find_process(state.target_process)
                if proc:
                    state.target_pid = proc.pid
                    if state.process_lifetime_start is None:
                        with state.lock:
                            state.process_lifetime_start = time.time()
                    else:
                        with state.lock:
                            state.reconnect_count += 1
                    state.add_alert("INFO","PROCESS",
                        f"Processo encontrado: {state.target_process} (PID {proc.pid})",
                        {"pid": proc.pid})
                    try:
                        exe_path = proc.exe()
                        if exe_path and os.path.exists(exe_path):
                            threading.Thread(target=compute_binary_hash, args=(exe_path,), daemon=True).start()
                    except Exception:
                        pass
                else:
                    state.target_pid = None
                    with state.lock:
                        state.process_info = {}
                    state.add_log(f"'{state.target_process}' nao encontrado. Aguardando...", "WARNING")
            else:
                details = collect_process_details(proc)
                with state.lock:
                    state.process_info = details
                monitor_files(proc, details)
                monitor_network_conns(details)
                monitor_children(details)
                monitor_resources(details)
                monitor_network_throughput()

        except psutil.NoSuchProcess:
            state.add_alert("WARNING","PROCESS",
                f"Processo encerrado (PID {state.target_pid})",
                {"pid": state.target_pid})
            proc = None
            state.target_pid = None
            with state.lock:
                state.process_info = {}
                state.open_files_cache.clear()
                state.known_connections.clear()
                state.known_children.clear()
        except Exception as e:
            logger.error(f"loop: {e}", exc_info=True)
            state.add_log(f"Erro: {str(e)[:120]}", "ERROR")

        time.sleep(state.settings.get("monitor_interval", MONITOR_INTERVAL))

    state.add_log("Monitoramento encerrado.", "INFO")


# ─────────────────────────────────────────────────
#  HTTP SERVER
# ─────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send_json(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, html):
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p    = urlparse(self.path)
        path = p.path.rstrip("/")
        if path in ("","/"):
            self.send_html(UI_HTML)
        elif path == "/api/state":
            self.send_json(state.get_snapshot())
        elif path == "/api/system":
            self.send_json(get_full_system_info())
        elif path == "/api/processes":
            procs = []
            for px in psutil.process_iter(["name","pid","status","cpu_percent","memory_percent"]):
                try:
                    procs.append({"name":px.info["name"],"pid":px.info["pid"],
                                  "status":px.info["status"],
                                  "cpu":round(px.info["cpu_percent"] or 0,1),
                                  "mem_pct":round(px.info["memory_percent"] or 0,2)})
                except Exception:
                    pass
            self.send_json({"processes": sorted(procs, key=lambda x: (x["name"] or "").lower())})
        elif path == "/api/connections":
            self.send_json({"connections": [{"key":str(k),**v} for k,v in state.known_connections.items()]})
        elif path == "/api/files":
            self.send_json({"files": [{"path":k,**v} for k,v in state.open_files_cache.items()]})
        elif path == "/api/timeline":
            self.send_json({"timeline": list(state.timeline_events)})
        elif path == "/api/settings":
            self.send_json(state.settings)
        elif path == "/api/export":
            with state.lock:
                data = {
                    "export_time":  datetime.now().isoformat(),
                    "version":      VERSION,
                    "session":      state.session_id,
                    "target":       state.target_process,
                    "process_info": dict(state.process_info),
                    "alerts":       list(state.alerts),
                    "connections":  [{"key":str(k),**v} for k,v in state.known_connections.items()],
                    "open_files":   [{"path":k,**v} for k,v in state.open_files_cache.items()],
                    "summary":      dict(state.alert_count),
                    "system":       get_full_system_info(),
                    "settings":     dict(state.settings),
                }
            body = json.dumps(data, ensure_ascii=False, indent=2, default=str).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Disposition",
                f'attachment; filename="monitor_{state.session_id}.json"')
            self.send_header("Content-Length", len(body))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_json({"error":"not found"},404)

    def do_POST(self):
        p    = urlparse(self.path)
        path = p.path.rstrip("/")
        ln   = int(self.headers.get("Content-Length",0))
        body = self.rfile.read(ln)
        try:
            data = json.loads(body) if body else {}
        except Exception:
            self.send_json({"error":"invalid json"},400); return

        if path == "/api/start":
            target = data.get("process", state.target_process)
            if not state.running:
                state.target_process = target
                state.running = True
                state.start_time = time.time()
                state.process_lifetime_start = None
                state.alert_count.clear()
                state.alerts.clear()
                state.logs.clear()
                state.timeline_events.clear()
                state.suspicious_file_count = 0
                state.total_connections  = 0
                state.total_alerts       = 0
                state.peak_cpu           = 0
                state.peak_mem_mb        = 0
                state.total_bytes_sent   = 0
                state.total_bytes_recv   = 0
                state.total_disk_read    = 0
                state.total_disk_write   = 0
                state.reconnect_count    = 0
                state.binary_hash        = None
                state.binary_size        = None
                state.open_files_cache.clear()
                state.known_connections.clear()
                state.known_children.clear()
                threading.Thread(target=monitoring_loop, daemon=True).start()
                self.send_json({"status":"started","target":target})
            else:
                self.send_json({"status":"already_running"})
        elif path == "/api/stop":
            state.running = False
            self.send_json({"status":"stopped"})
        elif path == "/api/clear":
            with state.lock:
                state.alerts.clear()
                state.alert_count.clear()
                state.timeline_events.clear()
                state.suspicious_file_count = 0
                state.total_alerts = 0
            self.send_json({"status":"cleared"})
        elif path == "/api/set_target":
            t = data.get("process","")
            if t:
                state.target_process = t
                self.send_json({"status":"ok","target":t})
            else:
                self.send_json({"error":"empty"},400)
        elif path == "/api/settings":
            merged = dict(state.settings)
            merged.update(data)
            state.settings = merged
            save_settings(merged)
            self.send_json({"status":"saved","settings":merged})
        else:
            self.send_json({"error":"not found"},404)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow","GET,POST,OPTIONS")
        self.end_headers()


# ─────────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(description=f"Process Monitor Pro v{VERSION}")
    p.add_argument("--process","-p", default=DEFAULT_PROCESS)
    p.add_argument("--host",          default=DEFAULT_HOST)
    p.add_argument("--port","-P",    type=int, default=UI_PORT)
    p.add_argument("--no-ui",        action="store_true")
    p.add_argument("--no-browser",   action="store_true")
    p.add_argument("--interval","-i",type=float, default=MONITOR_INTERVAL)
    p.add_argument("--autostart","-a",action="store_true")
    return p.parse_args()

def signal_handler(sig, frame):
    state.running = False
    sys.exit(0)

def main():
    global MONITOR_INTERVAL
    args = parse_args()
    MONITOR_INTERVAL = args.interval
    state.settings["monitor_interval"] = args.interval
    signal.signal(signal.SIGINT,  signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    if args.no_ui:
        state.target_process = args.process
        state.running = True
        state.start_time = time.time()
        monitoring_loop()
        return
    try:
        server = HTTPServer((args.host, args.port), Handler)
    except OSError as e:
        logger.error(f"Nao foi possivel iniciar em {args.host}:{args.port}: {e}")
        sys.exit(1)
    display_host = "localhost" if args.host in ("127.0.0.1", "0.0.0.0", "::1") else args.host
    url = f"http://{display_host}:{args.port}"
    print(f"\n  Process Monitor Pro v{VERSION}")
    print(f"  UI  : {url}")
    print(f"  Log : {log_filename}")
    print(f"  Ctrl+C para encerrar\n")
    if not args.no_browser:
        try:
            if platform.system()=="Windows":   os.startfile(url)
            elif platform.system()=="Darwin":  subprocess.Popen(["open",url])
            else: subprocess.Popen(["xdg-open",url],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        except Exception:
            pass
    if args.autostart:
        state.target_process = args.process
        state.running = True
        state.start_time = time.time()
        threading.Thread(target=monitoring_loop, daemon=True).start()
        logger.info(f"Auto-iniciado: {args.process}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        state.running = False
        server.shutdown()

UI_HTML = '<!DOCTYPE html>\n<html lang="pt-BR">\n<head>\n<meta charset="UTF-8">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n<title>Process Monitor Pro</title>\n<style>\n@import url(\'https://fonts.googleapis.com/css2?family=DM+Mono:wght@300;400;500&family=DM+Sans:opsz,wght@9..40,300;9..40,400;9..40,500;9..40,600&display=swap\');\n*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}\n:root{\n  --bg:#f2f2f7;--bg2:#fff;--bg3:#f9f9fb;\n  --sidebar:rgba(242,242,247,.96);--glass:rgba(255,255,255,.82);\n  --border:rgba(0,0,0,.09);--border2:rgba(0,0,0,.05);\n  --text:#1c1c1e;--text2:#3a3a3c;--text3:#8e8e93;--text4:#aeaeb2;\n  --accent:#0071e3;--accent2:#2997ff;\n  --green:#34c759;--orange:#ff9500;--red:#ff3b30;--purple:#af52de;--teal:#5ac8fa;\n  --green-bg:rgba(52,199,89,.1);--orange-bg:rgba(255,149,0,.1);\n  --red-bg:rgba(255,59,48,.1);--blue-bg:rgba(0,113,227,.08);\n  --purple-bg:rgba(175,82,222,.1);--teal-bg:rgba(90,200,250,.1);\n  --sh1:0 1px 3px rgba(0,0,0,.06),0 1px 2px rgba(0,0,0,.04);\n  --sh2:0 4px 16px rgba(0,0,0,.08),0 2px 4px rgba(0,0,0,.04);\n  --r:14px;--r2:10px;--r3:7px;--blur:saturate(180%) blur(20px);\n}\n[data-theme=dark]{\n  --bg:#000;--bg2:#1c1c1e;--bg3:#2c2c2e;\n  --sidebar:rgba(28,28,30,.96);--glass:rgba(28,28,30,.82);\n  --border:rgba(255,255,255,.1);--border2:rgba(255,255,255,.06);\n  --text:#fff;--text2:#ebebf5;--text3:#8e8e93;--text4:#636366;\n}\nhtml,body{height:100%;overflow:hidden;-webkit-font-smoothing:antialiased}\nbody{background:var(--bg);color:var(--text);font-family:"DM Sans",-apple-system,sans-serif;font-size:13px}\nbody::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;\n  background:radial-gradient(ellipse 70% 45% at 15% 5%,rgba(0,113,227,.05) 0%,transparent 60%),\n  radial-gradient(ellipse 50% 35% at 85% 95%,rgba(52,199,89,.04) 0%,transparent 60%)}\n@keyframes fadeUp{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}\n@keyframes fadeIn{from{opacity:0}to{opacity:1}}\n@keyframes pulseDot{0%,100%{transform:scale(1);opacity:1}50%{transform:scale(.55);opacity:.4}}\n@keyframes countUp{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:translateY(0)}}\n.val-update{animation:countUp .22s ease both}\n/* Layout */\n.app{position:relative;z-index:1;display:grid;grid-template-rows:52px 40px 1fr;grid-template-columns:280px 1fr;height:100vh;animation:fadeIn .3s ease}\n/* Topbar */\n.topbar{grid-column:1/-1;background:var(--glass);backdrop-filter:var(--blur);-webkit-backdrop-filter:var(--blur);border-bottom:1px solid var(--border);display:flex;align-items:center;padding:0 16px;gap:10px;box-shadow:var(--sh1);position:relative;z-index:200}\n.logo{display:flex;align-items:center;gap:7px;font-size:14px;font-weight:600;letter-spacing:-.3px;color:var(--text);white-space:nowrap}\n.logo-icon{width:24px;height:24px;background:var(--accent);border-radius:6px;display:flex;align-items:center;justify-content:center;flex-shrink:0}\n.dv{width:1px;height:18px;background:var(--border);flex-shrink:0}\n.spill{display:flex;align-items:center;gap:5px;padding:3px 9px;border-radius:20px;font-size:11px;font-weight:500;transition:all .3s cubic-bezier(.22,.68,0,1.2);white-space:nowrap}\n.spill.on{background:var(--green-bg);color:var(--green)}.spill.off{background:rgba(0,0,0,.05);color:var(--text3)}\n[data-theme=dark] .spill.off{background:rgba(255,255,255,.07)}\n.dot{width:6px;height:6px;border-radius:50%;background:currentColor;flex-shrink:0}\n.spill.on .dot{animation:pulseDot 1.8s ease-in-out infinite}\n.tbr{margin-left:auto;display:flex;align-items:center;gap:7px}\n.uptime{font-family:"DM Mono",monospace;font-size:11px;color:var(--text3);padding:3px 8px;background:rgba(0,0,0,.05);border-radius:5px;letter-spacing:.5px;white-space:nowrap}\n[data-theme=dark] .uptime{background:rgba(255,255,255,.07)}\n/* Buttons */\n.btn{display:inline-flex;align-items:center;gap:5px;padding:6px 13px;border-radius:var(--r3);font-family:inherit;font-size:12px;font-weight:500;cursor:pointer;border:none;outline:none;transition:all .15s ease;white-space:nowrap}\n.btn-p{background:var(--accent);color:#fff;box-shadow:0 1px 3px rgba(0,113,227,.3)}\n.btn-p:hover{filter:brightness(1.1);transform:translateY(-1px)}\n.btn-r{background:var(--red-bg);color:var(--red)}\n.btn-r:hover{background:var(--red);color:#fff;transform:translateY(-1px)}\n.btn-g{background:rgba(0,0,0,.05);color:var(--text2)}\n[data-theme=dark] .btn-g{background:rgba(255,255,255,.08);color:var(--text2)}\n.btn-g:hover{background:rgba(0,0,0,.1);color:var(--text);transform:translateY(-1px)}\n[data-theme=dark] .btn-g:hover{background:rgba(255,255,255,.14)}\n.btn:active{transform:scale(.94)!important}\n.iw{position:relative;display:flex;align-items:center}\n.iw svg{position:absolute;left:8px;color:var(--text3);pointer-events:none}\n.pinput{background:rgba(0,0,0,.05);border:1px solid transparent;border-radius:var(--r3);padding:6px 10px 6px 28px;font-family:"DM Mono",monospace;font-size:11px;color:var(--text);width:165px;outline:none;transition:all .2s}\n.pinput:focus{background:var(--bg2);border-color:var(--accent);box-shadow:0 0 0 3px rgba(0,113,227,.12);width:205px}\n[data-theme=dark] .pinput{background:rgba(255,255,255,.08)}\n[data-theme=dark] .pinput:focus{background:var(--bg3)}\n.chips{display:flex;gap:5px}\n.chip{display:flex;align-items:center;gap:4px;padding:3px 8px;border-radius:20px;font-size:11px;font-weight:500;font-family:"DM Mono",monospace;white-space:nowrap}\n.chip .cd{width:5px;height:5px;border-radius:50%;background:currentColor}\n.chip.cr{background:var(--red-bg);color:var(--red)}\n.chip.cw{background:var(--orange-bg);color:var(--orange)}\n.chip.ci{background:var(--blue-bg);color:var(--accent)}\n/* Tabbar */\n.tabbar{grid-column:2;background:var(--bg2);border-bottom:1px solid var(--border);display:flex;align-items:stretch;padding:0 16px;gap:0;position:relative;z-index:100;overflow-x:auto}\n.tabbar::-webkit-scrollbar{height:0}\n.tab{display:flex;align-items:center;gap:5px;padding:0 14px;font-size:12px;font-weight:500;color:var(--text3);cursor:pointer;border-bottom:2px solid transparent;transition:all .2s;white-space:nowrap;flex-shrink:0}\n.tab:hover{color:var(--text2)}.tab.act{color:var(--accent);border-bottom-color:var(--accent)}\n/* Sidebar */\n.sidebar{grid-row:2/-1;background:var(--sidebar);backdrop-filter:var(--blur);-webkit-backdrop-filter:var(--blur);border-right:1px solid var(--border);overflow-y:auto;padding:12px;display:flex;flex-direction:column;gap:8px}\n.sidebar::-webkit-scrollbar{width:3px}.sidebar::-webkit-scrollbar-track{background:transparent}.sidebar::-webkit-scrollbar-thumb{background:rgba(0,0,0,.12);border-radius:2px}\n/* Cards */\n.card{background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);overflow:hidden;box-shadow:var(--sh1);transition:box-shadow .2s;animation:fadeUp .4s cubic-bezier(.22,.68,0,1.2) both}\n.card:hover{box-shadow:var(--sh2)}\n.card:nth-child(1){animation-delay:.04s}.card:nth-child(2){animation-delay:.08s}.card:nth-child(3){animation-delay:.12s}.card:nth-child(4){animation-delay:.16s}.card:nth-child(5){animation-delay:.2s}.card:nth-child(6){animation-delay:.24s}\n.ch{padding:9px 13px 8px;display:flex;align-items:center;gap:6px;border-bottom:1px solid var(--border2)}\n.ct{font-size:10px;font-weight:600;color:var(--text3);letter-spacing:.3px;text-transform:uppercase}\n.cbadge{margin-left:auto;font-family:"DM Mono",monospace;font-size:10px;padding:2px 7px;border-radius:4px}\n.cbadge.gr{background:var(--green-bg);color:var(--green)}.cbadge.bl{background:var(--blue-bg);color:var(--accent)}.cbadge.rd{background:var(--red-bg);color:var(--red)}.cbadge.gy{background:rgba(0,0,0,.06);color:var(--text3)}\n[data-theme=dark] .cbadge.gy{background:rgba(255,255,255,.08)}\n.cb{padding:11px 13px}\n/* Stats */\n.sr{display:flex;gap:6px}.sc{flex:1;display:flex;flex-direction:column;gap:2px;min-width:0}\n.sl{font-size:9px;font-weight:600;color:var(--text4);text-transform:uppercase;letter-spacing:.4px}\n.sv{font-family:"DM Mono",monospace;font-size:18px;font-weight:400;letter-spacing:-.5px;transition:all .3s;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.sv.bl{color:var(--accent)}.sv.gr{color:var(--green)}.sv.or{color:var(--orange)}.sv.rd{color:var(--red)}.sv.pu{color:var(--purple)}.sv.tl{color:var(--teal)}\n.ss{font-size:9px;color:var(--text4);font-family:"DM Mono",monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n/* Progress */\n.pg{margin-bottom:8px}.pg:last-child{margin-bottom:0}\n.pg-m{display:flex;justify-content:space-between;margin-bottom:4px;font-size:11px}\n.pg-n{color:var(--text2);font-weight:500}.pg-v{font-family:"DM Mono",monospace;color:var(--text3);font-size:10px}\n.pg-t{height:3px;background:rgba(0,0,0,.07);border-radius:2px;overflow:hidden}\n[data-theme=dark] .pg-t{background:rgba(255,255,255,.1)}\n.pg-f{height:100%;border-radius:2px;transition:width .7s cubic-bezier(.22,.68,0,1)}\n.pg-f.bl{background:var(--accent)}.pg-f.gr{background:var(--green)}.pg-f.or{background:var(--orange)}.pg-f.rd{background:var(--red)}.pg-f.pu{background:var(--purple)}\n/* Field list */\n.fl{display:flex;flex-direction:column}\n.fi{display:flex;align-items:baseline;gap:7px;padding:4px 0;border-bottom:1px solid var(--border2);font-size:11px}\n.fi:last-child{border-bottom:none}\n.fk{color:var(--text4);font-size:9px;font-weight:600;text-transform:uppercase;letter-spacing:.4px;min-width:40px;flex-shrink:0;padding-top:1px}\n.fv{font-family:"DM Mono",monospace;font-size:10px;color:var(--text2);word-break:break-all;flex:1;min-width:0}\n.fv.sus{color:var(--red);font-weight:500}\n.nopr{padding:16px 8px;display:flex;flex-direction:column;align-items:center;gap:5px;color:var(--text4);text-align:center;font-size:11px}\n/* Main */\n.main{overflow:hidden;display:flex;flex-direction:column;background:var(--bg)}\n.tc{display:none;flex:1;overflow:auto;flex-direction:column}\n.tc.act{display:flex}.tc::-webkit-scrollbar{width:4px}.tc::-webkit-scrollbar-track{background:transparent}.tc::-webkit-scrollbar-thumb{background:rgba(0,0,0,.12);border-radius:2px}\n/* Overview */\n.ov-grid{padding:12px;display:flex;flex-direction:column;gap:10px}\n.charts-row{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}\n.cc{background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);overflow:hidden;box-shadow:var(--sh1);animation:fadeUp .4s cubic-bezier(.22,.68,0,1.2) both}\n.cc:hover{box-shadow:var(--sh2)}\n.cc:nth-child(1){animation-delay:.05s}.cc:nth-child(2){animation-delay:.10s}.cc:nth-child(3){animation-delay:.15s}.cc:nth-child(4){animation-delay:.20s}\n.cch{padding:9px 12px 6px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--border2)}\n.cct{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.3px;color:var(--text3)}\n.ccv{font-family:"DM Mono",monospace;font-size:11px;font-weight:500;transition:all .3s}\n.ccb{padding:6px 8px}\ncanvas{display:block;width:100%}\n/* Alert panel */\n.ap{background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);overflow:hidden;box-shadow:var(--sh1);display:flex;flex-direction:column;animation:fadeUp .45s cubic-bezier(.22,.68,0,1.2) .18s both}\n.ap.fh{flex:1;min-height:0}\n.atb{padding:9px 13px;display:flex;align-items:center;gap:8px;border-bottom:1px solid var(--border2);flex-shrink:0}\n.att{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.3px;color:var(--text3)}\n.abad{font-family:"DM Mono",monospace;font-size:10px;padding:2px 6px;border-radius:10px;background:rgba(0,0,0,.06);color:var(--text3)}\n[data-theme=dark] .abad{background:rgba(255,255,255,.08)}\n.selp{background:rgba(0,0,0,.05);border:none;border-radius:5px;padding:4px 8px;font-family:inherit;font-size:11px;color:var(--text2);cursor:pointer;outline:none;transition:background .15s;appearance:none;-webkit-appearance:none}\n[data-theme=dark] .selp{background:rgba(255,255,255,.08);color:var(--text2)}\n.selp:hover{background:rgba(0,0,0,.09)}\n.al{overflow-y:auto;flex:1;min-height:0}\n.ar{display:grid;grid-template-columns:62px 72px 72px 1fr;gap:0;padding:6px 13px;border-bottom:1px solid var(--border2);transition:background .12s;cursor:default;align-items:center}\n.ar:hover{background:rgba(0,0,0,.02)}\n[data-theme=dark] .ar:hover{background:rgba(255,255,255,.03)}\n.ar:last-child{border-bottom:none}\n.ar.CRITICAL{border-left:2px solid var(--red);padding-left:11px}.ar.WARNING{border-left:2px solid var(--orange);padding-left:11px}.ar.INFO{border-left:2px solid var(--accent);padding-left:11px}\n.at{font-family:"DM Mono",monospace;font-size:10px;color:var(--text4)}\n.ab{display:inline-block;padding:2px 6px;border-radius:4px;font-size:9px;font-weight:700;letter-spacing:.4px;text-transform:uppercase}\n.ab.CRITICAL{background:var(--red-bg);color:var(--red)}.ab.WARNING{background:var(--orange-bg);color:var(--orange)}.ab.INFO{background:var(--blue-bg);color:var(--accent)}\n.ac{font-size:10px;font-weight:500;color:var(--text3);text-transform:uppercase;letter-spacing:.3px}\n.am{font-size:12px;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.empty{padding:32px 20px;text-align:center;color:var(--text4);font-size:12px;display:flex;flex-direction:column;align-items:center;gap:8px}\n.empty svg{opacity:.4}\n/* Details grid */\n.dg{padding:12px;display:grid;grid-template-columns:1fr 1fr;gap:10px;align-items:start}\n.df{grid-column:1/-1}\n/* Network */\n.ng{padding:12px;display:flex;flex-direction:column;gap:10px}\n.cr2{padding:7px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:1fr 1fr 80px 80px;gap:8px;align-items:center;font-size:11px;font-family:"DM Mono",monospace;cursor:default;transition:background .12s}\n.cr2:hover{background:rgba(0,0,0,.02)}\n[data-theme=dark] .cr2:hover{background:rgba(255,255,255,.03)}\n.cs{font-size:9px;font-weight:700;text-transform:uppercase;padding:2px 6px;border-radius:4px;text-align:center;white-space:nowrap}\n.cs.ESTABLISHED{background:var(--green-bg);color:var(--green)}.cs.LISTEN{background:var(--blue-bg);color:var(--accent)}.cs.TIME_WAIT{background:var(--orange-bg);color:var(--orange)}.cs.NONE{background:rgba(0,0,0,.05);color:var(--text3)}\n.csus{font-size:9px;padding:2px 6px;border-radius:4px;background:var(--red-bg);color:var(--red);font-weight:600}\n/* Files */\n.fg{padding:12px;display:flex;flex-direction:column;gap:10px}\n.fr{padding:7px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:32px 80px 40px 1fr;gap:8px;align-items:center;font-size:11px;cursor:default;transition:background .12s}\n.fr:hover{background:rgba(0,0,0,.02)}\n[data-theme=dark] .fr:hover{background:rgba(255,255,255,.03)}\n.fi2{width:28px;height:28px;border-radius:6px;display:flex;align-items:center;justify-content:center;background:var(--blue-bg);flex-shrink:0}\n.fi2.sus{background:var(--red-bg)}\n/* Threads */\n.thr-row{padding:7px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:70px 1fr 1fr 1fr;gap:8px;align-items:center;font-size:11px;font-family:"DM Mono",monospace;cursor:default;transition:background .12s}\n.thr-row:hover{background:rgba(0,0,0,.02)}\n[data-theme=dark] .thr-row:hover{background:rgba(255,255,255,.03)}\n/* Map */\n.mr{padding:6px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:100px 50px 60px 1fr;gap:8px;align-items:center;font-size:10px;font-family:"DM Mono",monospace;cursor:default;transition:background .12s}\n.mr:hover{background:rgba(0,0,0,.02)}\n[data-theme=dark] .mr:hover{background:rgba(255,255,255,.03)}\n.mp{padding:1px 5px;border-radius:3px;background:rgba(0,0,0,.06);color:var(--text3);font-size:9px}\n[data-theme=dark] .mp{background:rgba(255,255,255,.08)}\n/* Env */\n.eg{padding:12px;display:flex;flex-direction:column;gap:10px}\n.ev{padding:7px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:220px 1fr;gap:8px;align-items:start;font-size:11px;cursor:default;transition:background .12s}\n.ev:hover{background:rgba(0,0,0,.02)}\n[data-theme=dark] .ev:hover{background:rgba(255,255,255,.03)}\n.ek{font-family:"DM Mono",monospace;font-size:10px;color:var(--accent);font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.evv{font-family:"DM Mono",monospace;font-size:10px;color:var(--text2);word-break:break-all}\n.esearch{background:rgba(0,0,0,.05);border:1px solid transparent;border-radius:var(--r3);padding:5px 10px 5px 28px;font-family:"DM Mono",monospace;font-size:11px;color:var(--text);width:180px;outline:none;transition:all .2s}\n.esearch:focus{background:var(--bg2);border-color:var(--accent);box-shadow:0 0 0 3px rgba(0,113,227,.12)}\n[data-theme=dark] .esearch{background:rgba(255,255,255,.08)}\n/* System */\n.sg{padding:12px;display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px;align-items:start}\n.sf{grid-column:1/-1}\n.cc2{display:flex;flex-wrap:wrap;gap:4px;padding:4px 0}\n.cv{display:flex;flex-direction:column;align-items:center;gap:2px;flex:1;min-width:28px}\n.cvl{font-size:8px;color:var(--text4);font-family:"DM Mono",monospace}\n.cvt{width:100%;height:44px;background:rgba(0,0,0,.07);border-radius:3px;overflow:hidden;display:flex;align-items:flex-end}\n[data-theme=dark] .cvt{background:rgba(255,255,255,.1)}\n.cvf{width:100%;background:var(--accent);border-radius:3px;transition:height .5s cubic-bezier(.22,.68,0,1)}\n.cvv{font-size:8px;color:var(--text3);font-family:"DM Mono",monospace}\n.nr{padding:7px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:140px 120px 80px 80px;gap:8px;align-items:center;font-size:11px;font-family:"DM Mono",monospace}\n.dr{padding:8px 13px;border-bottom:1px solid var(--border2);font-size:11px}\n/* Logs */\n.lg{padding:12px;display:flex;flex-direction:column;gap:8px;flex:1}\n.ll{flex:1;overflow-y:auto;font-family:"DM Mono",monospace;font-size:11px;background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);box-shadow:var(--sh1)}\n.lr{padding:5px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:100px 60px 1fr;gap:6px;align-items:center;cursor:default;transition:background .1s}\n.lr:hover{background:rgba(0,0,0,.02)}\n[data-theme=dark] .lr:hover{background:rgba(255,255,255,.03)}\n.lts{font-size:10px;color:var(--text4)}.llv{font-size:9px;font-weight:700;text-transform:uppercase;padding:1px 5px;border-radius:3px}\n.llv.INFO{background:var(--blue-bg);color:var(--accent)}.llv.WARNING{background:var(--orange-bg);color:var(--orange)}.llv.ERROR{background:var(--red-bg);color:var(--red)}\n.lm{color:var(--text2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n/* Timeline */\n.tlg{padding:12px;display:flex;flex-direction:column;gap:8px;flex:1}\n.tli{display:flex;gap:10px;padding:8px 13px;border-bottom:1px solid var(--border2);align-items:flex-start;transition:background .1s;cursor:default}\n.tli:hover{background:rgba(0,0,0,.02)}\n[data-theme=dark] .tli:hover{background:rgba(255,255,255,.03)}\n.tld{width:8px;height:8px;border-radius:50%;flex-shrink:0;margin-top:3px}\n.tld.CRITICAL{background:var(--red)}.tld.WARNING{background:var(--orange)}.tld.INFO{background:var(--accent)}\n.tlts{font-family:"DM Mono",monospace;font-size:10px;color:var(--text4);flex-shrink:0;width:60px}\n.tlcat{font-size:9px;font-weight:700;text-transform:uppercase;color:var(--text3);width:68px;flex-shrink:0}\n.tlmsg{font-size:12px;color:var(--text2)}\n/* Settings */\n.setg{padding:16px;display:flex;flex-direction:column;gap:12px;max-width:640px;margin:0 auto;width:100%}\n.ss2{background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);overflow:hidden;box-shadow:var(--sh1)}\n.ssh{padding:12px 16px;border-bottom:1px solid var(--border2);font-size:12px;font-weight:600;color:var(--text2);display:flex;align-items:center;gap:6px}\n.ssb{padding:4px 0}\n.ssr{display:flex;align-items:center;justify-content:space-between;padding:10px 16px;border-bottom:1px solid var(--border2);transition:background .12s}\n.ssr:last-child{border-bottom:none}.ssr:hover{background:rgba(0,0,0,.02)}\n[data-theme=dark] .ssr:hover{background:rgba(255,255,255,.03)}\n.ssl{display:flex;flex-direction:column;gap:2px}.sst{font-size:13px;font-weight:500;color:var(--text)}.ssd{font-size:11px;color:var(--text3)}\n.ssc{flex-shrink:0;margin-left:16px}\n.tgl{position:relative;display:inline-block;width:44px;height:24px;cursor:pointer}\n.tgl input{opacity:0;width:0;height:0}\n.tgt{position:absolute;inset:0;background:rgba(0,0,0,.15);border-radius:24px;transition:background .3s}\n[data-theme=dark] .tgt{background:rgba(255,255,255,.15)}\n.tgl input:checked + .tgt{background:var(--accent)}\n.tgth{position:absolute;top:2px;left:2px;width:20px;height:20px;background:#fff;border-radius:50%;transition:transform .3s cubic-bezier(.22,.68,0,1.2);box-shadow:0 1px 4px rgba(0,0,0,.2)}\n.tgl input:checked ~ .tgth{transform:translateX(20px)}\n.ni{background:rgba(0,0,0,.05);border:1px solid transparent;border-radius:var(--r3);padding:5px 10px;font-family:"DM Mono",monospace;font-size:12px;color:var(--text);width:90px;outline:none;transition:all .2s;text-align:right}\n.ni:focus{background:var(--bg2);border-color:var(--accent);box-shadow:0 0 0 3px rgba(0,113,227,.12)}\n[data-theme=dark] .ni{background:rgba(255,255,255,.08)}\n.si{background:rgba(0,0,0,.05);border:none;border-radius:var(--r3);padding:5px 9px;font-family:inherit;font-size:11px;color:var(--text2);cursor:pointer;outline:none;appearance:none;-webkit-appearance:none}\n[data-theme=dark] .si{background:rgba(255,255,255,.08);color:var(--text2)}\n.col-row{display:flex;align-items:center;gap:8px}\n.col-dot{width:22px;height:22px;border-radius:50%;border:2px solid rgba(0,0,0,.1);cursor:pointer;transition:transform .2s;flex-shrink:0}\n.col-dot:hover{transform:scale(1.15)}.col-dot.sel{box-shadow:0 0 0 2px white,0 0 0 4px var(--dc)}\n.save-b{width:100%;padding:11px;background:var(--accent);color:#fff;border:none;border-radius:var(--r2);font-family:inherit;font-size:14px;font-weight:600;cursor:pointer;transition:all .2s;margin-top:4px}\n.save-b:hover{filter:brightness(1.1)}.save-b:active{transform:scale(.98)}\n.toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%) translateY(20px);background:var(--text);color:var(--bg2);padding:10px 20px;border-radius:20px;font-size:12px;font-weight:500;z-index:9999;opacity:0;transition:all .3s cubic-bezier(.22,.68,0,1.2);pointer-events:none;white-space:nowrap}\n.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}\n::-webkit-scrollbar{width:4px;height:4px}::-webkit-scrollbar-track{background:transparent}::-webkit-scrollbar-thumb{background:rgba(0,0,0,.12);border-radius:2px}::-webkit-scrollbar-thumb:hover{background:rgba(0,0,0,.22)}\n[data-theme=dark] ::-webkit-scrollbar-thumb{background:rgba(255,255,255,.15)}\n@media(max-width:900px){.charts-row{grid-template-columns:1fr 1fr}.dg,.sg{grid-template-columns:1fr}}\n</style>\n</head>\n<body>\n<svg width="0" height="0" style="position:absolute;overflow:hidden"><defs>\n<symbol id="ic-logo" viewBox="0 0 18 18" fill="none"><circle cx="9" cy="9" r="7.5" stroke="#fff" stroke-width="1.3"/><circle cx="9" cy="9" r="2.5" fill="#fff"/><path d="M9 2v2.5M9 13.5V16M2 9h2.5M13.5 9H16" stroke="#fff" stroke-width="1.3" stroke-linecap="round"/></symbol>\n<symbol id="ic-search" viewBox="0 0 14 14" fill="none"><circle cx="5.5" cy="5.5" r="4" stroke="currentColor" stroke-width="1.3"/><path d="M9 9l3.5 3.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></symbol>\n<symbol id="ic-play" viewBox="0 0 12 12" fill="none"><path d="M3 1.5l7 4.5-7 4.5V1.5z" fill="currentColor"/></symbol>\n<symbol id="ic-stop" viewBox="0 0 12 12" fill="none"><rect x="2" y="2" width="8" height="8" rx="1.5" fill="currentColor"/></symbol>\n<symbol id="ic-trash" viewBox="0 0 14 14" fill="none"><path d="M2 4h10M5 4V3a1 1 0 011-1h2a1 1 0 011 1v1M11 4l-.85 7.15A1 1 0 019.15 12H4.85a1 1 0 01-.99-.85L3 4" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/></symbol>\n<symbol id="ic-dl" viewBox="0 0 14 14" fill="none"><path d="M7 2v7M4.5 7L7 9.5 9.5 7M2 12h10" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/></symbol>\n<symbol id="ic-eye" viewBox="0 0 14 14" fill="none"><path d="M1 7s2.5-4 6-4 6 4 6 4-2.5 4-6 4-6-4-6-4z" stroke="currentColor" stroke-width="1.2"/><circle cx="7" cy="7" r="1.5" stroke="currentColor" stroke-width="1.2"/><path d="M2 2l10 10" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/></symbol>\n<symbol id="ic-cpu" viewBox="0 0 14 14" fill="none"><rect x="3.5" y="3.5" width="7" height="7" rx="1" stroke="currentColor" stroke-width="1.2"/><path d="M5 1v2.5M9 1v2.5M5 10.5V13M9 10.5V13M1 5h2.5M1 9h2.5M10.5 5H13M10.5 9H13" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/></symbol>\n<symbol id="ic-net" viewBox="0 0 14 14" fill="none"><circle cx="7" cy="7" r="5.5" stroke="currentColor" stroke-width="1.2"/><path d="M7 1.5c-2.5 1-4 3-4 5.5s1.5 4.5 4 5.5M7 1.5c2.5 1 4 3 4 5.5s-1.5 4.5-4 5.5M1.5 7h11" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/></symbol>\n<symbol id="ic-file" viewBox="0 0 14 14" fill="none"><path d="M8 1H3a1 1 0 00-1 1v10a1 1 0 001 1h8a1 1 0 001-1V5L8 1z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round"/><path d="M8 1v4h4" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round"/><path d="M5 8h4M5 10.5h2" stroke="currentColor" stroke-width="1.1" stroke-linecap="round"/></symbol>\n<symbol id="ic-bell" viewBox="0 0 14 14" fill="none"><path d="M7 1a4 4 0 014 4v3l1.5 2.5h-11L3 8V5a4 4 0 014-4z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round"/><path d="M5.5 10.5a1.5 1.5 0 003 0" stroke="currentColor" stroke-width="1.2"/></symbol>\n<symbol id="ic-shield" viewBox="0 0 14 14" fill="none"><path d="M7 1l5.5 2v4.5c0 3-5.5 5.5-5.5 5.5S1.5 10.5 1.5 7.5V3L7 1z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round"/></symbol>\n<symbol id="ic-thread" viewBox="0 0 14 14" fill="none"><path d="M4 2v10M7 4v8M10 2v10" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/><path d="M2 6h4M5 8h4M8 4h4" stroke="currentColor" stroke-width="1.1" stroke-linecap="round" opacity=".5"/></symbol>\n<symbol id="ic-env" viewBox="0 0 14 14" fill="none"><rect x="1" y="2" width="12" height="10" rx="1.5" stroke="currentColor" stroke-width="1.2"/><path d="M4 6l2 2-2 2M8 10h2" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/></symbol>\n<symbol id="ic-log" viewBox="0 0 14 14" fill="none"><rect x="2" y="1" width="10" height="12" rx="1.5" stroke="currentColor" stroke-width="1.2"/><path d="M4.5 5h5M4.5 7.5h5M4.5 10h3" stroke="currentColor" stroke-width="1.1" stroke-linecap="round"/></symbol>\n<symbol id="ic-time" viewBox="0 0 14 14" fill="none"><circle cx="7" cy="7" r="5.5" stroke="currentColor" stroke-width="1.2"/><path d="M7 4v3.5l2 1.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></symbol>\n<symbol id="ic-sys" viewBox="0 0 14 14" fill="none"><rect x="1" y="1" width="12" height="9" rx="1.5" stroke="currentColor" stroke-width="1.2"/><path d="M4 13h6M7 10v3" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/></symbol>\n<symbol id="ic-gear" viewBox="0 0 14 14" fill="none"><circle cx="7" cy="7" r="2" stroke="currentColor" stroke-width="1.2"/><path d="M7 1v1.5M7 11.5V13M1 7h1.5M11.5 7H13M2.93 2.93l1.06 1.06M10.01 10.01l1.06 1.06M2.93 11.07l1.06-1.06M10.01 3.99l1.06-1.06" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/></symbol>\n<symbol id="ic-dll" viewBox="0 0 14 14" fill="none"><rect x="1" y="3" width="12" height="9" rx="1.5" stroke="currentColor" stroke-width="1.2"/><path d="M4 1.5h6M4 7.5l1.5 2L4 11M8 11h2" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></symbol>\n<symbol id="ic-proc" viewBox="0 0 14 14" fill="none"><rect x="1.5" y="3" width="11" height="9" rx="1.5" stroke="currentColor" stroke-width="1.2"/><path d="M4.5 3V1.5M7 3V1M9.5 3V1.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/><path d="M4 8h2M8 8h2M4 10.5h6" stroke="currentColor" stroke-width="1.1" stroke-linecap="round" opacity=".45"/></symbol>\n</defs></svg>\n\n<div class="app" id="app">\n<header class="topbar">\n  <div class="logo"><div class="logo-icon"><svg width="14" height="14"><use href="#ic-logo"/></svg></div>Process Monitor Pro</div>\n  <div class="dv"></div>\n  <div id="spill" class="spill off"><div class="dot"></div><span id="stxt">Offline</span></div>\n  <div class="tbr">\n    <div class="iw"><svg width="12" height="12"><use href="#ic-search"/></svg><input type="text" class="pinput" id="pinput" value="Xeno.exe" placeholder="processo.exe" spellcheck="false"></div>\n    <button class="btn btn-p" onclick="startMon(event)"><svg width="9" height="9"><use href="#ic-play"/></svg>Iniciar</button>\n    <button class="btn btn-r" onclick="stopMon(event)"><svg width="9" height="9"><use href="#ic-stop"/></svg>Parar</button>\n    <button class="btn btn-g" onclick="clearAll()"><svg width="12" height="12"><use href="#ic-trash"/></svg>Limpar</button>\n    <button class="btn btn-g" onclick="exportData()"><svg width="12" height="12"><use href="#ic-dl"/></svg>Exportar</button>\n    <div class="dv"></div>\n    <div class="chips">\n      <div class="chip cr"><div class="cd"></div><span id="cc">0</span></div>\n      <div class="chip cw"><div class="cd"></div><span id="cw">0</span></div>\n      <div class="chip ci"><div class="cd"></div><span id="ci">0</span></div>\n    </div>\n    <div class="uptime" id="uptxt">00:00:00</div>\n  </div>\n</header>\n\n<aside class="sidebar">\n  <div class="card">\n    <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-proc"/></svg><div class="ct">Processo</div><div class="cbadge gy" id="pbadge" style="display:none"></div></div>\n    <div class="cb" id="pinfo"><div class="nopr"><svg width="20" height="20"><use href="#ic-eye"/></svg>Nenhum processo ativo</div></div>\n  </div>\n  <div class="card">\n    <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-cpu"/></svg><div class="ct">Recursos do Processo</div></div>\n    <div class="cb">\n      <div class="sr" style="margin-bottom:8px">\n        <div class="sc"><div class="sl">CPU</div><div class="sv bl" id="s-cpu">—</div><div class="ss" id="s-cpu-s">pico:—</div></div>\n        <div class="sc"><div class="sl">RAM RSS</div><div class="sv" id="s-mem">—</div><div class="ss" id="s-mem-s">USS:—</div></div>\n      </div>\n      <div class="sr" style="margin-bottom:8px">\n        <div class="sc"><div class="sl">Threads</div><div class="sv pu" id="s-thr">—</div></div>\n        <div class="sc"><div class="sl">Handles</div><div class="sv tl" id="s-fd">—</div></div>\n        <div class="sc"><div class="sl">PID</div><div class="sv" id="s-pid" style="font-size:13px">—</div></div>\n      </div>\n      <div class="sr">\n        <div class="sc"><div class="sl">Disk R/s</div><div class="sv gr" id="s-ior" style="font-size:13px">—</div></div>\n        <div class="sc"><div class="sl">Disk W/s</div><div class="sv or" id="s-iow" style="font-size:13px">—</div></div>\n      </div>\n    </div>\n  </div>\n  <div class="card">\n    <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-shield"/></svg><div class="ct">Sessão</div></div>\n    <div class="cb">\n      <div class="sr" style="margin-bottom:8px">\n        <div class="sc"><div class="sl">Sus.</div><div class="sv rd" id="s-sus">0</div></div>\n        <div class="sc"><div class="sl">Conex.</div><div class="sv bl" id="s-conn">0</div></div>\n        <div class="sc"><div class="sl">Alertas</div><div class="sv or" id="s-alrts">0</div></div>\n        <div class="sc"><div class="sl">Reconect.</div><div class="sv" id="s-recon" style="font-size:13px">0</div></div>\n      </div>\n      <div class="sr" style="margin-bottom:8px">\n        <div class="sc"><div class="sl">Upload Total</div><div class="sv gr" id="s-sent" style="font-size:12px">0 B</div></div>\n        <div class="sc"><div class="sl">Download Total</div><div class="sv tl" id="s-recv" style="font-size:12px">0 B</div></div>\n      </div>\n      <div class="sr">\n        <div class="sc"><div class="sl">Disco Lido</div><div class="sv" id="s-dr" style="font-size:11px">0 B</div></div>\n        <div class="sc"><div class="sl">Disco Escrito</div><div class="sv" id="s-dw" style="font-size:11px">0 B</div></div>\n      </div>\n    </div>\n  </div>\n  <div class="card">\n    <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-file"/></svg><div class="ct">Binário / Identidade</div></div>\n    <div class="cb">\n      <div class="fl">\n        <div class="fi"><div class="fk">SHA256</div><div class="fv" id="b-hash" style="font-size:9px;word-break:break-all">—</div></div>\n        <div class="fi"><div class="fk">Tamanho</div><div class="fv" id="b-size">—</div></div>\n        <div class="fi"><div class="fk">EXE</div><div class="fv" id="b-exe">—</div></div>\n        <div class="fi"><div class="fk">CWD</div><div class="fv" id="b-cwd">—</div></div>\n        <div class="fi"><div class="fk">Parent</div><div class="fv" id="b-par">—</div></div>\n        <div class="fi"><div class="fk">Usuário</div><div class="fv" id="b-usr">—</div></div>\n        <div class="fi"><div class="fk">Nice/IO</div><div class="fv" id="b-nice">—</div></div>\n        <div class="fi"><div class="fk">Criado</div><div class="fv" id="b-ctime">—</div></div>\n      </div>\n    </div>\n  </div>\n  <div class="card">\n    <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-sys"/></svg><div class="ct">Sistema</div></div>\n    <div class="cb">\n      <div class="pg"><div class="pg-m"><span class="pg-n">CPU</span><span class="pg-v" id="q-cpu">0%</span></div><div class="pg-t"><div class="pg-f bl" id="q-cpu-b" style="width:0%"></div></div></div>\n      <div class="pg"><div class="pg-m"><span class="pg-n">RAM</span><span class="pg-v" id="q-ram">0%</span></div><div class="pg-t"><div class="pg-f gr" id="q-ram-b" style="width:0%"></div></div></div>\n      <div class="pg"><div class="pg-m"><span class="pg-n">Disco</span><span class="pg-v" id="q-disk">0%</span></div><div class="pg-t"><div class="pg-f or" id="q-disk-b" style="width:0%"></div></div></div>\n      <div class="pg"><div class="pg-m"><span class="pg-n">Swap</span><span class="pg-v" id="q-swap">0%</span></div><div class="pg-t"><div class="pg-f pu" id="q-swap-b" style="width:0%"></div></div></div>\n    </div>\n  </div>\n</aside>\n\n<nav class="tabbar">\n  <div class="tab act" onclick="goTab(\'overview\',this)"><svg width="11" height="11"><use href="#ic-cpu"/></svg>Geral</div>\n  <div class="tab" onclick="goTab(\'details\',this)"><svg width="11" height="11"><use href="#ic-proc"/></svg>Detalhes</div>\n  <div class="tab" onclick="goTab(\'network\',this)"><svg width="11" height="11"><use href="#ic-net"/></svg>Rede</div>\n  <div class="tab" onclick="goTab(\'files\',this)"><svg width="11" height="11"><use href="#ic-file"/></svg>Arquivos</div>\n  <div class="tab" onclick="goTab(\'threads\',this)"><svg width="11" height="11"><use href="#ic-thread"/></svg>Threads</div>\n  <div class="tab" onclick="goTab(\'dll\',this)"><svg width="11" height="11"><use href="#ic-dll"/></svg>Mem Map</div>\n  <div class="tab" onclick="goTab(\'env\',this)"><svg width="11" height="11"><use href="#ic-env"/></svg>Variáveis</div>\n  <div class="tab" onclick="goTab(\'system\',this)"><svg width="11" height="11"><use href="#ic-sys"/></svg>Sistema</div>\n  <div class="tab" onclick="goTab(\'logs\',this)"><svg width="11" height="11"><use href="#ic-log"/></svg>Logs</div>\n  <div class="tab" onclick="goTab(\'timeline\',this)"><svg width="11" height="11"><use href="#ic-time"/></svg>Timeline</div>\n  <div class="tab" onclick="goTab(\'settings\',this)"><svg width="11" height="11"><use href="#ic-gear"/></svg>Personalizar</div>\n</nav>\n\n<!-- OVERVIEW -->\n<div class="main tc act" id="tab-overview">\n  <div class="ov-grid">\n    <div class="charts-row">\n      <div class="cc"><div class="cch"><span class="cct">CPU Processo</span><span class="ccv" id="lbl-cpu" style="color:var(--accent)">—</span></div><div class="ccb"><canvas id="c-cpu" height="72"></canvas></div></div>\n      <div class="cc"><div class="cch"><span class="cct">Mem RSS</span><span class="ccv" id="lbl-mem" style="color:var(--green)">—</span></div><div class="ccb"><canvas id="c-mem" height="72"></canvas></div></div>\n      <div class="cc"><div class="cch"><span class="cct">Rede KB/s</span><span style="display:flex;gap:8px"><span style="font-size:10px;color:var(--green);font-family:\'DM Mono\',monospace">↓<span id="lbl-recv">0</span></span><span style="font-size:10px;color:var(--accent);font-family:\'DM Mono\',monospace">↑<span id="lbl-sent">0</span></span></span></div><div class="ccb"><canvas id="c-net" height="72"></canvas></div></div>\n      <div class="cc"><div class="cch"><span class="cct">Disco KB/s</span><span style="display:flex;gap:8px"><span style="font-size:10px;color:var(--teal);font-family:\'DM Mono\',monospace">R<span id="lbl-ior">0</span></span><span style="font-size:10px;color:var(--orange);font-family:\'DM Mono\',monospace">W<span id="lbl-iow">0</span></span></span></div><div class="ccb"><canvas id="c-io" height="72"></canvas></div></div>\n    </div>\n    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">\n      <div class="cc" style="animation-delay:.25s"><div class="cch"><span class="cct">Threads</span><span class="ccv" id="lbl-thr" style="color:var(--purple)">—</span></div><div class="ccb"><canvas id="c-thr" height="56"></canvas></div></div>\n      <div class="cc" style="animation-delay:.30s"><div class="cch"><span class="cct">File Descriptors</span><span class="ccv" id="lbl-fd" style="color:var(--teal)">—</span></div><div class="ccb"><canvas id="c-fd" height="56"></canvas></div></div>\n    </div>\n  </div>\n  <div style="padding:0 12px 12px;flex:1;min-height:0;display:flex;flex-direction:column">\n    <div class="ap fh">\n      <div class="atb"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-bell"/></svg><span class="att">Feed de Alertas</span><span class="abad" id="alrt-total">0</span>\n        <div style="margin-left:auto;display:flex;gap:6px">\n          <select class="selp" id="f-cat" onchange="renderAlerts()"><option value="">Todas categorias</option><option value="FILE">Arquivo</option><option value="NETWORK">Rede</option><option value="PROCESS">Processo</option></select>\n          <select class="selp" id="f-lvl" onchange="renderAlerts()"><option value="">Todos níveis</option><option value="CRITICAL">Critical</option><option value="WARNING">Warning</option><option value="INFO">Info</option></select>\n        </div>\n      </div>\n      <div class="al" id="alert-list"><div class="empty"><svg width="26" height="26"><use href="#ic-shield"/></svg>Aguardando eventos...</div></div>\n    </div>\n  </div>\n</div>\n\n<!-- DETAILS -->\n<div class="main tc" id="tab-details">\n  <div class="dg">\n    <div class="card"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-proc"/></svg><div class="ct">Informações Gerais</div></div><div class="cb"><div class="fl" id="d-general"></div></div></div>\n    <div class="card"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-cpu"/></svg><div class="ct">CPU Detalhado</div></div><div class="cb"><div class="fl" id="d-cpu"></div></div></div>\n    <div class="card"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-shield"/></svg><div class="ct">Memória Detalhada</div></div><div class="cb"><div class="fl" id="d-mem"></div></div></div>\n    <div class="card"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-dll"/></svg><div class="ct">I/O Disco (acumulado)</div></div><div class="cb"><div class="fl" id="d-io"></div></div></div>\n    <div class="card df"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-env"/></svg><div class="ct">Linha de Comando</div></div><div class="cb"><div style="font-family:\'DM Mono\',monospace;font-size:11px;color:var(--text2);background:rgba(0,0,0,.03);border-radius:var(--r3);padding:10px;word-break:break-all;min-height:36px;white-space:pre-wrap" id="d-cmd">—</div></div></div>\n    <div class="card df"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-proc"/></svg><div class="ct">Processos Filhos</div><div class="cbadge gy" id="d-child-cnt">0</div></div><div id="d-children"><div class="empty"><svg width="22" height="22"><use href="#ic-eye"/></svg>Nenhum filho</div></div></div>\n  </div>\n</div>\n\n<!-- NETWORK -->\n<div class="main tc" id="tab-network">\n  <div class="ng">\n    <div class="card" style="animation:fadeUp .4s cubic-bezier(.22,.68,0,1.2) .05s both">\n      <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-net"/></svg><div class="ct">Conexões Ativas</div><div class="cbadge bl" id="n-live">0</div></div>\n      <div style="overflow-x:auto">\n        <div style="padding:6px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:1fr 1fr 80px 100px;gap:8px;font-size:9px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--text4)"><div>Local</div><div>Remoto</div><div>Status</div><div>Info</div></div>\n        <div id="n-live-list"><div class="empty"><svg width="22" height="22"><use href="#ic-net"/></svg>Sem conexões</div></div>\n      </div>\n    </div>\n    <div class="card" style="animation:fadeUp .4s cubic-bezier(.22,.68,0,1.2) .1s both">\n      <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-time"/></svg><div class="ct">Histórico de Conexões (Sessão)</div><div class="cbadge gy" id="n-hist">0</div></div>\n      <div style="overflow-x:auto">\n        <div style="padding:6px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:70px 1fr 1fr 80px;gap:8px;font-size:9px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--text4)"><div>Visto</div><div>Remoto</div><div>Hostname</div><div>Status</div></div>\n        <div id="n-hist-list"><div class="empty"><svg width="22" height="22"><use href="#ic-net"/></svg>Nenhuma conexão</div></div>\n      </div>\n    </div>\n  </div>\n</div>\n\n<!-- FILES -->\n<div class="main tc" id="tab-files">\n  <div class="fg">\n    <div class="card" style="animation:fadeUp .4s cubic-bezier(.22,.68,0,1.2) .05s both">\n      <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-file"/></svg><div class="ct">Arquivos Abertos</div><div class="cbadge bl" id="f-cnt">0</div><div class="cbadge rd" id="f-sus" style="display:none">0 susp.</div></div>\n      <div style="overflow-x:auto">\n        <div style="padding:6px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:32px 80px 40px 1fr;gap:8px;font-size:9px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--text4)"><div></div><div>Primeiro visto</div><div>FD</div><div>Caminho</div></div>\n        <div id="f-list"><div class="empty"><svg width="22" height="22"><use href="#ic-file"/></svg>Nenhum arquivo aberto</div></div>\n      </div>\n    </div>\n  </div>\n</div>\n\n<!-- THREADS -->\n<div class="main tc" id="tab-threads">\n  <div style="padding:12px;display:flex;flex-direction:column;gap:10px">\n    <div class="card" style="animation:fadeUp .4s cubic-bezier(.22,.68,0,1.2) .05s both">\n      <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-thread"/></svg><div class="ct">Threads do Processo</div><div class="cbadge" style="background:var(--purple-bg);color:var(--purple);margin-left:auto;font-family:\'DM Mono\',monospace;font-size:10px;padding:2px 7px;border-radius:4px" id="thr-cnt">0</div></div>\n      <div style="overflow-x:auto">\n        <div style="padding:6px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:70px 1fr 1fr 1fr;gap:8px;font-size:9px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--text4)"><div>TID</div><div>User Time (s)</div><div>Sys Time (s)</div><div>Total (s)</div></div>\n        <div id="thr-list"><div class="empty"><svg width="22" height="22"><use href="#ic-thread"/></svg>Sem dados de thread</div></div>\n      </div>\n    </div>\n  </div>\n</div>\n\n<!-- DLL / MEM MAP -->\n<div class="main tc" id="tab-dll">\n  <div class="fg">\n    <div class="card" style="animation:fadeUp .4s cubic-bezier(.22,.68,0,1.2) .05s both">\n      <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-dll"/></svg><div class="ct">Mapa de Memória / Bibliotecas</div><div class="cbadge bl" id="dll-cnt">0</div></div>\n      <div style="overflow-x:auto">\n        <div style="padding:6px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:100px 50px 60px 1fr;gap:8px;font-size:9px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--text4)"><div>Endereço</div><div>Perm</div><div>RSS KB</div><div>Caminho</div></div>\n        <div id="dll-list"><div class="empty"><svg width="22" height="22"><use href="#ic-dll"/></svg>Nenhuma biblioteca</div></div>\n      </div>\n    </div>\n  </div>\n</div>\n\n<!-- ENV -->\n<div class="main tc" id="tab-env">\n  <div class="eg">\n    <div class="card" style="animation:fadeUp .4s cubic-bezier(.22,.68,0,1.2) .05s both">\n      <div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-env"/></svg><div class="ct">Variáveis de Ambiente</div><div class="cbadge bl" id="env-cnt">0</div>\n        <div style="margin-left:auto;position:relative;display:flex;align-items:center">\n          <svg width="12" height="12" style="position:absolute;left:8px;color:var(--text3)"><use href="#ic-search"/></svg>\n          <input type="text" class="esearch" id="env-q" placeholder="Filtrar..." oninput="renderEnv()">\n        </div>\n      </div>\n      <div style="padding:6px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:220px 1fr;gap:8px;font-size:9px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--text4)"><div>Chave</div><div>Valor</div></div>\n      <div style="overflow-y:auto;max-height:calc(100vh - 200px)" id="env-list"><div class="empty"><svg width="22" height="22"><use href="#ic-env"/></svg>Sem variáveis</div></div>\n    </div>\n  </div>\n</div>\n\n<!-- SYSTEM -->\n<div class="main tc" id="tab-system">\n  <div class="sg">\n    <div class="card"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-cpu"/></svg><div class="ct">Processador</div></div><div class="cb"><div class="fl" id="sys-cpu"></div></div></div>\n    <div class="card"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-shield"/></svg><div class="ct">Memória</div></div><div class="cb"><div class="fl" id="sys-mem"></div></div></div>\n    <div class="card"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-sys"/></svg><div class="ct">Sistema Operacional</div></div><div class="cb"><div class="fl" id="sys-os"></div></div></div>\n    <div class="card sf"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-cpu"/></svg><div class="ct">CPU por Core</div></div><div class="cb"><div class="cc2" id="cpu-cores"></div></div></div>\n    <div class="card sf"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-net"/></svg><div class="ct">Interfaces de Rede</div></div>\n      <div style="overflow-x:auto"><div style="padding:6px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:140px 120px 80px 80px;gap:8px;font-size:9px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--text4)"><div>Interface</div><div>IP</div><div>Velocidade</div><div>Status</div></div>\n      <div id="sys-nics"></div></div></div>\n    <div class="card sf"><div class="ch"><svg width="11" height="11" style="color:var(--text3)"><use href="#ic-file"/></svg><div class="ct">Partições</div></div><div id="sys-disks"></div></div>\n  </div>\n</div>\n\n<!-- LOGS -->\n<div class="main tc" id="tab-logs">\n  <div class="lg">\n    <div style="display:flex;align-items:center;gap:8px"><div class="ct" style="font-size:10px;font-weight:600;color:var(--text3);text-transform:uppercase;letter-spacing:.3px">Log de Eventos</div><div class="abad" id="log-cnt">0</div><div style="margin-left:auto;font-size:11px;color:var(--text4);font-family:\'DM Mono\',monospace" id="log-fn"></div></div>\n    <div class="ll" id="log-list"><div class="empty"><svg width="22" height="22"><use href="#ic-log"/></svg>Sem eventos</div></div>\n  </div>\n</div>\n\n<!-- TIMELINE -->\n<div class="main tc" id="tab-timeline">\n  <div class="tlg">\n    <div style="display:flex;align-items:center;gap:8px"><div class="ct" style="font-size:10px;font-weight:600;color:var(--text3);text-transform:uppercase;letter-spacing:.3px">Timeline de Eventos</div><div class="abad" id="tl-cnt">0</div></div>\n    <div style="flex:1;overflow-y:auto;background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);box-shadow:var(--sh1)" id="tl-list"><div class="empty"><svg width="22" height="22"><use href="#ic-time"/></svg>Sem eventos</div></div>\n  </div>\n</div>\n\n<!-- SETTINGS -->\n<div class="main tc" id="tab-settings">\n  <div class="setg">\n    <div class="ss2">\n      <div class="ssh"><svg width="12" height="12"><use href="#ic-sys"/></svg>Aparência</div>\n      <div class="ssb">\n        <div class="ssr"><div class="ssl"><div class="sst">Tema</div><div class="ssd">Claro ou escuro</div></div><div class="ssc"><select class="si" id="sg-theme" onchange="previewTheme(this.value)"><option value="light">Claro</option><option value="dark">Escuro</option></select></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Cor de destaque</div><div class="ssd">Cor principal da interface</div></div><div class="ssc"><div class="col-row" id="col-picker">\n          <div class="col-dot sel" style="background:#0071e3;--dc:#0071e3" data-c="#0071e3" onclick="pickCol(this)"></div>\n          <div class="col-dot" style="background:#34c759;--dc:#34c759" data-c="#34c759" onclick="pickCol(this)"></div>\n          <div class="col-dot" style="background:#ff9500;--dc:#ff9500" data-c="#ff9500" onclick="pickCol(this)"></div>\n          <div class="col-dot" style="background:#ff3b30;--dc:#ff3b30" data-c="#ff3b30" onclick="pickCol(this)"></div>\n          <div class="col-dot" style="background:#af52de;--dc:#af52de" data-c="#af52de" onclick="pickCol(this)"></div>\n          <div class="col-dot" style="background:#5ac8fa;--dc:#5ac8fa" data-c="#5ac8fa" onclick="pickCol(this)"></div>\n          <div class="col-dot" style="background:#ff2d55;--dc:#ff2d55" data-c="#ff2d55" onclick="pickCol(this)"></div>\n          <input type="color" id="col-custom" style="width:22px;height:22px;border:none;border-radius:50%;cursor:pointer;background:none;padding:0" title="Personalizado" oninput="pickColVal(this.value)">\n        </div></div></div>\n      </div>\n    </div>\n    <div class="ss2">\n      <div class="ssh"><svg width="12" height="12"><use href="#ic-cpu"/></svg>Monitoramento</div>\n      <div class="ssb">\n        <div class="ssr"><div class="ssl"><div class="sst">Intervalo de coleta (s)</div><div class="ssd">Segundos entre atualizações</div></div><div class="ssc"><input type="number" class="ni" id="sg-int" min="1" max="30" step="0.5" value="2"></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Limite CPU (%)</div><div class="ssd">Alerta acima de X%</div></div><div class="ssc"><input type="number" class="ni" id="sg-cpu" min="1" max="100" value="80"></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Limite RAM (MB)</div><div class="ssd">Alerta acima de X MB</div></div><div class="ssc"><input type="number" class="ni" id="sg-mem" min="1" value="500"></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Limite Upload (KB/s)</div><div class="ssd">Alerta acima de X KB/s</div></div><div class="ssc"><input type="number" class="ni" id="sg-net" min="1" value="2048"></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Nível mínimo de alerta</div><div class="ssd">Ignorar eventos abaixo deste</div></div><div class="ssc"><select class="si" id="sg-notif"><option value="INFO">Info</option><option value="WARNING">Warning</option><option value="CRITICAL">Critical</option></select></div></div>\n      </div>\n    </div>\n    <div class="ss2">\n      <div class="ssh"><svg width="12" height="12"><use href="#ic-file"/></svg>Coleta de Dados</div>\n      <div class="ssb">\n        <div class="ssr"><div class="ssl"><div class="sst">Monitorar arquivos</div><div class="ssd">Rastrear arquivos abertos/fechados</div></div><div class="ssc"><label class="tgl"><input type="checkbox" id="sg-tf" checked><div class="tgt"></div><div class="tgth"></div></label></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Monitorar rede</div><div class="ssd">Rastrear conexões TCP/UDP</div></div><div class="ssc"><label class="tgl"><input type="checkbox" id="sg-tn" checked><div class="tgt"></div><div class="tgth"></div></label></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Processos filhos</div><div class="ssd">Detectar spawn de subprocessos</div></div><div class="ssc"><label class="tgl"><input type="checkbox" id="sg-tc" checked><div class="tgt"></div><div class="tgth"></div></label></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Variáveis de ambiente</div><div class="ssd">Coletar env vars do processo</div></div><div class="ssc"><label class="tgl"><input type="checkbox" id="sg-ev" checked><div class="tgt"></div><div class="tgth"></div></label></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Mapa de memória / DLLs</div><div class="ssd">Listar bibliotecas carregadas</div></div><div class="ssc"><label class="tgl"><input type="checkbox" id="sg-dl" checked><div class="tgt"></div><div class="tgth"></div></label></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">DNS reverso</div><div class="ssd">Resolver IPs para hostnames</div></div><div class="ssc"><label class="tgl"><input type="checkbox" id="sg-dns" checked><div class="tgt"></div><div class="tgth"></div></label></div></div>\n      </div>\n    </div>\n    <div class="ss2">\n      <div class="ssh"><svg width="12" height="12"><use href="#ic-sys"/></svg>Interface</div>\n      <div class="ssb">\n        <div class="ssr"><div class="ssl"><div class="sst">Auto-scroll alertas</div><div class="ssd">Rolar para novos alertas</div></div><div class="ssc"><label class="tgl"><input type="checkbox" id="sg-as" checked><div class="tgt"></div><div class="tgth"></div></label></div></div>\n        <div class="ssr"><div class="ssl"><div class="sst">Destacar suspeitos</div><div class="ssd">Realçar alertas CRITICAL</div></div><div class="ssc"><label class="tgl"><input type="checkbox" id="sg-hl" checked><div class="tgt"></div><div class="tgth"></div></label></div></div>\n      </div>\n    </div>\n    <button class="save-b" onclick="saveSettings()">Salvar Configurações</button>\n  </div>\n</div>\n</div>\n<div class="toast" id="toast"></div>\n\n<script>\nlet D={}, SYS={}, allAlerts=[], envVars={}, isRunning=false, uptimeSeconds=0, settings={};\nlet activeTab=\'overview\';\nlet charts={};\n\nwindow.addEventListener(\'load\',()=>{\n  initCharts(); resizeCharts();\n  fetchState(); fetchSystem();\n  setInterval(fetchState, 2000);\n  setInterval(fetchSystem, 8000);\n  setInterval(tick, 1000);\n  window.addEventListener(\'resize\',()=>{resizeCharts();redrawAll()});\n});\n\nasync function api(url,method=\'GET\',body=null){\n  const o={method,headers:{\'Content-Type\':\'application/json\'}};\n  if(body) o.body=JSON.stringify(body);\n  return (await fetch(url,o)).json();\n}\nasync function startMon(ev){animBtn(ev.currentTarget);const p=document.getElementById(\'pinput\').value.trim();if(!p)return;await api(\'/api/start\',\'POST\',{process:p});fetchState()}\nasync function stopMon(ev){animBtn(ev.currentTarget);await api(\'/api/stop\',\'POST\');fetchState()}\nasync function clearAll(){await api(\'/api/clear\',\'POST\');allAlerts=[];renderAlerts()}\nfunction exportData(){window.open(\'/api/export\',\'_blank\')}\nfunction animBtn(b){b.style.transform=\'scale(.93)\';setTimeout(()=>b.style.transform=\'\',140)}\n\nasync function fetchState(){\n  try{\n    D=await api(\'/api/state\');\n    isRunning=D.running; uptimeSeconds=D.uptime_seconds||0; settings=D.settings||{};\n    applySettings(settings); updateTopbar(); updateSidebar(); updateCharts();\n    if(D.alerts&&D.alerts.length){allAlerts=D.alerts;renderAlerts()}\n    updateDetails(); updateNetwork(); updateFiles(); updateThreads(); updateDll(); updateEnv(); updateLogs(); updateTimeline();\n  }catch(e){console.error(e)}\n}\nasync function fetchSystem(){try{SYS=await api(\'/api/system\');updateSystem();updateSysQuick()}catch(e){}}\n\nfunction applySettings(s){\n  if(!s) return;\n  const r=document.documentElement;\n  const acc=s.accent_color||\'#0071e3\';\n  r.style.setProperty(\'--accent\',acc);\n  r.style.setProperty(\'--accent2\',acc);\n  r.style.setProperty(\'--blue-bg\',hexToRgba(acc,.08));\n  const theme=s.theme||\'light\';\n  document.getElementById(\'app\').setAttribute(\'data-theme\',theme===\'dark\'?\'dark\':\'\');\n  // Sync settings form\n  const sg=document.getElementById(\'sg-theme\');if(sg) sg.value=theme;\n  const sgi=document.getElementById(\'sg-int\');if(sgi) sgi.value=s.monitor_interval||2;\n  const sgc=document.getElementById(\'sg-cpu\');if(sgc) sgc.value=s.cpu_alert_threshold||80;\n  const sgm=document.getElementById(\'sg-mem\');if(sgm) sgm.value=s.mem_alert_threshold_mb||500;\n  const sgn=document.getElementById(\'sg-net\');if(sgn) sgn.value=s.net_alert_threshold_kbps||2048;\n  const sgno=document.getElementById(\'sg-notif\');if(sgno) sgno.value=s.notification_level||\'INFO\';\n  chk(\'sg-tf\',s.track_files!==false);chk(\'sg-tn\',s.track_network!==false);chk(\'sg-tc\',s.track_children!==false);\n  chk(\'sg-ev\',s.show_env_vars!==false);chk(\'sg-dl\',s.show_dll_list!==false);chk(\'sg-dns\',s.reverse_dns!==false);\n  chk(\'sg-as\',s.auto_scroll_alerts!==false);chk(\'sg-hl\',s.highlight_suspicious!==false);\n  // Update color picker selection\n  document.querySelectorAll(\'.col-dot\').forEach(d=>{\n    d.classList.toggle(\'sel\',d.dataset.c===acc);\n  });\n}\nfunction chk(id,v){const el=document.getElementById(id);if(el) el.checked=v}\nfunction hexToRgba(hex,a){const r=parseInt(hex.slice(1,3),16),g=parseInt(hex.slice(3,5),16),b=parseInt(hex.slice(5,7),16);return `rgba(${r},${g},${b},${a})`}\n\nfunction updateTopbar(){\n  const p=document.getElementById(\'spill\'),t=document.getElementById(\'stxt\');\n  if(D.running){p.className=\'spill on\';t.textContent=D.pid?`PID ${D.pid}`:\'Buscando...\'}\n  else{p.className=\'spill off\';t.textContent=\'Offline\'}\n  const c=D.alert_counts||{};\n  setChip(\'cc\',c.CRITICAL||0);setChip(\'cw\',c.WARNING||0);setChip(\'ci\',c.INFO||0);\n}\nfunction setChip(id,val){\n  const el=document.getElementById(id);if(!el||el.textContent===String(val))return;\n  el.textContent=val;el.parentElement.classList.remove(\'val-update\');void el.parentElement.offsetWidth;el.parentElement.classList.add(\'val-update\');\n}\n\nfunction updateSidebar(){\n  const pi=D.process_info||{};\n  const badge=document.getElementById(\'pbadge\');\n  if(pi.status){badge.textContent=pi.status;badge.style.display=\'\';badge.className=\'cbadge \'+(pi.status===\'running\'?\'gr\':\'gy\')}\n  else badge.style.display=\'none\';\n  const pinfo=document.getElementById(\'pinfo\');\n  if(!pi.pid){\n    pinfo.innerHTML=\'<div class="nopr"><svg width="20" height="20"><use href="#ic-eye"/></svg>Processo não encontrado</div>\';\n  }else{\n    const up=D.proc_uptime_seconds!=null?fmtUp(D.proc_uptime_seconds):\'—\';\n    pinfo.innerHTML=`<div class="fl">${fld([\n      [\'Nome\',pi.name],[\'Status\',pi.status],[\'Usuário\',pi.username],\n      [\'Criado\',pi.create_time],[\'Uptime Proc.\',up],\n      [\'PPID\',pi.ppid?`${pi.ppid} (${pi.parent_name})`:\'—\'],\n    ])}</div>`;\n  }\n  const ioH=(D.io_history||[]).slice(-1)[0];\n  const netH=(D.network_history||[]).slice(-1)[0];\n  sv(\'s-cpu\',pi.cpu_percent!=null?pi.cpu_percent.toFixed(1)+\'%\':\'—\');\n  sv(\'s-mem\',pi.mem_rss_mb!=null?pi.mem_rss_mb.toFixed(1)+\' MB\':\'—\');\n  sv(\'s-cpu-s\',`pico: ${D.peak_cpu?D.peak_cpu.toFixed(1)+\'%\':\'—\'}`);\n  sv(\'s-mem-s\',`USS: ${pi.mem_uss_mb!=null?pi.mem_uss_mb.toFixed(1)+\' MB\':\'—\'}`);\n  sv(\'s-thr\',pi.threads_count!=null?pi.threads_count:\'—\');\n  sv(\'s-fd\',pi.fd_count!=null?pi.fd_count:\'—\');\n  sv(\'s-pid\',pi.pid||\'—\');\n  sv(\'s-ior\',ioH?ioH.r+\' KB/s\':\'—\');\n  sv(\'s-iow\',ioH?ioH.w+\' KB/s\':\'—\');\n  av(\'s-sus\',D.suspicious_files||0);av(\'s-conn\',D.total_connections||0);av(\'s-alrts\',D.total_alerts||0);av(\'s-recon\',D.reconnect_count||0);\n  sv(\'s-sent\',bh(D.total_bytes_sent||0));sv(\'s-recv\',bh(D.total_bytes_recv||0));\n  sv(\'s-dr\',bh(D.total_disk_read||0));sv(\'s-dw\',bh(D.total_disk_write||0));\n  sv(\'b-hash\',D.binary_hash?D.binary_hash.substring(0,32)+\'…\':\'—\');\n  sv(\'b-size\',D.binary_size?bh(D.binary_size):\'—\');\n  sv(\'b-exe\',(pi.exe||\'\').split(/[\\\\/]/).pop()||\'—\');\n  sv(\'b-cwd\',pi.cwd||\'—\');\n  sv(\'b-par\',pi.ppid?`${pi.ppid} (${pi.parent_name})`:\'—\');\n  sv(\'b-usr\',pi.username||\'—\');\n  sv(\'b-nice\',pi.nice!=null?`nice:${pi.nice} io:${pi.ionice||\'—\'}`:\'—\');\n  sv(\'b-ctime\',pi.create_time||\'—\');\n}\nfunction fld(rows){return rows.map(([k,v])=>`<div class="fi"><div class="fk">${k}</div><div class="fv">${e(v||\'—\')}</div></div>`).join(\'\')}\n\nfunction updateSysQuick(){\n  prog(\'q-cpu\',SYS.cpu_percent||0);prog(\'q-ram\',SYS.ram_percent||0);\n  prog(\'q-disk\',SYS.disk_percent||0);prog(\'q-swap\',SYS.swap_percent||0);\n}\nfunction prog(id,pct){\n  const p=Math.round(pct);\n  sv(id+\'-pct\',p+\'%\');const b=document.getElementById(id+\'-b\');\n  if(b){b.style.width=p+\'%\';b.className=\'pg-f \'+(p>85?\'rd\':p>65?\'or\':p>40?\'bl\':\'gr\')}\n  document.getElementById(id).textContent=p+\'%\';\n}\nfunction sprog(id,pct){const p=Math.round(pct);document.getElementById(id).textContent=p+\'%\';const b=document.getElementById(id+\'-b\');if(b){b.style.width=p+\'%\';b.className=\'pg-f \'+(p>85?\'rd\':p>65?\'or\':p>40?\'bl\':\'gr\')}}\n\n// ── ALERTS ──\nfunction renderAlerts(){\n  const cat=document.getElementById(\'f-cat\').value;\n  const lvl=document.getElementById(\'f-lvl\').value;\n  let list=allAlerts;\n  if(cat) list=list.filter(a=>a.category===cat);\n  if(lvl) list=list.filter(a=>a.level===lvl);\n  sv(\'alrt-total\',list.length);\n  const el=document.getElementById(\'alert-list\');\n  if(!list.length){el.innerHTML=\'<div class="empty"><svg width="26" height="26"><use href="#ic-shield"/></svg>Nenhum alerta</div>\';return}\n  el.innerHTML=list.map(a=>{\n    const t=a.timestamp?a.timestamp.substring(11,19):\'—\';\n    const tip=a.details?Object.entries(a.details).map(([k,v])=>`${k}:${v}`).join(\' | \'):\'\';\n    const det=a.details&&Object.keys(a.details).length?`<div style="font-size:10px;color:var(--text3);font-family:\'DM Mono\',monospace;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${e(Object.entries(a.details).map(([k,v])=>`${k}:${v}`).join(\' · \'))}</div>`:\'\';\n    return`<div class="ar ${a.level}" title="${e(tip)}">\n      <div class="at">${t}</div>\n      <div><span class="ab ${a.level}">${a.level}</span></div>\n      <div class="ac">${a.category}</div>\n      <div><div class="am">${e(a.message)}</div>${det}</div>\n    </div>`;\n  }).join(\'\');\n}\n\n// ── DETAILS TAB ──\nfunction updateDetails(){\n  const pi=D.process_info||{};\n  if(!pi.pid){\n    [\'d-general\',\'d-cpu\',\'d-mem\',\'d-io\'].forEach(id=>{sv(id,\'<div class="nopr"><svg width="20" height="20"><use href="#ic-eye"/></svg>—</div>\')});\n    return;\n  }\n  const up=D.proc_uptime_seconds!=null?fmtUp(D.proc_uptime_seconds):\'—\';\n  document.getElementById(\'d-general\').innerHTML=fld([\n    [\'PID\',pi.pid],[\'Nome\',pi.name],[\'Status\',pi.status],[\'Usuário\',pi.username],\n    [\'PID Pai\',pi.ppid?`${pi.ppid} (${pi.parent_name})`:\'—\'],\n    [\'CWD\',pi.cwd],[\'Criado\',pi.create_time],[\'Uptime\',up],\n    [\'Affinidade\',pi.cpu_affinity&&pi.cpu_affinity.length?pi.cpu_affinity.join(\',\'):\'Todos\'],\n  ]);\n  document.getElementById(\'d-cpu\').innerHTML=fld([\n    [\'% CPU\',pi.cpu_percent!=null?pi.cpu_percent.toFixed(2)+\'%\':\'—\'],\n    [\'Pico CPU\',D.peak_cpu?D.peak_cpu.toFixed(2)+\'%\':\'—\'],\n    [\'User Time\',pi.cpu_user_s!=null?pi.cpu_user_s+\'s\':\'—\'],\n    [\'Sys Time\',pi.cpu_system_s!=null?pi.cpu_system_s+\'s\':\'—\'],\n    [\'Ctx Volunt.\',pi.ctx_voluntary!=null?pi.ctx_voluntary:\'—\'],\n    [\'Ctx Involunt.\',pi.ctx_involuntary!=null?pi.ctx_involuntary:\'—\'],\n    [\'Nice\',pi.nice!=null?pi.nice:\'—\'],\n    [\'I/O Nice\',pi.ionice||\'—\'],\n    [\'Threads\',pi.threads_count],\n    [\'Handles/FD\',pi.fd_count],\n    [\'RLIMIT Files\',pi.rlimit_files?`soft:${pi.rlimit_files.soft} hard:${pi.rlimit_files.hard}`:\'—\'],\n  ]);\n  document.getElementById(\'d-mem\').innerHTML=fld([\n    [\'RSS\',pi.mem_rss_mb!=null?pi.mem_rss_mb.toFixed(2)+\' MB\':\'—\'],\n    [\'VMS\',pi.mem_vms_mb!=null?pi.mem_vms_mb.toFixed(2)+\' MB\':\'—\'],\n    [\'USS\',pi.mem_uss_mb!=null?pi.mem_uss_mb.toFixed(2)+\' MB\':\'—\'],\n    [\'PSS\',pi.mem_pss_mb!=null?pi.mem_pss_mb.toFixed(2)+\' MB\':\'—\'],\n    [\'% Mem\',pi.mem_percent!=null?pi.mem_percent.toFixed(3)+\'%\':\'—\'],\n    [\'Pico RAM\',D.peak_mem_mb?D.peak_mem_mb.toFixed(2)+\' MB\':\'—\'],\n  ]);\n  document.getElementById(\'d-io\').innerHTML=fld([\n    [\'Lido Total\',pi.io_read_bytes!=null?bh(pi.io_read_bytes):\'—\'],\n    [\'Escrito Total\',pi.io_write_bytes!=null?bh(pi.io_write_bytes):\'—\'],\n    [\'N Leituras\',pi.io_read_count!=null?pi.io_read_count:\'—\'],\n    [\'N Escritas\',pi.io_write_count!=null?pi.io_write_count:\'—\'],\n    [\'Sess. Lido\',bh(D.total_disk_read||0)],\n    [\'Sess. Escrito\',bh(D.total_disk_write||0)],\n  ]);\n  const cmd=(pi.cmdline||[]).join(\' \')||\'—\';\n  document.getElementById(\'d-cmd\').textContent=cmd;\n  const kids=pi.children||[];\n  document.getElementById(\'d-child-cnt\').textContent=kids.length;\n  const kl=document.getElementById(\'d-children\');\n  if(!kids.length){kl.innerHTML=\'<div class="empty"><svg width="22" height="22"><use href="#ic-eye"/></svg>Nenhum filho</div>\';return}\n  kl.innerHTML=`<div style="padding:6px 13px;border-bottom:1px solid var(--border2);display:grid;grid-template-columns:70px 1fr 80px 80px 80px;gap:8px;font-size:9px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--text4)"><div>PID</div><div>Nome</div><div>Status</div><div>CPU</div><div>RAM MB</div></div>`+\n    kids.map(c=>`<div class="cr2"><div style="color:var(--text3)">${c.pid}</div><div>${e(c.name)}</div><div><span class="cs ${c.status.toUpperCase()}">${c.status}</span></div><div>${c.cpu}%</div><div>${c.mem_mb} MB</div></div>`).join(\'\');\n}\n\n// ── NETWORK TAB ──\nfunction updateNetwork(){\n  const pi=D.process_info||{};\n  const live=pi.connections||[];\n  sv(\'n-live\',live.length);\n  const ll=document.getElementById(\'n-live-list\');\n  if(!live.length){ll.innerHTML=\'<div class="empty"><svg width="22" height="22"><use href="#ic-net"/></svg>Sem conexões</div>\'}\n  else ll.innerHTML=live.map(c=>{\n    const sus=c.raddr&&isSusPorted(c.raddr);\n    return`<div class="cr2">\n      <div style="font-family:\'DM Mono\',monospace;font-size:10px;color:var(--text2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${e(c.laddr||\'—\')}</div>\n      <div style="font-family:\'DM Mono\',monospace;font-size:10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap${sus?\';color:var(--red)\':\'\'}">${e(c.raddr||\'—\')}</div>\n      <div><span class="cs ${c.status}">${c.status||\'—\'}</span></div>\n      <div>${sus?`<span class="csus">SUSPEITO</span>`:\'<span style="font-size:10px;color:var(--text4)">—</span>\'}</div>\n    </div>`}).join(\'\');\n  // History\n  const hist=D.timeline?[]:[]; // we use known_connections via state\n  const hc=document.getElementById(\'n-hist\');\n  const hl=document.getElementById(\'n-hist-list\');\n  // Fetch known connections from alerts\n  const connAlerts=allAlerts.filter(a=>a.category===\'NETWORK\');\n  sv(\'n-hist\',connAlerts.length);\n  if(!connAlerts.length){hl.innerHTML=\'<div class="empty"><svg width="22" height="22"><use href="#ic-net"/></svg>Nenhum registro</div>\'}\n  else hl.innerHTML=connAlerts.slice(0,80).map(a=>{\n    const d=a.details||{};\n    const ts=a.timestamp?a.timestamp.substring(11,19):\'—\';\n    return`<div class="cr2" style="grid-template-columns:70px 1fr 1fr 80px">\n      <div style="font-family:\'DM Mono\',monospace;font-size:10px;color:var(--text4)">${ts}</div>\n      <div style="font-family:\'DM Mono\',monospace;font-size:10px;color:${d.suspicious?\'var(--red)\':\'var(--text2)\'};overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${e(d.remote||\'—\')}</div>\n      <div style="font-family:\'DM Mono\',monospace;font-size:10px;color:var(--text3);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${e(d.hostname||\'—\')}</div>\n      <div><span class="cs ${(d.status||\'\').replace(\'_\',\'_\')}">${d.status||\'—\'}</span></div>\n    </div>`;\n  }).join(\'\');\n}\nfunction isSusPorted(raddr){const p=parseInt((raddr||\'\').split(\':\').pop());return[4444,1337,31337,9001,9050,9150,6667,6666,1080,3389,5900].includes(p)}\n\n// ── FILES TAB ──\nfunction updateFiles(){\n  const pi=D.process_info||{};\n  const files=pi.open_files||[];\n  const susCnt=files.filter(f=>f.path&&isSusPath(f.path)).length;\n  sv(\'f-cnt\',files.length);\n  const fse=document.getElementById(\'f-sus\');\n  if(susCnt>0){fse.textContent=susCnt+\' susp.\';fse.style.display=\'\'}else fse.style.display=\'none\';\n  const fl=document.getElementById(\'f-list\');\n  if(!files.length){fl.innerHTML=\'<div class="empty"><svg width="22" height="22"><use href="#ic-file"/></svg>Nenhum arquivo aberto</div>\';return}\n  fl.innerHTML=files.map(f=>{\n    const sus=isSusPath(f.path);\n    const name=(f.path||\'\').split(/[\\\\/]/).pop()||f.path||\'—\';\n    return`<div class="fr">\n      <div class="fi2 ${sus?\'sus\':\'\'}"><svg width="14" height="14" style="color:${sus?\'var(--red)\':\'var(--accent)\'}"><use href="#ic-file"/></svg></div>\n      <div style="font-family:\'DM Mono\',monospace;font-size:10px;color:var(--text3)">${getCachedFileTime(f.path)}</div>\n      <div style="font-family:\'DM Mono\',monospace;font-size:10px;color:var(--text3)">${f.fd||\'—\'}</div>\n      <div style="font-family:\'DM Mono\',monospace;font-size:10px;color:${sus?\'var(--red)\':\'var(--text2)\'};overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${e(f.path)}">${sus?\'<b>⚠ </b>\':\'\'}${e(f.path)}</div>\n    </div>`;\n  }).join(\'\');\n}\nfunction getCachedFileTime(path){return \'—\'}\nfunction isSusPath(p){if(!p)return false;const l=p.toLowerCase();return[\'chrome\',\'firefox\',\'credentials\',\'password\',\'wallet.dat\',\'seed.txt\',\'id_rsa\',\'.ssh\',\'keepass\',\'1password\',\'bitwarden\'].some(s=>l.includes(s))}\n\n// ── THREADS TAB ──\nfunction updateThreads(){\n  const pi=D.process_info||{};\n  const thrds=pi.threads_detail||[];\n  sv(\'thr-cnt\',pi.threads_count||0);\n  const tl=document.getElementById(\'thr-list\');\n  if(!thrds.length){tl.innerHTML=\'<div class="empty"><svg width="22" height="22"><use href="#ic-thread"/></svg>Sem dados</div>\';return}\n  tl.innerHTML=thrds.map(t=>`<div class="thr-row">\n    <div style="color:var(--text3)">${t.id}</div>\n    <div style="color:var(--text2)">${t.user.toFixed(3)}</div>\n    <div style="color:var(--text2)">${t.sys.toFixed(3)}</div>\n    <div style="color:var(--accent)">${(t.user+t.sys).toFixed(3)}</div>\n  </div>`).join(\'\');\n}\n\n// ── DLL TAB ──\nfunction updateDll(){\n  const pi=D.process_info||{};\n  const maps=pi.maps||[];\n  sv(\'dll-cnt\',maps.length);\n  const dl=document.getElementById(\'dll-list\');\n  if(!maps.length){dl.innerHTML=\'<div class="empty"><svg width="22" height="22"><use href="#ic-dll"/></svg>Nenhuma biblioteca</div>\';return}\n  dl.innerHTML=maps.map(m=>`<div class="mr">\n    <div style="color:var(--text3);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${e(m.addr||\'—\')}</div>\n    <div><span class="mp">${e(m.perms||\'—\')}</span></div>\n    <div style="color:var(--text3)">${m.rss_kb||0}</div>\n    <div style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text2)" title="${e(m.path)}">${e((m.path||\'\').split(/[\\\\/]/).pop()||m.path||\'—\')}</div>\n  </div>`).join(\'\');\n}\n\n// ── ENV TAB ──\nfunction updateEnv(){\n  const pi=D.process_info||{};\n  envVars=pi.env_vars||{};\n  sv(\'env-cnt\',Object.keys(envVars).length);\n  renderEnv();\n}\nfunction renderEnv(){\n  const q=(document.getElementById(\'env-q\').value||\'\').toLowerCase();\n  const el=document.getElementById(\'env-list\');\n  const entries=Object.entries(envVars).filter(([k,v])=>!q||k.toLowerCase().includes(q)||String(v).toLowerCase().includes(q));\n  if(!entries.length){el.innerHTML=\'<div class="empty"><svg width="22" height="22"><use href="#ic-env"/></svg>Sem resultados</div>\';return}\n  el.innerHTML=entries.map(([k,v])=>`<div class="ev">\n    <div class="ek" title="${e(k)}">${e(k)}</div>\n    <div class="evv" title="${e(String(v))}">${e(String(v).substring(0,200))}</div>\n  </div>`).join(\'\');\n}\n\n// ── SYSTEM TAB ──\nfunction updateSystem(){\n  const s=SYS;if(!s||!s.os) return;\n  // CPU\n  document.getElementById(\'sys-cpu\').innerHTML=fld([\n    [\'Modelo\',s.processor||\'—\'],[\'Núcleos Físicos\',s.cpu_cores_phys],[\'Núcleos Lógicos\',s.cpu_cores_log],\n    [\'Frequência\',s.cpu_freq_mhz?`${s.cpu_freq_mhz} MHz (max ${s.cpu_freq_max_mhz} MHz)`:\'—\'],\n    [\'Uso Total\',s.cpu_percent?s.cpu_percent.toFixed(1)+\'%\':\'—\'],\n    [\'Load Avg\',s.load_avg?s.load_avg.join(\' / \'):\'—\'],\n  ]);\n  // Memory\n  document.getElementById(\'sys-mem\').innerHTML=fld([\n    [\'Total RAM\',s.ram_total_gb?s.ram_total_gb+\' GB\':\'—\'],\n    [\'Usada\',s.ram_used_gb?s.ram_used_gb+\' GB (\'+s.ram_percent+\'%)\':\'—\'],\n    [\'Disponível\',s.ram_avail_gb?s.ram_avail_gb+\' GB\':\'—\'],\n    [\'Cache\',s.ram_cached_gb?s.ram_cached_gb+\' GB\':\'—\'],\n    [\'Buffers\',s.ram_buffers_gb?s.ram_buffers_gb+\' GB\':\'—\'],\n    [\'Swap Total\',s.swap_total_gb?s.swap_total_gb+\' GB\':\'—\'],\n    [\'Swap Usada\',s.swap_used_gb?s.swap_used_gb+\' GB (\'+s.swap_percent+\'%)\':\'—\'],\n  ]);\n  // OS\n  document.getElementById(\'sys-os\').innerHTML=fld([\n    [\'OS\',s.os+\' \'+s.os_release],[\'Máquina\',s.machine],[\'Hostname\',s.hostname],\n    [\'Python\',s.python],[\'Boot\',s.boot_time_fmt],\n    [\'Uptime\',s.uptime_hours?s.uptime_hours+\' h\':\'—\'],\n    [\'Processos\',s.process_count],[\'Conexões\',s.net_connections],\n    [\'Bat.\',s.battery?s.battery.percent+\'% \'+(s.battery.charging?\'(carregando)\':\'(bateria)\'):\'N/A\'],\n    [\'Temp.\',Object.entries(s.temperatures||{}).map(([k,v])=>`${k}:${v}°C`).join(\' \')||\'N/A\'],\n    [\'Disco R\',s.disk_io?s.disk_io.read_mb+\' MB lidos\':\'—\'],[\'Disco W\',s.disk_io?s.disk_io.write_mb+\' MB escritos\':\'—\'],\n    [\'Pkt Env.\',s.net_packets_sent],[\'Pkt Rec.\',s.net_packets_recv],\n    [\'Erros E\',s.net_errin],[\'Erros S\',s.net_errout],\n  ]);\n  // Per-core\n  const cores=s.cpu_per_core||[];\n  document.getElementById(\'cpu-cores\').innerHTML=cores.map((v,i)=>`<div class="cv">\n    <div class="cvl">C${i}</div>\n    <div class="cvt"><div class="cvf" style="height:${v}%"></div></div>\n    <div class="cvv">${Math.round(v)}%</div>\n  </div>`).join(\'\');\n  // NICs\n  const nics=s.nics||{};\n  document.getElementById(\'sys-nics\').innerHTML=Object.entries(nics).map(([n,d])=>`<div class="nr">\n    <div style="color:var(--text2);font-weight:500">${e(n)}</div>\n    <div>${e(d.ip||\'—\')}</div>\n    <div style="color:var(--text3)">${d.speed_mbps?d.speed_mbps+\' Mbps\':\'—\'}</div>\n    <div><span class="cs ${d.up?\'ESTABLISHED\':\'NONE\'}">${d.up?\'UP\':\'DOWN\'}</span></div>\n  </div>`).join(\'\');\n  // Disks\n  const disks=s.disks||[];\n  document.getElementById(\'sys-disks\').innerHTML=disks.map(d=>`<div class="dr">\n    <div style="display:flex;justify-content:space-between;margin-bottom:4px">\n      <span style="font-family:\'DM Mono\',monospace;font-size:11px;color:var(--text2)">${e(d.device)} <span style="color:var(--text3)">(${e(d.fstype)})</span> — ${e(d.mountpoint)}</span>\n      <span style="font-family:\'DM Mono\',monospace;font-size:10px;color:var(--text3)">${d.used_gb}/${d.total_gb} GB — ${d.percent}%</span>\n    </div>\n    <div class="pg-t"><div class="pg-f ${d.percent>85?\'rd\':d.percent>65?\'or\':\'bl\'}" style="width:${d.percent}%"></div></div>\n  </div>`).join(\'\');\n}\n\n// ── LOGS TAB ──\nfunction updateLogs(){\n  const logs=D.logs||[];\n  sv(\'log-cnt\',logs.length);\n  sv(\'log-fn\',D.log_file||\'\');\n  const el=document.getElementById(\'log-list\');\n  if(!logs.length){el.innerHTML=\'<div class="empty"><svg width="22" height="22"><use href="#ic-log"/></svg>Sem eventos</div>\';return}\n  el.innerHTML=logs.map(l=>`<div class="lr">\n    <div class="lts">${e(l.timestamp||\'—\')}</div>\n    <div><span class="llv ${l.level||\'INFO\'}">${l.level||\'INFO\'}</span></div>\n    <div class="lm" title="${e(l.message)}">${e(l.message)}</div>\n  </div>`).join(\'\');\n}\n\n// ── TIMELINE TAB ──\nfunction updateTimeline(){\n  const tl=D.timeline||[];\n  sv(\'tl-cnt\',tl.length);\n  const el=document.getElementById(\'tl-list\');\n  if(!tl.length){el.innerHTML=\'<div class="empty"><svg width="22" height="22"><use href="#ic-time"/></svg>Sem eventos</div>\';return}\n  el.innerHTML=tl.map(t=>`<div class="tli">\n    <div class="tld ${t.lvl||\'INFO\'}"></div>\n    <div class="tlts">${e(t.ts||\'—\')}</div>\n    <div class="tlcat">${e(t.cat||\'—\')}</div>\n    <div class="tlmsg">${e(t.msg||\'—\')}</div>\n  </div>`).join(\'\');\n}\n\n// ── CHARTS ──\nfunction initCharts(){\n  [\'c-cpu\',\'c-mem\',\'c-net\',\'c-io\',\'c-thr\',\'c-fd\'].forEach(id=>{\n    const c=document.getElementById(id);\n    if(c) charts[id]=c.getContext(\'2d\');\n  });\n}\nfunction resizeCharts(){\n  Object.keys(charts).forEach(id=>{\n    const c=document.getElementById(id);\n    if(c){c.width=c.parentElement.clientWidth;c.height=parseInt(c.getAttribute(\'height\'))||72}\n  });\n}\nfunction redrawAll(){updateCharts()}\nfunction updateCharts(){\n  const cpu=(D.cpu_history||[]).slice(-50);\n  const mem=(D.mem_history||[]).slice(-50);\n  const net=(D.network_history||[]).slice(-50);\n  const io=(D.io_history||[]).slice(-50);\n  const thr=(D.thread_history||[]).slice(-50);\n  const fd=(D.fd_history||[]).slice(-50);\n  if(cpu.length){\n    drawLine(\'c-cpu\',cpu.map(d=>d.v),getAcc(),\'rgba(0,113,227,.15)\');\n    sv(\'lbl-cpu\',(cpu[cpu.length-1].v||0).toFixed(1)+\'%\');\n  }\n  if(mem.length){\n    drawLine(\'c-mem\',mem.map(d=>d.v),\'#34c759\',\'rgba(52,199,89,.15)\');\n    sv(\'lbl-mem\',(mem[mem.length-1].v||0).toFixed(1)+\' MB\');\n  }\n  if(net.length){\n    const sent=net.map(d=>d.sent), recv=net.map(d=>d.recv);\n    drawDualLine(\'c-net\',recv,sent,getAcc(),\'#34c759\');\n    sv(\'lbl-recv\',(recv[recv.length-1]||0).toFixed(1));\n    sv(\'lbl-sent\',(sent[sent.length-1]||0).toFixed(1));\n  }\n  if(io.length){\n    const r=io.map(d=>d.r), w=io.map(d=>d.w);\n    drawDualLine(\'c-io\',r,w,\'#5ac8fa\',\'#ff9500\');\n    sv(\'lbl-ior\',(r[r.length-1]||0).toFixed(1));\n    sv(\'lbl-iow\',(w[w.length-1]||0).toFixed(1));\n  }\n  if(thr.length){\n    drawLine(\'c-thr\',thr.map(d=>d.v),\'#af52de\',\'rgba(175,82,222,.15)\');\n    sv(\'lbl-thr\',thr[thr.length-1].v||0);\n  }\n  if(fd.length){\n    drawLine(\'c-fd\',fd.map(d=>d.v),\'#5ac8fa\',\'rgba(90,200,250,.15)\');\n    sv(\'lbl-fd\',fd[fd.length-1].v||0);\n  }\n}\nfunction getAcc(){return getComputedStyle(document.documentElement).getPropertyValue(\'--accent\').trim()||\'#0071e3\'}\nfunction drawLine(id,vals,color,fill){\n  const ctx=charts[id];if(!ctx||!vals.length)return;\n  const W=ctx.canvas.width,H=ctx.canvas.height;\n  ctx.clearRect(0,0,W,H);\n  const max=Math.max(1,...vals);\n  grid(ctx,W,H);\n  const pts=vals.map((v,i)=>[i*(W/Math.max(vals.length-1,1)),H-(v/max)*(H-6)-3]);\n  const gr=ctx.createLinearGradient(0,0,0,H);\n  gr.addColorStop(0,fill);gr.addColorStop(1,\'rgba(0,0,0,0)\');\n  ctx.beginPath();pts.forEach(([x,y],i)=>i===0?ctx.moveTo(x,y):ctx.lineTo(x,y));\n  ctx.lineTo(pts[pts.length-1][0],H);ctx.lineTo(0,H);ctx.closePath();\n  ctx.fillStyle=gr;ctx.fill();\n  ctx.beginPath();ctx.strokeStyle=color;ctx.lineWidth=1.5;ctx.lineJoin=\'round\';\n  pts.forEach(([x,y],i)=>i===0?ctx.moveTo(x,y):ctx.lineTo(x,y));ctx.stroke();\n  if(pts.length){const[lx,ly]=pts[pts.length-1];ctx.beginPath();ctx.arc(lx,ly,2.5,0,Math.PI*2);ctx.fillStyle=color;ctx.fill()}\n}\nfunction drawDualLine(id,v1,v2,c1,c2){\n  const ctx=charts[id];if(!ctx||!v1.length)return;\n  const W=ctx.canvas.width,H=ctx.canvas.height;\n  ctx.clearRect(0,0,W,H);\n  const max=Math.max(1,...v1,...v2);\n  grid(ctx,W,H);\n  [[v1,c1],[v2,c2]].forEach(([vals,col])=>{\n    const pts=vals.map((v,i)=>[i*(W/Math.max(vals.length-1,1)),H-(v/max)*(H-6)-3]);\n    ctx.beginPath();ctx.strokeStyle=col;ctx.lineWidth=1.5;ctx.lineJoin=\'round\';\n    pts.forEach(([x,y],i)=>i===0?ctx.moveTo(x,y):ctx.lineTo(x,y));ctx.stroke();\n  });\n}\nfunction grid(ctx,W,H){ctx.strokeStyle=\'rgba(0,0,0,.05)\';ctx.lineWidth=1;for(let i=1;i<4;i++){const y=Math.round(H/4*i)+.5;ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(W,y);ctx.stroke()}}\n\n// ── UPTIME ──\nfunction tick(){if(isRunning)uptimeSeconds++;const h=String(Math.floor(uptimeSeconds/3600)).padStart(2,\'0\');const m=String(Math.floor((uptimeSeconds%3600)/60)).padStart(2,\'0\');const s=String(uptimeSeconds%60).padStart(2,\'0\');sv(\'uptxt\',`${h}:${m}:${s}`)}\n\n// ── TABS ──\nfunction goTab(id,tabEl){\n  document.querySelectorAll(\'.tc\').forEach(t=>t.classList.remove(\'act\'));\n  document.querySelectorAll(\'.tab\').forEach(t=>t.classList.remove(\'act\'));\n  document.getElementById(\'tab-\'+id).classList.add(\'act\');\n  tabEl.classList.add(\'act\');\n  activeTab=id;\n  if(id===\'system\'&&SYS.os) updateSystem();\n}\n\n// ── SETTINGS ──\nfunction previewTheme(v){document.getElementById(\'app\').setAttribute(\'data-theme\',v===\'dark\'?\'dark\':\'\')}\nfunction pickCol(el){document.querySelectorAll(\'.col-dot\').forEach(d=>d.classList.remove(\'sel\'));el.classList.add(\'sel\');applyAccent(el.dataset.c||\'#0071e3\')}\nfunction pickColVal(v){document.querySelectorAll(\'.col-dot\').forEach(d=>d.classList.remove(\'sel\'));applyAccent(v)}\nfunction applyAccent(acc){\n  const r=document.documentElement;\n  r.style.setProperty(\'--accent\',acc);r.style.setProperty(\'--accent2\',acc);\n  r.style.setProperty(\'--blue-bg\',hexToRgba(acc,.08));\n}\nfunction hexToRgba(hex,a){try{const r=parseInt(hex.slice(1,3),16),g=parseInt(hex.slice(3,5),16),b=parseInt(hex.slice(5,7),16);return`rgba(${r},${g},${b},${a})`}catch(e){return`rgba(0,113,227,${a})`}}\nasync function saveSettings(){\n  const s={\n    theme:document.getElementById(\'sg-theme\').value,\n    accent_color:getComputedStyle(document.documentElement).getPropertyValue(\'--accent\').trim(),\n    monitor_interval:parseFloat(document.getElementById(\'sg-int\').value)||2,\n    cpu_alert_threshold:parseFloat(document.getElementById(\'sg-cpu\').value)||80,\n    mem_alert_threshold_mb:parseFloat(document.getElementById(\'sg-mem\').value)||500,\n    net_alert_threshold_kbps:parseFloat(document.getElementById(\'sg-net\').value)||2048,\n    notification_level:document.getElementById(\'sg-notif\').value,\n    track_files:document.getElementById(\'sg-tf\').checked,\n    track_network:document.getElementById(\'sg-tn\').checked,\n    track_children:document.getElementById(\'sg-tc\').checked,\n    show_env_vars:document.getElementById(\'sg-ev\').checked,\n    show_dll_list:document.getElementById(\'sg-dl\').checked,\n    reverse_dns:document.getElementById(\'sg-dns\').checked,\n    auto_scroll_alerts:document.getElementById(\'sg-as\').checked,\n    highlight_suspicious:document.getElementById(\'sg-hl\').checked,\n  };\n  await api(\'/api/settings\',\'POST\',s);\n  showToast(\'Configurações salvas!\');\n}\nfunction showToast(msg){const t=document.getElementById(\'toast\');t.textContent=msg;t.classList.add(\'show\');setTimeout(()=>t.classList.remove(\'show\'),2200)}\n\n// ── HELPERS ──\nfunction sv(id,val){const el=document.getElementById(id);if(el&&String(el.textContent)!==String(val))el.textContent=val}\nfunction av(id,val){const el=document.getElementById(id);if(!el||String(el.textContent)===String(val))return;el.textContent=val;el.classList.remove(\'val-update\');void el.offsetWidth;el.classList.add(\'val-update\')}\nfunction e(s){return String(s||\'\').replace(/&/g,\'&amp;\').replace(/</g,\'&lt;\').replace(/>/g,\'&gt;\').replace(/"/g,\'&quot;\')}\nfunction bh(n){for(const u of[\'B\',\'KB\',\'MB\',\'GB\',\'TB\']){if(Math.abs(n)<1024)return`${n.toFixed(1)} ${u}`;n/=1024}return`${n.toFixed(1)} PB`}\nfunction fmtUp(s){const h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sc=s%60;return`${h}h ${m}m ${sc}s`}\n</script>\n</body>\n</html>'

if __name__ == "__main__":
    main()
