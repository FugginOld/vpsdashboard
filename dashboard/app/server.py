"""VPS Dashboard backend.

Serves static/index.html and /api/live, which merges:
  - Beszel (PocketBase API): systems, recent 1m system stats, latest container stats
  - Uptime Kuma: Prometheus /metrics (API key as basic-auth password)
  - NPM access logs (read-only bind mount): requests per host per day / hour
  - CrowdSec LAPI (bouncer key, read-only): active local decisions + community blocklist size
  - Tailscale LocalAPI (socket, read-only GET /status as uid 65534): peers, plus a 5 s sampler that turns
    the per-peer byte counters into rates for the tailnet map (/api/tailnet, 10 min of history in memory)
  - Host status JSON written by the root timer vpsdash-hoststatus (maintenance, protection, exposure, SSH, Dockwatch)
  - Per-service tailnet traffic (nft table inet tsacct) and peer latency (tailscale ping), both in the host status JSON
  - Traffic-source geo map JSON (geo.json, same directory) rebuilt every 10 min by vpsdash-hoststatus
  - Tailnet grant audit JSON (netaudit.json, same directory) written every 6 h by the root timer vpsdash-netaudit
  - Beszel 2 h / 8 h aggregates for 7- and 30-day history
Credentials come from the environment (.env). Each source has its own cache.
SITE_NAME and services.json (SERVICES_FILE) are injected into the page as window config.
"""
import base64, collections, http.client, socket, datetime as dt, glob, ipaddress, gzip, json, os, re, threading, time
import urllib.error, urllib.parse, urllib.request
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

BESZEL_URL = os.environ.get("BESZEL_URL", "http://127.0.0.1:8090").rstrip("/")
BESZEL_USER = os.environ.get("BESZEL_EMAIL", "")
BESZEL_PASS = os.environ.get("BESZEL_PASSWORD", "")
KUMA_URL = os.environ.get("KUMA_URL", "http://127.0.0.1:3001").rstrip("/")
KUMA_KEY = os.environ.get("KUMA_API_KEY", "")
CS_URL = os.environ.get("CROWDSEC_URL", "http://127.0.0.1:8080").rstrip("/")
CS_KEY = os.environ.get("CROWDSEC_API_KEY", "")
TS_SOCKET = os.environ.get("TS_SOCKET", "/ts/tailscaled.sock")
BACKUP_STATUS = os.environ.get("BACKUP_STATUS", "/backup/status.json")
HOME_IP = os.environ.get("HOME_IP", "")  # labelled "home" on the tailnet map
HOST_STATUS = os.environ.get("HOST_STATUS", "/hoststatus/status.json")
BW_CAP_GB = float(os.environ.get("BANDWIDTH_CAP_GB", "0") or 0)
BW_IFACE = os.environ.get("BANDWIDTH_IFACE", "eth0")
PLEX_URL = os.environ.get("PLEX_URL", "http://127.0.0.1:32400").rstrip("/")
PLEX_TOKEN = os.environ.get("PLEX_TOKEN", "")
JELLYFIN_URL = os.environ.get("JELLYFIN_URL", "http://127.0.0.1:8096").rstrip("/")
JELLYFIN_KEY = os.environ.get("JELLYFIN_API_KEY", "")
NPM_LOGS = os.environ.get("NPM_LOGS", "/npm/logs")
NPM_HOSTS = os.environ.get("NPM_PROXY_HOSTS", "/npm/proxy_host")
HISTORY_POINTS = int(os.environ.get("HISTORY_POINTS", "60"))
SITE_NAME = os.environ.get("SITE_NAME") or socket.gethostname()   # page title; also picks the Beszel system by name
SERVICES_FILE = os.environ.get("SERVICES_FILE", "/config/services.json")
ACTIONS_DIR = os.environ.get("ACTIONS_DIR", "/actions")
DOCKWATCH_URL = os.environ.get("DOCKWATCH_URL", "http://127.0.0.1:8097").rstrip("/")   # Dockwatch HTTP API (localhost publish)
DOCKWATCH_TOKEN = os.environ.get("DOCKWATCH_API_TOKEN", "")   # writable by uid 65534; a root .path unit watches it
TRAFFIC_DAYS = 14
STATIC = os.path.join(os.path.dirname(__file__), "static")


def _req(url, headers=None, body=None, timeout=8):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Accept": "application/json", **(headers or {})}
    if data:
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, headers=h, method="POST" if data else "GET")
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return resp.read()


class Cached:
    """Run fn at most once per ttl seconds; concurrent callers share the result."""
    def __init__(self, fn, ttl):
        self.fn, self.ttl, self.at, self.val, self.lock = fn, ttl, 0, None, threading.Lock()

    def get(self):
        with self.lock:
            if self.val is None or time.time() - self.at >= self.ttl:
                self.val, self.at = self.fn(), time.time()
            return self.val


# ---------------- Beszel ----------------
_token = {"value": None, "at": 0}


def _beszel_token(force=False):
    if not force and _token["value"] and time.time() - _token["at"] < 1800:
        return _token["value"]
    raw = _req(f"{BESZEL_URL}/api/collections/users/auth-with-password",
               body={"identity": BESZEL_USER, "password": BESZEL_PASS})
    _token.update(value=json.loads(raw)["token"], at=time.time())
    return _token["value"]


def _beszel_get(path, params):
    url = f"{BESZEL_URL}/api/collections/{path}/records?" + urllib.parse.urlencode(params)
    for attempt in (0, 1):
        try:
            return json.loads(_req(url, {"Authorization": _beszel_token(force=attempt == 1)}))
        except urllib.error.HTTPError as e:
            if e.code in (401, 403) and attempt == 0:
                continue
            raise


def fetch_beszel():
    if not (BESZEL_USER and BESZEL_PASS):
        return {"ok": False, "error": "Beszel not configured: set BESZEL_EMAIL and BESZEL_PASSWORD in .env"}
    try:
        systems = _beszel_get("systems", {"perPage": 50, "sort": "name"})["items"]
        out = []
        for s in systems:
            f = f"system='{s['id']}' && type='1m'"
            hist = _beszel_get("system_stats", {"filter": f, "sort": "-created", "perPage": HISTORY_POINTS})["items"]
            ctr = _beszel_get("container_stats", {"filter": f, "sort": "-created", "perPage": 1})["items"]
            out.append({
                "id": s["id"], "name": s.get("name"), "status": s.get("status"),
                "info": s.get("info") or {}, "updated": s.get("updated"),
                "history": [{"t": h["created"], **(h.get("stats") or {})} for h in reversed(hist)],
                "containers": (ctr[0].get("stats") if ctr else []) or [],
                "containersAt": ctr[0]["created"] if ctr else None,
            })
        if not out:
            return {"ok": False, "error": "Beszel login works, but no systems are shared with this user"}
        return {"ok": True, "systems": out}
    except urllib.error.HTTPError as e:
        msg = "Beszel login failed: check BESZEL_EMAIL / BESZEL_PASSWORD" if e.code in (400, 401, 403) else f"Beszel HTTP {e.code}"
        return {"ok": False, "error": msg}
    except Exception as e:
        return {"ok": False, "error": f"Beszel unreachable: {type(e).__name__}"}


# ---------------- Uptime Kuma ----------------
_METRIC = re.compile(r'^(monitor_[a-z_]+)\{(.*)\}\s+(\S+)$')
_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')
_STATUS = {0: "down", 1: "up", 2: "pending", 3: "maintenance"}


def fetch_kuma():
    if not KUMA_KEY:
        return {"ok": False, "error": "Uptime Kuma not configured: set KUMA_API_KEY in .env"}
    try:
        auth = base64.b64encode(f":{KUMA_KEY}".encode()).decode()
        text = _req(f"{KUMA_URL}/metrics", {"Authorization": f"Basic {auth}", "Accept": "text/plain"}).decode()
        mons = {}
        for line in text.splitlines():
            m = _METRIC.match(line)
            if not m:
                continue
            labels = dict(_LABEL.findall(m.group(2)))
            name = labels.get("monitor_name")
            if not name:
                continue
            url = labels.get("monitor_url") or labels.get("monitor_hostname") or ""
            mon = mons.setdefault(name, {"name": name, "type": labels.get("monitor_type"),
                                         "url": "" if url == "null" else url})
            try:
                val = float(m.group(3))
            except ValueError:
                continue
            key = m.group(1)
            if key == "monitor_status":
                mon["status"] = _STATUS.get(int(val), "unknown")
            elif key == "monitor_response_time":
                mon["responseMs"] = val
            elif key == "monitor_cert_days_remaining":
                mon["certDays"] = val
            elif key == "monitor_cert_is_valid":
                mon["certValid"] = val == 1
        return {"ok": True, "monitors": sorted(mons.values(), key=lambda x: x["name"].lower())}
    except urllib.error.HTTPError as e:
        msg = "Uptime Kuma rejected the API key" if e.code in (401, 403) else f"Uptime Kuma HTTP {e.code}"
        return {"ok": False, "error": msg}
    except Exception as e:
        return {"ok": False, "error": f"Uptime Kuma unreachable: {type(e).__name__}"}


# ---------------- NPM access logs ----------------
# proxy:    [26/Nov/2026:20:56:51 -0500] <cache> <upstream status> <status> - GET https plex.example "/..." ...
#           e.g. "- 200 200 -", or "- - 403 -" when NPM answers itself (no upstream)
# fallback: [26/Nov/2026:20:56:39 -0500] 200 - GET http 203.0.113.10 "/" ...
_LOGLINE = re.compile(rb'^\[(\d\d)/(\w{3})/(\d{4}):(\d\d):[^\]]*\]\s+(?:\S+\s+(?:\d{3}|-)\s+(\d{3})|(\d{3}))\s.*?\s(?:https?)\s(\S+)\s"')
_MONTHS = {m.encode(): i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
_file_cache = {}  # path -> (size, mtime, Counter{(date, hour, domain, status): n})


def _parse_log(path):
    st = os.stat(path)
    hit = _file_cache.get(path)
    if hit and hit[0] == st.st_size and hit[1] == st.st_mtime:
        return hit[2]
    c = collections.Counter()
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rb") as f:
            for line in f:
                if b'"Uptime-Kuma/' in line:  # skip our own monitor checks
                    continue
                m = _LOGLINE.match(line)
                if not m:
                    continue
                d, mon, y, hh, st1, st2, dom = m.groups()
                date = f"{y.decode()}-{_MONTHS.get(mon, 0):02d}-{d.decode()}"
                c[(date, int(hh), dom.decode("ascii", "replace").lower(), int(st1 or st2))] += 1
    except (OSError, EOFError):
        pass
    _file_cache[path] = (st.st_size, st.st_mtime, c)
    return c


def _enabled_domains():
    doms = []
    for conf in sorted(glob.glob(os.path.join(NPM_HOSTS, "*.conf"))):
        try:
            with open(conf) as f:
                m = re.search(r"^\s*server_name\s+([^;]+);", f.read(), re.M)
            if m:
                doms += [d.lower() for d in m.group(1).split()]
        except OSError:
            pass
    return doms


def _proxy_hosts():
    """Enabled NPM proxy hosts (NPM renames disabled ones to *.conf.off): domains, upstream, TLS."""
    hosts, disabled = [], len(glob.glob(os.path.join(NPM_HOSTS, "*.conf.off")))
    for conf in glob.glob(os.path.join(NPM_HOSTS, "*.conf")):
        try:
            with open(conf) as f:
                txt = f.read()
        except OSError:
            continue
        get = lambda rx: (re.search(rx, txt, re.M) or [None, None])[1]
        names = (get(r"^\s*server_name\s+([^;]+);") or "").split()
        if not names:
            continue
        port = get(r"^\s*set \$port\s+(\d+);")
        hosts.append({"domains": [d.lower() for d in names], "server": (get(r'^\s*set \$server\s+"?([^";\s]+)"?;') or ""),
                      "port": int(port) if port else None, "scheme": get(r"^\s*set \$forward_scheme\s+(\w+);") or "http",
                      "tls": bool(re.search(r"^\s*listen\s+(\[::\]:)?443\b.*\bssl\b", txt, re.M))})
    hosts.sort(key=lambda h: h["domains"][0])
    return hosts, disabled


def fetch_traffic():
    if not os.path.isdir(NPM_LOGS):
        return {"ok": False, "error": "NPM logs not mounted"}
    try:
        domains = _enabled_domains()
        now = dt.datetime.now()
        days = [(now.date() - dt.timedelta(days=i)).isoformat() for i in range(TRAFFIC_DAYS - 1, -1, -1)]
        hours = [now.replace(minute=0, second=0, microsecond=0) - dt.timedelta(hours=i) for i in range(23, -1, -1)]
        hour_keys = [(h.date().isoformat(), h.hour) for h in hours]
        day_idx = {d: i for i, d in enumerate(days)}
        hour_idx = {k: i for i, k in enumerate(hour_keys)}
        def blank():
            return {"daily": [0] * len(days), "errors": [0] * len(days), "hourly": [0] * 24,
                    "d4": [0] * len(days), "d5": [0] * len(days), "h4": [0] * 24, "h5": [0] * 24,
                    "codes5": collections.Counter(), "last5": None}
        series = {d: blank() for d in domains}
        fallback = blank()
        seen = set()
        for path in glob.glob(os.path.join(NPM_LOGS, "*access.log*")):
            name = os.path.basename(path)
            is_proxy, is_fallback = name.startswith("proxy-host-"), name.startswith("fallback_")
            if not (is_proxy or is_fallback) or "stream" in name:
                continue
            seen.add(path)
            for (date, hh, dom, code), n in _parse_log(path).items():
                tgt = fallback if is_fallback else series.get(dom)
                if tgt is None:
                    continue
                cls = code // 100
                i = day_idx.get(date)
                if i is not None:
                    tgt["daily"][i] += n
                    if cls in (4, 5):
                        tgt["errors"][i] += n
                        tgt["d%d" % cls][i] += n
                    if cls == 5:
                        tgt["codes5"][str(code)] += n
                        stamp = f"{date}T{hh:02d}:00"
                        if not tgt["last5"] or stamp > tgt["last5"]:
                            tgt["last5"] = stamp
                j = hour_idx.get((date, hh))
                if j is not None:
                    tgt["hourly"][j] += n
                    if cls in (4, 5):
                        tgt["h%d" % cls][j] += n
        for gone in set(_file_cache) - seen:
            _file_cache.pop(gone, None)
        for tgt in [fallback, *series.values()]:
            tgt["codes5"] = tgt["codes5"].most_common()
        proxy, proxy_off = _proxy_hosts()
        return {"ok": True, "days": days, "hours": [h.isoformat() for h in hours],
                "hosts": [{"domain": d, **series[d]} for d in domains], "fallback": fallback,
                "proxyHosts": proxy, "proxyDisabled": proxy_off}

    except Exception as e:
        return {"ok": False, "error": f"NPM log parsing failed: {type(e).__name__}"}


# ---------------- CrowdSec ----------------
_DUR = re.compile(r"(\d+(?:\.\d+)?)(h|ms|m|s)")


def _dur_seconds(s):
    mult = {"h": 3600, "m": 60, "s": 1, "ms": 0.001}
    return int(sum(float(n) * mult[u] for n, u in _DUR.findall(s or "")))


def _cs_get(params):
    return json.loads(_req(f"{CS_URL}/v1/decisions?" + urllib.parse.urlencode(params),
                           {"X-Api-Key": CS_KEY}, timeout=15) or b"null") or []


_banned = {"local": set(), "capi": set()}


def fetch_crowdsec_capi():
    try:
        dec = _cs_get({"origins": "CAPI"})
        _banned["capi"] = {d.get("value") for d in dec}
        return len(dec)
    except Exception:
        return None


def fetch_crowdsec():
    if not CS_KEY:
        return {"ok": False, "error": "CrowdSec not configured: set CROWDSEC_API_KEY in .env"}
    try:
        dec = [d for d in _cs_get({"origins": "crowdsec,cscli"}) if d.get("type") == "ban"]
        _banned["local"] = {d.get("value") for d in dec}
        by = collections.Counter(d.get("scenario", "?").split("/")[-1] for d in dec)
        bans = sorted(({"ip": d.get("value"), "scope": d.get("scope"),
                        "scenario": d.get("scenario", "?").split("/")[-1],
                        "origin": d.get("origin"), "remaining": _dur_seconds(d.get("duration"))} for d in dec),
                      key=lambda b: -b["remaining"])
        ssh = sum(n for s, n in by.items() if s.startswith("ssh"))
        return {"ok": True, "total": len(dec), "ssh": ssh, "http": len(dec) - ssh,
                "byScenario": by.most_common(), "bans": bans[:25], "capi": capi.get()}
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": "CrowdSec rejected the bouncer key" if e.code == 403 else f"CrowdSec HTTP {e.code}"}
    except Exception as e:
        return {"ok": False, "error": f"CrowdSec unreachable: {type(e).__name__}"}


# ---------------- Tailscale (LocalAPI over the tailscaled socket, read-only) ----------------
class _UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect(TS_SOCKET)


def _ts_peer(p):
    dns = (p.get("DNSName") or "").rstrip(".")
    active, direct = bool(p.get("Active")), bool(p.get("CurAddr"))
    conn = ("direct" if direct else f"relay {p.get('Relay') or ''}".strip()) if active else "idle"
    last = p.get("LastSeen") or ""
    hs = p.get("LastHandshake") or ""
    return {"name": dns.split(".")[0] or p.get("HostName"), "host": p.get("HostName"),
            "ip": (p.get("TailscaleIPs") or [""])[0], "os": p.get("OS"), "online": bool(p.get("Online")),
            "conn": conn, "rx": p.get("RxBytes") or 0, "tx": p.get("TxBytes") or 0,
            "endpoint": p.get("CurAddr") or None, "relay": p.get("Relay") or None,
            "lastHandshake": None if hs.startswith("0001") else hs,
            "lastSeen": None if last.startswith("0001") else last, "exitNode": bool(p.get("ExitNode"))}


def _ts_status():
    c = _UnixHTTP("local-tailscaled.sock")
    try:
        c.request("GET", "/localapi/v0/status")
        r = c.getresponse()
        if r.status != 200:
            raise RuntimeError(f"Tailscale LocalAPI HTTP {r.status}")
        return json.loads(r.read())
    finally:
        c.close()


# Per-peer rates: tailscaled only exposes cumulative RxBytes/TxBytes, so sample every TS_SAMPLE s and diff.
TS_SAMPLE = 5
TS_KEEP = 120  # 10 min
_ts_hist = {}   # ip -> deque[(t, rxRate, txRate)]
_ts_prev = {}   # ip -> (t, rx, tx)
_ts_lock = threading.Lock()


def _ts_sampler():
    while True:
        t0 = time.time()
        try:
            d = _ts_status()
            with _ts_lock:
                for p in (d.get("Peer") or {}).values():
                    ip = (p.get("TailscaleIPs") or [""])[0]
                    rx, tx = p.get("RxBytes") or 0, p.get("TxBytes") or 0
                    prev = _ts_prev.get(ip)
                    _ts_prev[ip] = (t0, rx, tx)
                    if prev:
                        dt_ = max(0.5, t0 - prev[0])
                        # counters reset when tailscaled restarts or the peer reconnects: count that sample as 0
                        r_in, r_out = max(0, rx - prev[1]) / dt_, max(0, tx - prev[2]) / dt_
                        _ts_hist.setdefault(ip, collections.deque(maxlen=TS_KEEP)).append((round(t0, 1), round(r_in), round(r_out)))
        except Exception:
            pass
        time.sleep(max(1, TS_SAMPLE - (time.time() - t0)))


def fetch_tailnet():
    """Rates for the tailnet map: latest 5 s rate and 10 min history per peer (rx = received by this VPS)."""
    with _ts_lock:
        hist = {ip: list(h) for ip, h in _ts_hist.items()}
    return {"ok": True, "at": time.time(), "interval": TS_SAMPLE, "rates": hist}


def fetch_tailscale():
    if not os.path.exists(TS_SOCKET):
        return {"ok": False, "error": "Tailscale socket not mounted"}
    try:
        d = _ts_status()
        peers = sorted((_ts_peer(p) for p in (d.get("Peer") or {}).values()),
                       key=lambda x: (not x["online"], x["name"].lower()))
        me = _ts_peer(d.get("Self") or {})
        return {"ok": True, "state": d.get("BackendState"), "tailnet": (d.get("CurrentTailnet") or {}).get("MagicDNSSuffix"),
                "magicDNS": (d.get("CurrentTailnet") or {}).get("MagicDNSEnabled"), "self": me, "peers": peers}
    except Exception as e:
        return {"ok": False, "error": f"Tailscale unreachable: {type(e).__name__}"}


# ---------------- Nightly backup status (written by /usr/local/sbin/vpsdash-backup) ----------------
def fetch_backup():
    try:
        with open(BACKUP_STATUS) as f:
            st = json.load(f)
    except FileNotFoundError:
        return {"ok": False, "error": "No backup has run yet"}
    except Exception as e:
        return {"ok": False, "error": f"Backup status unreadable: {type(e).__name__}"}
    last = st.get("lastSuccess")
    st["ageHours"] = round((time.time() - last) / 3600, 1) if last else None
    st["healthy"] = bool(last) and st["ageHours"] <= 26 and st.get("lastResult") == "ok"
    # monthly restore drill (vpsdash-restore-test), same directory
    try:
        with open(os.path.join(os.path.dirname(BACKUP_STATUS), "restore-test.json")) as f:
            st["restoreTest"] = json.load(f)
    except FileNotFoundError:
        st["restoreTest"] = None
    except Exception as e:
        st["restoreTest"] = {"result": "error", "message": f"unreadable: {type(e).__name__}"}
    return {"ok": True, **st}

# ---------------- Host status (written every minute by the root timer vpsdash-hoststatus) ----------------
def _ban_state(ip):
    if ip in _banned["local"]:
        return "local"
    if ip in _banned["capi"]:
        return "community"
    return None


def fetch_host():
    try:
        with open(HOST_STATUS) as f:
            st = json.load(f)
    except FileNotFoundError:
        return {"ok": False, "error": "Host status not collected yet (vpsdash-hoststatus.timer)"}
    except Exception as e:
        return {"ok": False, "error": f"Host status unreadable: {type(e).__name__}"}
    age = time.time() - (st.get("generatedAt") or 0)
    clean = lambda d: {k: v for k, v in (d or {}).items() if not k.startswith("_")}
    out = {"ok": age < 300, "ageSec": int(age), "maintenance": clean(st.get("maintenance")),
           "protection": clean(st.get("protection")), "ssh": clean(st.get("ssh")), "dockwatch": clean(st.get("dockwatch")),
           "exposure": clean(st.get("exposure")), "tailnet": clean(st.get("tailnet")), "pqcheck": clean(st.get("pqcheck")),
           "containers": clean(st.get("containers")), "dockerDisk": clean(st.get("dockerDisk")),
           "repoSync": clean(st.get("repoSync")), "tsServe": clean(st.get("tsServe"))}
    # Tailnet grant audit, written every 6 h by the root timer vpsdash-netaudit
    try:
        with open(os.path.join(os.path.dirname(HOST_STATUS), "netaudit.json")) as f:
            na = json.load(f)
        na["ageSec"] = int(time.time() - (na.get("finishedAt") or 0))
        out["netaudit"] = na
    except FileNotFoundError:
        out["netaudit"] = {"ok": False, "error": "Tailnet audit has not run yet (vpsdash-netaudit.timer)"}
    except Exception as e:
        out["netaudit"] = {"ok": False, "error": f"Tailnet audit unreadable: {type(e).__name__}"}
    out["upgrade"] = upgrade_status()
    out["reboot"] = reboot_status()
    out["dockwatchRun"] = {**_dw_run, "available": bool(DOCKWATCH_TOKEN)}
    if age >= 300:
        out["error"] = f"Host status is {int(age // 60)} min old: check vpsdash-hoststatus.timer"
    crowdsec.get()  # make sure the ban sets are fresh
    ssh = out["ssh"]
    ssh["topIps24h"] = [[ip, n, _ban_state(ip)] for ip, n in ssh.get("topIps24h") or []]
    return out


def _unit_installed(unit):
    """True if the host collector watches this unit; it lists only the optional vpsdash units that install.sh installed."""
    try:
        with open(HOST_STATUS) as f:
            units = (json.load(f).get("protection") or {}).get("units") or []
        return any(u.get("unit") == unit for u in units)
    except Exception:
        return False


# ---------------- Update button: a request file for the root vpsdash-upgrade.path unit ----------------
UPGRADE_REQ = os.path.join(ACTIONS_DIR, "upgrade.request")


def upgrade_status():
    try:
        with open(os.path.join(os.path.dirname(HOST_STATUS), "upgrade.json")) as f:
            st = json.load(f)
    except FileNotFoundError:
        st = {"state": "never"}
    except Exception as e:
        st = {"state": "error", "message": f"upgrade status unreadable: {type(e).__name__}"}
    st["queued"] = os.path.exists(UPGRADE_REQ)
    st["available"] = os.path.isdir(ACTIONS_DIR) and os.access(ACTIONS_DIR, os.W_OK) and _unit_installed("vpsdash-upgrade.path")
    return st


def request_upgrade(by):
    """Create the request file. Its only content is who asked; the root job ignores everything else."""
    st = upgrade_status()
    if not st["available"]:
        return 503, {"ok": False, "error": "Update button not set up (actions directory missing)"}
    if st["queued"] or st.get("state") == "running":
        return 409, {"ok": False, "error": "An update is already queued or running"}
    try:
        fd = os.open(UPGRADE_REQ, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        return 409, {"ok": False, "error": "An update is already queued"}
    with os.fdopen(fd, "w") as f:
        json.dump({"at": time.time(), "by": by}, f)
    hoststatus.at = 0   # show "queued" on the next poll
    return 202, {"ok": True}


# ---------------- Check now: run a Dockwatch scan through its HTTP API (in a thread; a scan can take minutes) ----------------
_dw_run = {"state": "idle"}
_dw_lock = threading.Lock()


def _dockwatch_scan():
    try:
        req = urllib.request.Request(DOCKWATCH_URL + "/v1/update", method="POST", data=b"",
                                     headers={"Authorization": f"Bearer {DOCKWATCH_TOKEN}"})
        with urllib.request.urlopen(req, timeout=1800) as r:   # returns when the scan is done
            r.read()
        _dw_run.update(state="ok", finishedAt=time.time())
    except urllib.error.HTTPError as e:
        _dw_run.update(state="error", finishedAt=time.time(), message=f"Dockwatch API answered {e.code}" + (" (token mismatch?)" if e.code == 401 else ""))
    except Exception as e:
        # Dockwatch may recreate itself mid-scan when its own image is updated
        _dw_run.update(state="error", finishedAt=time.time(), message=f"{type(e).__name__}: {str(e)[:120]}")
    hoststatus.at = 0   # show the result on the next poll


def request_dockwatch(by):
    if not DOCKWATCH_TOKEN:
        return 503, {"ok": False, "error": "Check now not set up (DOCKWATCH_API_TOKEN missing)"}
    with _dw_lock:
        if _dw_run.get("state") == "running":
            return 409, {"ok": False, "error": "A Dockwatch scan is already running"}
        _dw_run.clear(); _dw_run.update(state="running", startedAt=time.time(), requestedBy=by)
    threading.Thread(target=_dockwatch_scan, daemon=True).start()
    hoststatus.at = 0
    return 202, {"ok": True}


REBOOT_REQ = os.path.join(ACTIONS_DIR, "reboot.request")


def reboot_status():
    try:
        with open(os.path.join(os.path.dirname(HOST_STATUS), "reboot.json")) as f:
            st = json.load(f)
    except FileNotFoundError:
        st = {"state": "never"}
    except Exception as e:
        st = {"state": "error", "message": f"reboot status unreadable: {type(e).__name__}"}
    st["queued"] = os.path.exists(REBOOT_REQ)
    try:
        with open("/proc/uptime") as f:   # not namespaced: the host's uptime
            st["bootedAt"] = time.time() - float(f.read().split()[0])
    except Exception:
        pass
    st["available"] = os.path.isdir(ACTIONS_DIR) and os.access(ACTIONS_DIR, os.W_OK) and _unit_installed("vpsdash-reboot.path")
    return st


def request_reboot(by):
    """Same pattern as request_upgrade: a request file for the root vpsdash-reboot.path unit."""
    st, up = reboot_status(), upgrade_status()
    if not st["available"]:
        return 503, {"ok": False, "error": "Reboot button not set up (actions directory missing)"}
    if up["queued"] or up.get("state") == "running":
        return 409, {"ok": False, "error": "An update is queued or running: reboot after it finishes"}
    if st["queued"]:
        return 409, {"ok": False, "error": "A reboot is already queued"}
    try:
        fd = os.open(REBOOT_REQ, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        return 409, {"ok": False, "error": "A reboot is already queued"}
    with os.fdopen(fd, "w") as f:
        json.dump({"at": time.time(), "by": by}, f)
    hoststatus.at = 0
    return 202, {"ok": True}


def fetch_timeline():
    """Activity timeline, rebuilt every 2 min by vpsdash-hoststatus (timeline.json, no secrets)."""
    try:
        with open(os.path.join(os.path.dirname(HOST_STATUS), "timeline.json"), "rb") as f:
            return f.read()
    except FileNotFoundError:
        return b'{"ok": false, "error": "Timeline not built yet (vpsdash-hoststatus.timer)"}'
    except Exception as e:
        return json.dumps({"ok": False, "error": f"Timeline unreadable: {type(e).__name__}"}).encode()


def fetch_geo():
    """Traffic sources by location, rebuilt every 10 min by vpsdash-hoststatus (geo.json, no secrets)."""
    try:
        with open(os.path.join(os.path.dirname(HOST_STATUS), "geo.json"), "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        return b'{"ok": false, "error": "Geo map not built yet (vpsdash-hoststatus.timer)"}'
    return raw


def fetch_longhistory():
    if not (BESZEL_USER and BESZEL_PASS):
        return {"ok": False, "error": "Beszel not configured"}
    try:
        out = {}
        for s in _beszel_get("systems", {"perPage": 50, "sort": "name"})["items"]:
            per = {}
            for key, typ, days in (("7d", "120m", 7), ("30d", "480m", 30)):
                since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
                f = f"system='{s['id']}' && type='{typ}' && created>='{since}'"
                items = _beszel_get("system_stats", {"filter": f, "sort": "created", "perPage": 200,
                                                     "fields": "created,stats"})["items"]
                per[key] = [{"t": h["created"], **{k: (h.get("stats") or {}).get(k) for k in ("cpu", "cpum", "mp", "mu", "m", "dp", "du", "d")}}
                            for h in items]
            out[s["id"]] = per
        return {"ok": True, "systems": out}
    except Exception as e:
        return {"ok": False, "error": f"Beszel history failed: {type(e).__name__}"}


# ---------------- Bandwidth month-to-date (integrated from Beszel's per-interface rate averages) ----------------
def _iface_bytes(stats, seconds):
    ni = (stats or {}).get("ni") or {}
    v = ni.get(BW_IFACE)
    if not v or len(v) < 2:
        return 0.0, 0.0
    return v[0] * seconds, v[1] * seconds  # bytes/s sent, received


def fetch_bandwidth():
    if not (BESZEL_USER and BESZEL_PASS):
        return {"ok": False, "error": "Beszel not configured"}
    try:
        now = dt.datetime.now().astimezone()
        start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        nxt = (start + dt.timedelta(days=32)).replace(day=1)
        fmt = lambda t: t.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        parse = lambda c: dt.datetime.fromisoformat(c.replace(" ", "T").replace("Z", "+00:00"))
        systems = _beszel_get("systems", {"perPage": 50, "sort": "name"})["items"]
        if not systems:
            return {"ok": False, "error": "No Beszel systems"}
        sid = systems[0]["id"]
        for s in systems:
            if (s.get("name") or "").lower() == SITE_NAME.lower():
                sid = s["id"]
        days = collections.OrderedDict()
        d = start.date()
        while d <= now.date():
            days[d.isoformat()] = [0.0, 0.0]
            d += dt.timedelta(days=1)
        covered_until = start
        # 8 h averages: each record covers the 8 h before its timestamp
        for typ, secs in (("480m", 28800), ("120m", 7200), ("10m", 600)):
            f = f"system='{sid}' && type='{typ}' && created>'{fmt(covered_until)}'"
            items = _beszel_get("system_stats", {"filter": f, "sort": "created", "perPage": 500, "fields": "created,stats"})["items"]
            for it in items:
                end = parse(it["created"]).astimezone()
                begin = max(end - dt.timedelta(seconds=secs), start)
                span = (end - begin).total_seconds()
                if span <= 0:
                    continue
                tx, rx = _iface_bytes(it.get("stats"), span)
                key = begin.date().isoformat()
                if key in days:
                    days[key][0] += tx
                    days[key][1] += rx
                covered_until = max(covered_until, end)
        tx = sum(v[0] for v in days.values())
        rx = sum(v[1] for v in days.values())
        elapsed = (now - start).total_seconds()
        month = (nxt - start).total_seconds()
        total = tx + rx
        proj = total / elapsed * month if elapsed > 3600 else None
        cap = BW_CAP_GB * 1e9 if BW_CAP_GB else None
        return {"ok": True, "iface": BW_IFACE, "month": start.strftime("%Y-%m"), "monthStart": start.isoformat(),
                "monthEnd": nxt.isoformat(), "sent": tx, "received": rx, "total": total, "projected": proj,
                "capBytes": cap, "coveredUntil": covered_until.isoformat(),
                "daily": [{"day": k, "sent": v[0], "received": v[1]} for k, v in days.items()]}
    except Exception as e:
        return {"ok": False, "error": f"Bandwidth estimate failed: {type(e).__name__}"}


# ---------------- Now playing (Plex + Jellyfin over Tailscale) ----------------
def fetch_plex():
    if not PLEX_TOKEN:
        return {"ok": False, "error": "Plex not configured: set PLEX_TOKEN in .env"}
    try:
        d = json.loads(_req(f"{PLEX_URL}/status/sessions", {"X-Plex-Token": PLEX_TOKEN}, timeout=6))
        out = []
        for m in (d.get("MediaContainer") or {}).get("Metadata") or []:
            player, sess, ts = m.get("Player") or {}, m.get("Session") or {}, m.get("TranscodeSession") or {}
            media = (m.get("Media") or [{}])[0]
            title = m.get("title") or "?"
            if m.get("type") == "episode":
                title = f"{m.get('grandparentTitle')} · S{m.get('parentIndex', 0):02d}E{m.get('index', 0):02d} {title}"
            elif m.get("year"):
                title = f"{title} ({m['year']})"
            vd = ts.get("videoDecision") or ("transcode" if ts else "direct play")
            out.append({"server": "Plex", "cid": player.get("machineIdentifier"), "addr": player.get("address"),
                        "device": player.get("title"), "product": player.get("product"),
                        "user": (m.get("User") or {}).get("title"), "title": title, "type": m.get("type"),
                        "state": player.get("state"), "client": " · ".join(x for x in (player.get("product"), player.get("title")) if x),
                        "local": bool(player.get("local")), "location": sess.get("location"),
                        "kbps": sess.get("bandwidth") or media.get("bitrate"), "method": vd,
                        "progress": (m.get("viewOffset") or 0) / m["duration"] if m.get("duration") else None,
                        "quality": media.get("videoResolution")})
        return {"ok": True, "sessions": out}
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": "Plex rejected the token" if e.code in (401, 403) else f"Plex HTTP {e.code}"}
    except Exception as e:
        return {"ok": False, "error": f"Plex unreachable: {type(e).__name__}"}


def fetch_jellyfin():
    if not JELLYFIN_KEY:
        return {"ok": False, "error": "Jellyfin not configured: set JELLYFIN_API_KEY in .env"}
    try:
        d = json.loads(_req(f"{JELLYFIN_URL}/Sessions?activeWithinSeconds=900",
                            {"Authorization": f'MediaBrowser Token="{JELLYFIN_KEY}"'}, timeout=6))
        out, idle = [], 0
        for s in d or []:
            it = s.get("NowPlayingItem")
            if not it:
                idle += 1
                continue
            ps, tr = s.get("PlayState") or {}, s.get("TranscodingInfo") or {}
            title = it.get("Name") or "?"
            if it.get("Type") == "Episode":
                title = f"{it.get('SeriesName')} · S{it.get('ParentIndexNumber') or 0:02d}E{it.get('IndexNumber') or 0:02d} {title}"
            elif it.get("ProductionYear"):
                title = f"{title} ({it['ProductionYear']})"
            rt = it.get("RunTimeTicks")
            out.append({"server": "Jellyfin", "cid": s.get("DeviceId"), "addr": s.get("RemoteEndPoint"),
                        "device": s.get("DeviceName"), "product": s.get("Client"),
                        "user": s.get("UserName"), "title": title, "type": (it.get("Type") or "").lower(),
                        "state": "paused" if ps.get("IsPaused") else "playing",
                        "client": " · ".join(x for x in (s.get("Client"), s.get("DeviceName")) if x),
                        "kbps": int(tr["Bitrate"] / 1000) if tr.get("Bitrate") else None,
                        "method": {"DirectPlay": "direct play", "DirectStream": "direct stream", "Transcode": "transcode"}.get(ps.get("PlayMethod"), ps.get("PlayMethod")),
                        "progress": (ps.get("PositionTicks") or 0) / rt if rt else None, "location": None, "local": None})
        return {"ok": True, "sessions": out, "idle": idle}
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": "Jellyfin rejected the API key" if e.code in (401, 403) else f"Jellyfin HTTP {e.code}"}
    except Exception as e:
        return {"ok": False, "error": f"Jellyfin unreachable: {type(e).__name__}"}


# ---------------- Internet clients (public NPM visitors) for the tailnet map ----------------
# NPM logs a request when it finishes: [time] - status status - METHOD scheme host "path" [Client ip] [Length n] [Gzip -] [Sent-to upstream] "UA" "ref"
_NETLINE = re.compile(r'^\[([^\]]+)\] \S+ (\d{3}) \S+ \S+ (\S+) \S+ (\S+) "([^"]*)" \[Client ([^\]]+)\] \[Length (\d+)\] \[Gzip [^\]]*\] \[Sent-to ([^\]]+)\] "([^"]*)"')
_PLEX_CID = re.compile(r"X-Plex-Client-Identifier=([A-Za-z0-9_-]+)")
_JF_CID = re.compile(r"[?&][Dd]evice[Ii]d=([^&\s]+)")
NET_WINDOW = 600       # clients seen in the last 10 min
NET_RATE_WINDOW = 60   # rate = bytes logged in the last minute
NET_TAIL = 4 << 20     # read the last 4 MB of each log
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")]


def _ua_label(ua):
    u = ua.lower()
    osn = next((n for k, n in (("android", "Android"), ("iphone", "iPhone"), ("ipad", "iPad"), ("windows", "Windows"), ("mac os", "Mac"),
                                ("linux", "Linux"), ("tizen", "Samsung TV"), ("webos", "LG TV"), ("roku", "Roku"), ("appletv", "Apple TV")) if k in u), None)
    app = next((n for k, n in (("plex", "Plex app"), ("jellyfin", "Jellyfin app"), ("okhttp", "app"), ("exoplayer", "app"), ("firefox", "Firefox"),
                                ("edg/", "Edge"), ("chrome", "Chrome"), ("safari", "Safari")) if k in u), None)
    return " · ".join(x for x in (app, osn) if x) or (ua[:40] or "unknown client")


def fetch_internet():
    """Public visitors to the NPM sites in the last 10 min, matched to Plex/Jellyfin sessions where possible."""
    if not os.path.isdir(NPM_LOGS):
        return {"ok": False, "error": "NPM logs not mounted"}
    now = time.time()
    clients = {}
    try:
        for path in glob.glob(os.path.join(NPM_LOGS, "proxy-host-*_access.log")):
            size = os.path.getsize(path)
            if not size:
                continue
            with open(path, "rb") as f:
                f.seek(max(0, size - NET_TAIL))
                if size > NET_TAIL:
                    f.readline()
                for raw in f:
                    line = raw.decode("utf-8", "replace")
                    m = _NETLINE.match(line)
                    if not m:
                        continue
                    t_s, code, method, host, path_q, ip, length, upstream, ua = m.groups()
                    if ua.startswith("Uptime-Kuma/"):
                        continue
                    try:
                        if any(ipaddress.ip_address(ip) in n for n in _PRIVATE):
                            continue
                        t = dt.datetime.strptime(t_s, "%d/%b/%Y:%H:%M:%S %z").timestamp()
                    except ValueError:
                        continue
                    if now - t > NET_WINDOW:
                        continue
                    c = clients.setdefault(ip, {"ip": ip, "requests": 0, "ok": 0, "bytes": 0, "recent": 0, "last": 0, "sites": {},
                                                "uas": collections.Counter(), "cids": set()})
                    n = int(length)
                    c["requests"] += 1; c["bytes"] += n; c["last"] = max(c["last"], t)
                    if int(code) < 400:
                        c["ok"] += 1
                    if now - t <= NET_RATE_WINDOW:
                        c["recent"] += n
                    site = c["sites"].setdefault(host.lower(), {"domain": host.lower(), "upstream": upstream.split(":")[0], "requests": 0, "bytes": 0, "last": 0})
                    site["requests"] += 1; site["bytes"] += n; site["last"] = max(site["last"], t)
                    c["uas"][ua] += 1
                    for rx in (_PLEX_CID, _JF_CID):
                        mm = rx.search(path_q)
                        if mm:
                            c["cids"].add(urllib.parse.unquote(mm.group(1)))
    except OSError as e:
        return {"ok": False, "error": f"NPM logs unreadable: {type(e).__name__}"}

    sessions = [x for src in (plex.get(), jellyfin.get()) if src.get("ok") for x in src.get("sessions") or []]
    # 1) exact match on the client identifier seen in a request URL
    for c in clients.values():
        c["sessions"] = [x for x in sessions if x.get("cid") and x["cid"] in c["cids"]]
    # 2) fallback: an unmatched session seen through the proxy, and exactly one public client active on that site in the last 2 min
    taken = {id(x) for c in clients.values() for x in c["sessions"]}
    for x in sessions:
        if id(x) in taken or x.get("local"):
            continue
        dom = "plex." if x["server"] == "Plex" else "jellyfin."
        cand = [c for c in clients.values() if any(d.startswith(dom) and now - s_["last"] <= 120 for d, s_ in c["sites"].items())]
        if len(cand) == 1:
            cand[0]["sessions"].append({**x, "guessed": True})

    out = []
    for c in clients.values():
        if not c["sessions"] and c["ok"] < 5:  # scanners mostly collect 404s; keep real visitors only
            continue
        playing = [x for x in c["sessions"] if x.get("state") == "playing"]
        # a playing stream's bitrate is a better live rate than the bursty log (NPM logs a request only when it ends)
        rate = sum((x.get("kbps") or 0) * 125 for x in playing) or round(c["recent"] / NET_RATE_WINDOW)
        dev = next((x for x in c["sessions"] if x.get("device")), None)
        out.append({"ip": c["ip"], "home": c["ip"] == HOME_IP, "requests": c["requests"], "bytes": c["bytes"], "lastSeen": c["last"],
                    "rateOut": rate, "rateSource": "stream bitrate" if playing and rate else "NPM log",
                    "name": dev["device"] if dev else _ua_label(c["uas"].most_common(1)[0][0]),
                    "client": (dev or {}).get("product") or "",
                    "sites": sorted(c["sites"].values(), key=lambda s_: -s_["bytes"]),
                    "sessions": [{k: x.get(k) for k in ("server", "title", "state", "kbps", "method", "quality", "user", "guessed")} for x in c["sessions"]]})
    out.sort(key=lambda c: (-bool(c["sessions"]), -c["rateOut"], -c["lastSeen"]))
    return {"ok": True, "window": NET_WINDOW, "clients": out[:6], "more": max(0, len(out) - 6)}


beszel = Cached(fetch_beszel, 10)
kuma = Cached(fetch_kuma, 10)
traffic = Cached(fetch_traffic, 60)
capi = Cached(fetch_crowdsec_capi, 1800)
crowdsec = Cached(fetch_crowdsec, 30)
tailscale = Cached(fetch_tailscale, 5)
backup = Cached(fetch_backup, 15)
hoststatus = Cached(fetch_host, 15)
timeline = Cached(fetch_timeline, 30)
longhistory = Cached(fetch_longhistory, 300)
bandwidth = Cached(fetch_bandwidth, 300)
plex = Cached(fetch_plex, 15)
jellyfin = Cached(fetch_jellyfin, 15)
internet = Cached(fetch_internet, 10)
geo = Cached(fetch_geo, 60)


def live():
    return {"at": time.time(), "beszel": beszel.get(), "kuma": kuma.get(),
            "traffic": traffic.get(), "crowdsec": crowdsec.get(), "tailscale": tailscale.get(), "backup": backup.get(),
            "tailnet": fetch_tailnet(), "internet": internet.get(), "host": hoststatus.get(), "longHistory": longhistory.get(), "bandwidth": bandwidth.get(),
            "plex": plex.get(), "jellyfin": jellyfin.get()}


STATIC_FILES = {"world-110m.json": "application/json", "manifest.webmanifest": "application/manifest+json", "icon.svg": "image/svg+xml",
                "icon-192.png": "image/png", "icon-512.png": "image/png"}


def _site_config():
    services = []
    try:
        with open(SERVICES_FILE) as f:
            services = json.load(f)
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"services file {SERVICES_FILE}: {type(e).__name__}: {e}")
    return {"name": SITE_NAME, "services": services}


def _personalize(body, page):
    """Fill in the site name (HTML-escaped) and, for the page, the site config (JSON, '<' escaped)."""
    name = json.dumps(SITE_NAME)[1:-1] if not page else SITE_NAME.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    body = body.replace(b"__SITE_NAME__", name.encode())
    if page:
        cfg = json.dumps(_site_config()).replace("<", "\\u003c")
        body = body.replace(b"/*SITE_CONFIG*/{}", cfg.encode(), 1)
    return body


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/live":
            self._send(200, json.dumps(live()).encode(), "application/json")
        elif path == "/api/tailnet":
            out = fetch_tailnet()
            out["tailscale"] = tailscale.get()
            out["internet"] = internet.get()
            self._send(200, json.dumps(out).encode(), "application/json")
        elif path == "/api/timeline":
            self._send(200, timeline.get(), "application/json")
        elif path == "/api/geo":
            self._send(200, geo.get(), "application/json")
        elif path == "/healthz":
            self._send(200, b"ok", "text/plain")
        elif path in ("/", "/index.html"):
            with open(os.path.join(STATIC, "index.html"), "rb") as f:
                self._send(200, _personalize(f.read(), True), "text/html; charset=utf-8")
        elif name := next((n for n in STATIC_FILES if n == path.lstrip("/")), None):
            # name comes from the allow-list, not the request, so no request data reaches open()
            with open(os.path.join(STATIC, name), "rb") as f:
                body = f.read()
            self._send(200, _personalize(body, False) if name == "manifest.webmanifest" else body, STATIC_FILES[name])
        elif path == "/favicon.ico":
            with open(os.path.join(STATIC, "icon.svg"), "rb") as f:
                self._send(200, f.read(), "image/svg+xml")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        actions = {"/api/update": ("upgrade", request_upgrade), "/api/reboot": ("reboot", request_reboot),
                   "/api/dockwatch": ("dockwatch", request_dockwatch)}
        if path not in actions:
            return self._send(404, b"not found", "text/plain")
        action, handler = actions[path]
        # CSRF guard: the custom header forces a CORS preflight, which this server never answers, and a
        # browser's Origin/Sec-Fetch-Site must say same-origin. Reachable only via localhost / tailscale serve.
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
        origin = self.headers.get("Origin")
        site = self.headers.get("Sec-Fetch-Site")
        if self.headers.get("X-Dashboard-Action") != action or (site and site != "same-origin") \
                or (origin and urllib.parse.urlsplit(origin).netloc.lower() != host.lower()):
            return self._send(403, b'{"ok": false, "error": "forbidden"}', "application/json")
        by = self.headers.get("Tailscale-User-Login") or self.headers.get("Tailscale-User-Name") or None
        code, body = handler(by)
        self._send(code, json.dumps(body).encode(), "application/json")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    bind = os.environ.get("BIND", "127.0.0.1")
    port = int(os.environ.get("PORT", "8095"))
    if os.path.exists(TS_SOCKET):
        threading.Thread(target=_ts_sampler, daemon=True).start()
    threading.Thread(target=live, daemon=True).start()  # warm caches (first log parse is slow)
    ThreadingHTTPServer((bind, port), Handler).serve_forever()
