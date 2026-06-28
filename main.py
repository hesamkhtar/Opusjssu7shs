import asyncio
import json
import os
import hashlib
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote
import base64
from collections import deque, defaultdict
import uuid as _uuid_mod

from fastapi import FastAPI, Request, HTTPException, WebSocket, WebSocketDisconnect, Depends
from fastapi.responses import Response, PlainTextResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import httpx
import logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("tryak-Gateway")

# ───────── CPU / RAM (cgroup-aware) ─────────
_cpu_last: dict = {"t": None, "usage": None}

def _read_cgroup_cpu_usage_usec():
    p = Path("/sys/fs/cgroup/cpu.stat")
    if p.exists():
        for line in p.read_text().splitlines():
            if line.startswith("usage_usec"):
                return int(line.split()[1])
    for c in ("/sys/fs/cgroup/cpu/cpuacct.usage", "/sys/fs/cgroup/cpuacct/cpuacct.usage"):
        cp = Path(c)
        if cp.exists():
            return int(cp.read_text().strip()) // 1000
    return None

def _cgroup_ncpu():
    p = Path("/sys/fs/cgroup/cpu.max")
    if p.exists():
        parts = p.read_text().split()
        if parts and parts[0] != "max":
            quota, period = int(parts[0]), int(parts[1])
            if quota > 0 and period > 0:
                return max(quota / period, 0.01)
    q  = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
    pe = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
    if q.exists() and pe.exists():
        quota  = int(q.read_text().strip())
        period = int(pe.read_text().strip())
        if quota > 0 and period > 0:
            return max(quota / period, 0.01)
    return os.cpu_count() or 1

def get_cpu_percent() -> float:
    usage = _read_cgroup_cpu_usage_usec()
    now   = time.monotonic()
    if usage is None:
        return 0.0
    last_t, last_u = _cpu_last["t"], _cpu_last["usage"]
    _cpu_last["t"], _cpu_last["usage"] = now, usage
    if last_t is None or last_u is None:
        return 0.0
    dt = now - last_t
    if dt <= 0:
        return 0.0
    busy = (usage - last_u) / 1e6
    pct  = busy / (dt * _cgroup_ncpu()) * 100
    return round(max(0.0, min(pct, 100.0)), 1)

def get_memory_percent() -> float:
    try:
        cur = Path("/sys/fs/cgroup/memory.current")
        lim = Path("/sys/fs/cgroup/memory.max")
        if cur.exists() and lim.exists():
            used = int(cur.read_text().strip())
            limit_raw = lim.read_text().strip()
            if limit_raw != "max":
                limit = int(limit_raw)
                if limit > 0:
                    return round(used / limit * 100, 1)
    except Exception:
        pass
    try:
        cur = Path("/sys/fs/cgroup/memory/memory.usage_in_bytes")
        lim = Path("/sys/fs/cgroup/memory/memory.limit_in_bytes")
        if cur.exists() and lim.exists():
            used  = int(cur.read_text().strip())
            limit = int(lim.read_text().strip())
            if 0 < limit < (1 << 62):
                return round(used / limit * 100, 1)
    except Exception:
        pass
    try:
        info = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            info[k.strip()] = int(v.strip().split()[0])
        total = info.get("MemTotal", 0)
        avail = info.get("MemAvailable", info.get("MemFree", 0))
        if total > 0:
            return round((total - avail) / total * 100, 1)
    except Exception:
        pass
    return 0.0

get_cpu_percent()  # اولین poll برای مقداردهی اولیه


@asynccontextmanager
async def lifespan(app: FastAPI):
    global http_client, keepalive_task, scheduler_task
    limits = httpx.Limits(max_connections=500, max_keepalive_connections=100)
    timeout = httpx.Timeout(30.0, connect=10.0)
    http_client = httpx.AsyncClient(limits=limits, timeout=timeout, follow_redirects=True)
    keepalive_task = asyncio.create_task(keepalive_loop())

    load_data()
    await ensure_default_link()

    scheduler_task = asyncio.create_task(scheduler_loop())

    logger.info(f"🚀 tryak Gateway started on port {CONFIG['port']}")

    yield

    if keepalive_task:
        keepalive_task.cancel()
    if scheduler_task:
        scheduler_task.cancel()
    await _do_save()
    if http_client:
        await http_client.aclose()


app = FastAPI(title="tryak Gateway", docs_url=None, redoc_url=None, lifespan=lifespan)

def _detect_host() -> str:
    # Railway
    h = os.environ.get("RAILWAY_PUBLIC_DOMAIN")
    if h: return h
    # Render
    h = os.environ.get("RENDER_EXTERNAL_HOSTNAME")
    if h: return h
    # Koyeb
    h = os.environ.get("KOYEB_PUBLIC_DOMAIN")
    if h: return h
    # Fly.io
    h = os.environ.get("FLY_APP_NAME")
    if h: return f"{h}.fly.dev"
    # Heroku
    h = os.environ.get("HEROKU_APP_DEFAULT_DOMAIN_NAME")
    if h: return h
    # Hugging Face Spaces
    h = os.environ.get("SPACE_HOST")
    if h: return h.replace("https://", "").replace("http://", "")
    # متغیر دستی (هر پلتفرمی)
    h = os.environ.get("PUBLIC_DOMAIN")
    if h: return h
    return "localhost"

def _detect_platform() -> str:
    if os.environ.get("RAILWAY_PUBLIC_DOMAIN") or os.environ.get("RAILWAY_ENVIRONMENT"):
        return "Railway"
    if os.environ.get("RENDER_EXTERNAL_HOSTNAME") or os.environ.get("RENDER"):
        return "Render"
    if os.environ.get("KOYEB_PUBLIC_DOMAIN"):
        return "Koyeb"
    if os.environ.get("FLY_APP_NAME"):
        return "Fly.io"
    if os.environ.get("HEROKU_APP_DEFAULT_DOMAIN_NAME"):
        return "Heroku"
    if os.environ.get("SPACE_HOST") or os.environ.get("SPACE_ID"):
        return "HuggingFace"
    return "HuggingFace"

_secret_env = os.environ.get("SECRET_KEY", "")
if not _secret_env:
    logger.warning(
        "⚠️ SECRET_KEY تنظیم نشده! یک مقدار رندوم موقت استفاده می‌شود. "
        "با هر ری‌استارت، UUID لینک پیش‌فرض و سشن‌های فعال تغییر می‌کنند. "
        "لطفاً SECRET_KEY را در متغیرهای محیطی تنظیم کنید."
    )

CONFIG = {
    "port": int(os.environ.get("PORT", 8000)),
    "secret": _secret_env or secrets.token_urlsafe(32),
    "host": _detect_host(),
    "secret_path": os.environ.get("SECRET_PATH", "").strip().strip("/"),
}

# ───────── Persistence ─────────
# اگر پوشه /data وجود داشت (Render Disk) از اون استفاده می‌کنیم وگرنه /tmp
_DATA_DIR = Path("/data") if Path("/data").exists() else Path("/tmp")
DATA_FILE = _DATA_DIR / "gateway_data.json"

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ───────── State (in-memory) ─────────
connections: dict = {}
stats = {
    "total_bytes": 0,
    "total_requests": 0,
    "total_errors": 0,
    "start_time": time.time(),
}
error_logs: deque = deque(maxlen=50)
hourly_traffic: dict = defaultdict(int)
http_client: httpx.AsyncClient | None = None

# لینک‌های ساخته‌شده توسط کاربران: uuid -> {label, limit_bytes(0=unlimited), used_bytes, created_at, active}
LINKS: dict = {}
LINKS_LOCK = asyncio.Lock()

# ───────── Bot / Block / Tracking State ─────────
BLOCKED_IPS: set = set()

# آمار روزانه و کشورها
stats_daily = {
    "daily_traffic": defaultdict(int),
    "daily_unique_ips": defaultdict(set),
    "daily_countries": defaultdict(lambda: defaultdict(int)),
}

# ip -> {"upload": int, "download": int, "total": int, "country_code": str, "country": str}
ip_traffic: dict = defaultdict(lambda: {"upload": 0, "download": 0, "total": 0, "country_code": "", "country": ""})

# uid -> set اتصالات فعال آن لینک (conn_id ها)
active_link_conns: dict = defaultdict(set)
# uid -> set آی‌پی‌های یکتای متصل به آن لینک
active_link_ips: dict = defaultdict(set)
# (uid, ip) -> تعداد اتصالات فعال این IP روی این لینک
active_link_ip_counts: dict = defaultdict(int)

# uid -> { ip: {"country","country_code","city","first_seen","last_seen","total_bytes","sessions"} }
link_clients: dict = defaultdict(dict)

_ip_cache: dict = {}                 # ip -> geo info (capped, LRU-ish)
_IP_CACHE_MAX = 5000
_country_tracked_today: set = set()  # ip set, reset daily
_country_tracked_day: str = ""
SESSION_COOKIE = "tryak_session"
SESSION_TTL = 60 * 60 * 24 * 7  # 7 روز

def hash_password(pw: str) -> str:
    return hashlib.sha256(f"{pw}{CONFIG['secret']}".encode()).hexdigest()

_admin_pw = os.environ.get("ADMIN_PASSWORD", "admin").strip()
_admin_user = os.environ.get("ADMIN_USERNAME", "admin").strip()

AUTH = {
    "username": _admin_user,
    "password_hash": hash_password(_admin_pw),
    "configured": True,
}

SESSIONS: dict = {}  # token -> expiry_timestamp
SESSIONS_LOCK = asyncio.Lock()


async def create_session() -> str:
    token = secrets.token_urlsafe(32)
    async with SESSIONS_LOCK:
        SESSIONS[token] = time.time() + SESSION_TTL
    return token


async def is_valid_session(token: str | None) -> bool:
    if not token:
        return False
    async with SESSIONS_LOCK:
        exp = SESSIONS.get(token)
        if exp is None:
            return False
        if exp < time.time():
            SESSIONS.pop(token, None)
            return False
        return True


async def destroy_session(token: str | None):
    if not token:
        return
    async with SESSIONS_LOCK:
        SESSIONS.pop(token, None)


async def require_auth(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not await is_valid_session(token):
        raise HTTPException(status_code=401, detail="unauthorized")
    return token


# ───────── Startup / Shutdown ─────────
keepalive_task: asyncio.Task | None = None
scheduler_task: asyncio.Task | None = None


async def keepalive_loop():
    """هر ۱۰ دقیقه به آدرس سلامت خودش ریکوئست می‌زند تا روی پلن رایگان Render/Railway به خواب نرود."""
    await asyncio.sleep(60)  # کمی صبر برای آماده شدن کامل سرویس
    while True:
        try:
            host = _detect_host()
            if host and host != "localhost" and http_client:
                url = f"https://{host}/health"
                resp = await http_client.get(url, timeout=20.0)
                logger.info(f"🔁 keepalive ping → {url} [{resp.status_code}]")
            else:
                logger.info("🔁 keepalive: میزبان عمومی شناسایی نشد، پینگ انجام نشد")
        except Exception as exc:
            logger.warning(f"⚠️ keepalive ping failed: {exc}")
        await asyncio.sleep(10 * 60)  # هر ۱۰ دقیقه


# ───────── Helpers ─────────
def get_host() -> str:
    return _detect_host()


def generate_uuid(seed: str | None = None) -> str:
    if seed is None:
        return str(_uuid_mod.uuid4())
    h = hashlib.sha256(f"{seed}{CONFIG['secret']}".encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def generate_vless_link(uuid: str, host: str, remark: str = "tryak") -> str:
    path = f"/ws/{uuid}"
    params = {
        "encryption": "none",
        "security": "tls",
        "type": "ws",
        "host": host,
        "path": path,
        "sni": host,
        "fp": "chrome",
        "alpn": "http/1.1",
    }
    query = "&".join(f"{k}={quote(str(v))}" for k, v in params.items())
    return f"vless://{uuid}@{host}:443?{query}#{quote(remark)}"






def uptime() -> str:
    secs = int(time.time() - stats["start_time"])
    h, m, s = secs // 3600, (secs % 3600) // 60, secs % 60
    return f"{h:02d}:{m:02d}:{s:02d}"


def parse_size_to_bytes(value: float, unit: str) -> int:
    unit = unit.upper()
    if unit == "GB":
        return int(value * 1024 * 1024 * 1024)
    if unit == "MB":
        return int(value * 1024 * 1024)
    if unit == "KB":
        return int(value * 1024)
    return int(value)


def fmt_bytes(b: int) -> str:
    if not b:
        return "نامحدود ♾️"
    if b >= 1024 ** 3:
        return f"{b/1024**3:.1f} GB"
    if b >= 1024 ** 2:
        return f"{b/1024**2:.1f} MB"
    return f"{b/1024:.1f} KB"


def flag(code: str) -> str:
    if not code or len(code) != 2:
        return "🌐"
    return chr(0x1F1E6 + ord(code[0].upper()) - 65) + chr(0x1F1E6 + ord(code[1].upper()) - 65)


def today() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def now_hour() -> str:
    return datetime.now().strftime("%H:00")


def is_link_expired(link: dict) -> bool:
    exp = link.get("expires_at")
    if not exp:
        return False
    return datetime.fromisoformat(exp) <= datetime.now()


# ───────── Persistence (JSON روی دیسک) ─────────
_save_pending = False

async def save_data():
    global _save_pending
    _save_pending = True

async def _do_save():
    """نوشتن روی دیسک — بیرون از LINKS_LOCK انجام می‌شه."""
    try:
        async with LINKS_LOCK:
            data = {
                "links": {k: dict(v) for k, v in LINKS.items()},
                "blocked_ips": list(BLOCKED_IPS),
                "link_clients": {k: dict(v) for k, v in link_clients.items()},
            }
        # نوشتن روی دیسک بیرون از lock — event loop رو block نمی‌کنه
        tmp_file = DATA_FILE.with_suffix(".tmp")
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, lambda: (
            tmp_file.write_text(json.dumps(data, ensure_ascii=False, indent=2)),
            tmp_file.replace(DATA_FILE)
        ))
    except Exception as e:
        logger.error(f"Save error: {e}")


def load_data():
    global LINKS, BLOCKED_IPS
    try:
        if DATA_FILE.exists():
            data = json.loads(DATA_FILE.read_text())
            LINKS.clear()
            LINKS.update(data.get("links", {}))
            for link in LINKS.values():
                link.setdefault("used_upload", 0)
                link.setdefault("used_download", 0)
            BLOCKED_IPS.clear()
            BLOCKED_IPS.update(data.get("blocked_ips", []))
            for uid, clients in data.get("link_clients", {}).items():
                link_clients[uid].update(clients)
            logger.info(f"✅ Loaded {len(LINKS)} links, {len(BLOCKED_IPS)} blocked IPs")
    except Exception as e:
        logger.error(f"Load error: {e}")


# ───────── IP Geo Info ─────────
async def get_ip_info(ip: str) -> dict:
    if ip in _ip_cache:
        return _ip_cache[ip]
    try:
        client = http_client or httpx.AsyncClient(timeout=5)
        r = await client.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,org,proxy,hosting",
            timeout=5.0,
        )
        if r.status_code == 200:
            data = r.json()
            if data.get("status") == "success":
                if len(_ip_cache) >= _IP_CACHE_MAX:
                    _ip_cache.pop(next(iter(_ip_cache)), None)
                _ip_cache[ip] = data
                return data
    except Exception:
        pass
    return {}


# ───────── Default link (auto-created on first request) ─────────
async def ensure_default_link():
    async with LINKS_LOCK:
        if not LINKS:
            uid = generate_uuid("default")
            LINKS[uid] = {
                "label": "T-default",
                "limit_bytes": 0,  # unlimited
                "used_bytes": 0,
                "created_at": datetime.now().isoformat(),
                "expires_at": None,  # بدون انقضا
                "max_devices": 0,
                "active": True,
            }
            need_save = True
        else:
            need_save = False
    if need_save:
        await _do_save()


# ───────── Basic endpoints ─────────
@app.get("/")
async def root():
    return RedirectResponse(url="/login")


@app.get("/health")
async def health():
    return {"status": "ok", "connections": len(connections), "uptime": uptime()}


# ───────── Auth Endpoints ─────────
@app.post("/api/login")
async def api_login(request: Request):
    body = await request.json()
    username = str(body.get("username") or "")
    password = str(body.get("password") or "")
    if username != AUTH["username"] or hash_password(password) != AUTH["password_hash"]:
        raise HTTPException(status_code=401, detail="نام کاربری یا رمز عبور اشتباه است")

    token = await create_session()
    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=SESSION_TTL,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return resp


@app.post("/api/logout")
async def api_logout(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    await destroy_session(token)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@app.get("/api/me")
async def api_me(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    valid = await is_valid_session(token)
    return {"authenticated": valid}


# ───────── Stats / Links / Proxy (protected) ─────────
@app.get("/api/connections")
async def get_connections(_=Depends(require_auth)):
    return {"connections": [
        {"ip": v.get("ip"), "uuid": v.get("uuid"), "bytes": v.get("bytes", 0),
         "upload": v.get("upload", 0), "download": v.get("download", 0),
         "connected_at": v.get("connected_at")}
        for v in connections.values()
    ]}



@app.get("/stats")
async def get_stats(_=Depends(require_auth)):
    now = datetime.now()
    async with LINKS_LOCK:
        links_count = len(LINKS)

    return {
        "active_connections": len(connections),
        "total_traffic_mb": round(stats["total_bytes"] / (1024 * 1024), 2),
        "total_bytes": stats["total_bytes"],
        "total_requests": stats["total_requests"],
        "total_errors": stats["total_errors"],
        "uptime": uptime(),
        "platform": _detect_platform(),
        "timestamp": now.isoformat(),
        "hourly": dict(hourly_traffic),
        "recent_errors": list(error_logs)[-10:],
        "links_count": links_count,
        "blocked_ips_count": len(BLOCKED_IPS),
        "cpu_percent": get_cpu_percent(),
        "memory_percent": get_memory_percent(),
    }


# ───────── Link Management API ─────────
@app.post("/api/links")
async def create_link(request: Request, _=Depends(require_auth)):
    body = await request.json()
    label = (body.get("label") or "لینک جدید").strip()[:60]
    limit_value = float(body.get("limit_value") or 0)
    limit_unit = body.get("limit_unit") or "GB"
    expire_days = float(body.get("expire_days") or 0)
    max_devices = int(body.get("max_devices") or 0)

    limit_bytes = 0 if limit_value <= 0 else parse_size_to_bytes(limit_value, limit_unit)
    expires_at = (datetime.now() + timedelta(days=expire_days)).isoformat() if expire_days > 0 else None

    uid = generate_uuid()  # UUID کاملاً رندوم
    async with LINKS_LOCK:
        LINKS[uid] = {
            "label": label,
            "limit_bytes": limit_bytes,
            "used_bytes": 0,
            "created_at": datetime.now().isoformat(),
            "expires_at": expires_at,
            "max_devices": max_devices,
            "active": True,
        }
        created_at = LINKS[uid]["created_at"]
    await _do_save()

    host = get_host()
    return {
        "uuid": uid,
        "label": label,
        "limit_bytes": limit_bytes,
        "used_bytes": 0,
        "active": True,
        "created_at": created_at,
        "expires_at": expires_at,
        "max_devices": max_devices,
        "vless_link": generate_vless_link(uid, host, remark=label),
    }


@app.get("/api/links")
async def list_links(_=Depends(require_auth)):
    host = get_host()
    now = datetime.now()
    result = []
    async with LINKS_LOCK:
        for uid, data in LINKS.items():
            expires_at = data.get("expires_at")
            is_expired = False
            days_left = None
            if expires_at:
                exp_dt = datetime.fromisoformat(expires_at)
                days_left = (exp_dt - now).total_seconds() / 86400
                if days_left <= 0:
                    is_expired = True
                    days_left = 0
            quota_exceeded = data["limit_bytes"] != 0 and data["used_bytes"] >= data["limit_bytes"]
            result.append({
                "uuid": uid,
                "label": data["label"],
                "limit_bytes": data["limit_bytes"],
                "used_bytes": data["used_bytes"],
                "active": data["active"],
                "created_at": data["created_at"],
                "expires_at": expires_at,
                "days_left": None if days_left is None else round(days_left, 1),
                "is_expired": is_expired,
                "quota_exceeded": quota_exceeded,
                "max_devices": data.get("max_devices", 0),
                "active_devices": len(active_link_conns.get(uid, set())),
                "vless_link": generate_vless_link(uid, host, remark=data['label']),
            })
    result.sort(key=lambda x: x["created_at"], reverse=True)
    return {"links": result}


@app.get("/api/links/{uid}/clients")
async def link_clients_list(uid: str, _=Depends(require_auth)):
    async with LINKS_LOCK:
        if uid not in LINKS:
            raise HTTPException(status_code=404, detail="link not found")
        label = LINKS[uid]["label"]

    online_ips = active_link_ips.get(uid, set())
    result = []
    for ip, info in link_clients.get(uid, {}).items():
        result.append({
            "ip": ip,
            "country": info.get("country") or "نامشخص",
            "country_code": info.get("country_code") or "",
            "city": info.get("city") or "",
            "flag": flag(info.get("country_code", "")),
            "online": ip in online_ips,
            "total_bytes": info.get("total_bytes", 0),
            "sessions": info.get("sessions", 0),
            "first_seen": info.get("first_seen"),
            "last_seen": info.get("last_seen"),
        })
    result.sort(key=lambda x: (x["online"], x["last_seen"] or ""), reverse=True)
    return {"label": label, "clients": result}


@app.patch("/api/links/{uid}")
async def toggle_link(uid: str, request: Request, _=Depends(require_auth)):
    body = await request.json()
    async with LINKS_LOCK:
        if uid not in LINKS:
            raise HTTPException(status_code=404, detail="link not found")
        if "active" in body:
            LINKS[uid]["active"] = bool(body["active"])
        if "limit_value" in body:
            limit_value = float(body.get("limit_value") or 0)
            limit_unit = body.get("limit_unit") or "GB"
            LINKS[uid]["limit_bytes"] = 0 if limit_value <= 0 else parse_size_to_bytes(limit_value, limit_unit)
        if "reset_usage" in body and body["reset_usage"]:
            LINKS[uid]["used_bytes"] = 0
        if "label" in body and str(body["label"]).strip():
            LINKS[uid]["label"] = str(body["label"]).strip()[:60]
        if "expire_days" in body:
            expire_days = float(body.get("expire_days") or 0)
            if expire_days > 0:
                LINKS[uid]["expires_at"] = (datetime.now() + timedelta(days=expire_days)).isoformat()
            else:
                LINKS[uid]["expires_at"] = None
        if "max_devices" in body:
            LINKS[uid]["max_devices"] = int(body.get("max_devices") or 0)
    await _do_save()
    return {"ok": True}


@app.delete("/api/links/{uid}")
async def delete_link(uid: str, _=Depends(require_auth)):
    async with LINKS_LOCK:
        LINKS.pop(uid, None)
    active_link_conns.pop(uid, None)
    active_link_ips.pop(uid, None)
    link_clients.pop(uid, None)
    for key in [k for k in active_link_ip_counts if k[0] == uid]:
        active_link_ip_counts.pop(key, None)
    await _do_save()
    return {"ok": True}


@app.get("/api/blocked")
async def get_blocked(_=Depends(require_auth)):
    return {"blocked_ips": list(BLOCKED_IPS)}


@app.post("/api/blocked")
async def block_ip_api(request: Request, _=Depends(require_auth)):
    body = await request.json()
    ip = str(body.get("ip", "")).strip()
    if not ip:
        raise HTTPException(status_code=400, detail="IP required")
    BLOCKED_IPS.add(ip)
    await _do_save()
    return {"ok": True}


@app.delete("/api/blocked/{ip}")
async def unblock_ip_api(ip: str, _=Depends(require_auth)):
    BLOCKED_IPS.discard(ip)
    await _do_save()
    return {"ok": True}


# ───────── VLESS Protocol Relay ─────────

async def _track_country(ip: str):
    """ردیابی کشور بر اساس IP یکتا (یک‌بار در روز برای هر IP)."""
    global _country_tracked_day
    info = await get_ip_info(ip)
    cc = info.get("countryCode", "XX")
    country_name = info.get("country", "نامشخص")
    d = today()

    if cc and cc != "XX":
        ip_traffic[ip]["country_code"] = cc
        ip_traffic[ip]["country"] = country_name

    if _country_tracked_day != d:
        _country_tracked_today.clear()
        _country_tracked_day = d

    if ip not in _country_tracked_today:
        stats_daily["daily_countries"][d][cc] += 1
        _country_tracked_today.add(ip)


async def _track_link_client_geo(uid: str, ip: str):
    """به‌روزرسانی اطلاعات کشور/شهر برای یک کلاینت (IP) خاص روی یک لینک."""
    info = await get_ip_info(ip)
    if not info:
        return
    entry = link_clients.get(uid, {}).get(ip)
    if entry is None:
        return
    entry["country"] = info.get("country", "") or entry.get("country", "")
    entry["country_code"] = info.get("countryCode", "") or entry.get("country_code", "")
    entry["city"] = info.get("city", "") or entry.get("city", "")


# ───────── Scheduler ─────────
async def scheduler_loop():
    global _save_pending

    while True:
        await asyncio.sleep(30)

        # save دسته‌ای — به جای هر disconnect یکبار
        if _save_pending:
            _save_pending = False
            await _do_save()

        # بررسی لینک‌های منقضی شده
        async with LINKS_LOCK:
            expired_now = []
            for uid, link in list(LINKS.items()):
                if is_link_expired(link) and link.get("active"):
                    link["active"] = False
                    expired_now.append(link.get("label", uid[:8]))
        if expired_now:
            await _do_save()
            for label in expired_now:
                logger.info(f"⏰ لینک '{label}' منقضی و غیرفعال شد.")


RELAY_BUF = 64 * 1024


async def parse_vless_header(first_chunk: bytes):
    if len(first_chunk) < 24:
        raise ValueError("chunk too small")
    pos = 1  # skip version
    pos += 16  # skip uuid
    addon_len = first_chunk[pos]; pos += 1
    pos += addon_len
    command = first_chunk[pos]; pos += 1
    port = int.from_bytes(first_chunk[pos:pos + 2], "big"); pos += 2
    addr_type = first_chunk[pos]; pos += 1
    if addr_type == 1:
        addr_bytes = first_chunk[pos:pos + 4]; pos += 4
        address = ".".join(str(b) for b in addr_bytes)
    elif addr_type == 2:
        domain_len = first_chunk[pos]; pos += 1
        address = first_chunk[pos:pos + domain_len].decode("utf-8", errors="ignore")
        pos += domain_len
    elif addr_type == 3:
        addr_bytes = first_chunk[pos:pos + 16]; pos += 16
        address = ":".join(f"{addr_bytes[i]:02x}{addr_bytes[i+1]:02x}" for i in range(0, 16, 2))
    else:
        raise ValueError(f"unknown address type: {addr_type}")
    return command, address, port, first_chunk[pos:]


async def check_quota(uid: str, extra_bytes: int) -> bool:
    async with LINKS_LOCK:
        link = LINKS.get(uid)
        if link is None: return False
        if not link["active"]: return False
        if link.get("expires_at") and datetime.fromisoformat(link["expires_at"]) <= datetime.now(): return False
        if link["limit_bytes"] == 0: return True
        return (link["used_bytes"] + extra_bytes) <= link["limit_bytes"]


async def add_usage(uid: str, n: int):
    async with LINKS_LOCK:
        if uid in LINKS:
            LINKS[uid]["used_bytes"] += n
    await save_data()


async def ws_to_tcp(websocket: WebSocket, writer: asyncio.StreamWriter, conn_id: str, link_uid: str):
    try:
        while True:
            msg = await websocket.receive()
            if msg["type"] == "websocket.disconnect": break
            data = msg.get("bytes") or (msg.get("text") or "").encode()
            if not data: continue
            size = len(data)
            if not await check_quota(link_uid, size):
                await websocket.close(code=1008, reason="quota exceeded"); break
            stats["total_bytes"] += size
            stats["total_requests"] += 1
            connections[conn_id]["bytes"] += size
            hourly_traffic[datetime.now().strftime("%H:00")] += size
            await add_usage(link_uid, size)
            writer.write(data)
            await writer.drain()
    except WebSocketDisconnect:
        pass
    finally:
        try:
            writer.write_eof()
        except Exception:
            pass


async def tcp_to_ws(websocket: WebSocket, reader: asyncio.StreamReader, conn_id: str, link_uid: str):
    first = True
    try:
        while True:
            data = await reader.read(RELAY_BUF)
            if not data: break
            size = len(data)
            if not await check_quota(link_uid, size):
                await websocket.close(code=1008, reason="quota exceeded"); break
            stats["total_bytes"] += size
            connections[conn_id]["bytes"] += size
            hourly_traffic[datetime.now().strftime("%H:00")] += size
            await add_usage(link_uid, size)
            await websocket.send_bytes((b"\x00\x00" + data) if first else data)
            first = False
    except Exception:
        pass


@app.websocket("/ws/{uuid}")
async def websocket_tunnel(websocket: WebSocket, uuid: str):
    await ensure_default_link()
    await websocket.accept()
    writer = None
    conn_id = None
    client_ip = websocket.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if not client_ip:
        client_ip = websocket.client.host if websocket.client else "unknown"
    try:
        # بررسی IP بلاک‌شده
        if client_ip in BLOCKED_IPS:
            await websocket.close(code=1008, reason="blocked")
            return
        # بررسی لینک
        async with LINKS_LOCK:
            link_data = LINKS.get(uuid)
            if link_data is None or not link_data["active"]:
                await websocket.close(code=1008, reason="link not found or disabled")
                return
            if link_data.get("expires_at") and datetime.fromisoformat(link_data["expires_at"]) <= datetime.now():
                await websocket.close(code=1008, reason="link expired")
                return
            max_devices = link_data.get("max_devices", 0)
        # بررسی حداکثر دستگاه
        if max_devices > 0:
            already = client_ip in active_link_ips.get(uuid, set())
            if not already and len(active_link_conns.get(uuid, set())) >= max_devices:
                await websocket.close(code=1008, reason="device limit reached")
                return
        # دریافت اولین پیام
        first_msg = await asyncio.wait_for(websocket.receive(), timeout=15.0)
        if first_msg["type"] == "websocket.disconnect": return
        first_chunk = first_msg.get("bytes") or (first_msg.get("text") or "").encode()
        if not first_chunk: return
        command, address, port, initial_payload = await parse_vless_header(first_chunk)
        if command == 2:
            return  # UDP: ignore
        conn_id = secrets.token_urlsafe(8)
        connections[conn_id] = {"uuid": uuid, "ip": client_ip, "connected_at": datetime.now().isoformat(), "bytes": 0, "upload": 0, "download": 0}
        active_link_conns[uuid].add(conn_id)
        active_link_ips[uuid].add(client_ip)
        # ثبت کلاینت در تاریخچه
        now_iso = datetime.now().isoformat()
        lc = link_clients[uuid].setdefault(client_ip, {
            "country": "", "country_code": "", "city": "",
            "first_seen": now_iso, "last_seen": now_iso,
            "total_bytes": 0, "sessions": 0,
        })
        lc["last_seen"] = now_iso
        lc["sessions"] += 1
        asyncio.create_task(_track_country(client_ip))
        asyncio.create_task(_track_link_client_geo(uuid, client_ip))
        size = len(first_chunk)
        stats["total_bytes"] += size
        stats["total_requests"] += 1
        connections[conn_id]["bytes"] += size
        hourly_traffic[datetime.now().strftime("%H:00")] += size
        await add_usage(uuid, size)
        logger.info(f"✅ WS connected [{conn_id}] uuid={uuid[:8]} ip={client_ip}")
        reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout=10.0)
        if initial_payload:
            writer.write(initial_payload)
            await writer.drain()
        task_up = asyncio.create_task(ws_to_tcp(websocket, writer, conn_id, uuid))
        task_down = asyncio.create_task(tcp_to_ws(websocket, reader, conn_id, uuid))
        done, pending = await asyncio.wait({task_up, task_down}, return_when=asyncio.FIRST_COMPLETED)
        for t in pending: t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        stats["total_errors"] += 1
        error_logs.append({"error": str(exc), "time": datetime.now().isoformat()})
        logger.error(f"WS error [{conn_id}]: {exc}")
    finally:
        if writer:
            try: writer.close()
            except: pass
        if conn_id:
            conn_bytes = connections.get(conn_id, {}).get("bytes", 0)
            connections.pop(conn_id, None)
            active_link_conns[uuid].discard(conn_id)
            # اگه اتصال دیگه‌ای از همین IP نمونده، از active_link_ips حذف کن
            if not any(c.get("ip") == client_ip and c.get("uuid") == uuid for c in connections.values()):
                active_link_ips[uuid].discard(client_ip)
            # آپدیت total_bytes کلاینت
            lc = link_clients.get(uuid, {}).get(client_ip)
            if lc:
                lc["total_bytes"] += conn_bytes
                lc["last_seen"] = datetime.now().isoformat()
        _save_pending = True
        logger.info(f"🔌 WS closed [{conn_id}] ip={client_ip} active={len(connections)}")




# ───────── HTTP Proxy ─────────
_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
    "content-encoding", "content-length",
}


@app.api_route("/proxy/{target_url:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
async def http_proxy(target_url: str, request: Request, _=Depends(require_auth)):
    if not target_url.startswith("http"):
        target_url = "https://" + target_url

    try:
        body = await request.body()
        headers = {
            k: v for k, v in request.headers.items()
            if k.lower() not in _HOP_HEADERS and k.lower() != "host"
        }

        resp = await http_client.request(
            method=request.method,
            url=target_url,
            headers=headers,
            content=body,
        )

        size = len(resp.content)
        stats["total_bytes"] += size
        stats["total_requests"] += 1
        hourly_traffic[datetime.now().strftime("%H:00")] += size

        resp_headers = {
            k: v for k, v in resp.headers.items()
            if k.lower() not in _HOP_HEADERS
        }
        return Response(content=resp.content, status_code=resp.status_code, headers=resp_headers)

    except Exception as exc:
        stats["total_errors"] += 1
        error_logs.append({"error": str(exc), "url": target_url, "time": datetime.now().isoformat()})
        raise HTTPException(status_code=502, detail=f"Proxy error: {exc}")


# ───────── Login Page ─────────
LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>ورود · tryak</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@tabler/icons-webfont@3.19.0/dist/tabler-icons.min.css">
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{
  --accent:#6366f1;--accent2:#4f46e5;--accent-glow:rgba(99,102,241,0.35);
  --red-bg:#2a1212;--red-text:#f5a3a3;
  --green-text:#7ee0a8;
  --bg:#0a0e17;--card:#10172a;--card2:#151d33;--border:#1f2940;
  --text-1:#eef2ff;--text-2:#7b8aab;--text-3:#475370;
}
html,body{height:100%}
body{
  font-family:'Vazirmatn',sans-serif;
  background:
    radial-gradient(circle at 18% 18%, rgba(59,130,246,0.16), transparent 42%),
    radial-gradient(circle at 85% 80%, rgba(29,78,216,0.16), transparent 45%),
    var(--bg);
  min-height:100vh;display:flex;align-items:center;justify-content:center;
  padding:20px;color:var(--text-1);
}
.login-card{
  background:var(--card);border-radius:20px;padding:36px 30px;
  width:100%;max-width:380px;box-shadow:0 24px 70px rgba(0,0,0,0.55);
  border:1px solid var(--border);position:relative;overflow:hidden;
}
.login-card::before{
  content:'';position:absolute;top:-60%;right:-40%;width:280px;height:280px;
  background:radial-gradient(circle, var(--accent-glow), transparent 70%);
  pointer-events:none;
}
.login-logo{display:flex;flex-direction:column;align-items:center;gap:13px;margin-bottom:26px;position:relative;z-index:1}
.login-logo-icon{
  display:flex;align-items:center;justify-content:center;
  font-size:72px;font-weight:900;
  color:#6366f1;
  line-height:1;
  font-family:'Vazirmatn',sans-serif;
}
.login-logo-name{font-size:21px;font-weight:800;color:var(--text-1);letter-spacing:.01em}
.login-logo-sub{font-size:11.5px;color:var(--accent);margin-top:3px;font-weight:600;letter-spacing:.04em}
.login-title{font-size:15px;font-weight:700;margin-bottom:5px;color:var(--text-1);text-align:center;position:relative;z-index:1}
.login-sub{font-size:12px;color:var(--text-2);margin-bottom:22px;text-align:center;position:relative;z-index:1}
.status-pill{
  display:flex;align-items:center;justify-content:center;gap:7px;
  font-size:11px;color:var(--green-text);background:rgba(76,224,144,0.08);
  border:1px solid rgba(76,224,144,0.18);border-radius:20px;padding:6px 14px;
  margin-bottom:22px;position:relative;z-index:1;font-weight:500;
}
.status-pill .dot{width:6px;height:6px;border-radius:50%;background:#4ce090;animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
.form-group{margin-bottom:16px;display:flex;flex-direction:column;gap:7px;position:relative;z-index:1}
.form-label{font-size:12px;font-weight:600;color:var(--text-2)}
.form-input{
  padding:13px 15px;border-radius:11px;border:1px solid var(--border);
  font-family:inherit;font-size:14px;outline:none;background:var(--card2);
  transition:.15s;color:var(--text-1);width:100%;
}
.form-input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-glow)}
.btn-login{
  width:100%;padding:14px;border-radius:11px;border:none;cursor:pointer;
  background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;font-family:inherit;font-size:14px;
  font-weight:700;display:flex;align-items:center;justify-content:center;gap:8px;
  transition:.15s;box-shadow:0 4px 20px var(--accent-glow);margin-top:4px;position:relative;z-index:1;
}
.btn-login:hover{filter:brightness(1.1)}
.btn-login:disabled{opacity:.6;cursor:not-allowed}
.error-box{
  background:var(--red-bg);color:var(--red-text);font-size:12.5px;
  padding:10px 13px;border-radius:9px;margin-bottom:14px;display:none;
  align-items:center;gap:8px;border:1px solid rgba(240,128,128,0.2);position:relative;z-index:1;
}
.error-box.show{display:flex}
.login-footer{margin-top:20px;text-align:center;font-size:11px;color:var(--text-3);position:relative;z-index:1}
</style>
</head>
<body>
  <div class="login-card">
    <div class="login-logo">
      <div class="login-logo-icon">T</div>
      <div style="text-align:center">
        <div class="login-logo-name">tryak</div>
        <div class="login-logo-sub">v6.0</div>
      </div>
    </div>
    <div class="login-title">ورود به پنل مدیریت</div>
    <div class="login-sub">برای دسترسی به داشبورد، رمز عبور را وارد کنید</div>

    <div class="status-pill"><span class="dot"></span> سیستم آنلاین · اتصال امن</div>

    <div class="error-box" id="err-box"><i class="ti ti-alert-circle"></i> <span id="err-text"></span></div>

    <form id="login-form">
      <div class="form-group">
        <label class="form-label">نام کاربری</label>
        <input class="form-input" type="text" id="username" placeholder="admin" autofocus required autocomplete="username">
      </div>
      <div class="form-group">
        <label class="form-label">رمز عبور</label>
        <input class="form-input" type="password" id="password" placeholder="••••••••" required autocomplete="current-password">
      </div>
      <button class="btn-login" type="submit" id="login-btn"><i class="ti ti-login-2"></i> ورود</button>
    </form>

    <div class="login-footer">tryak &middot; Railway / Render</div>
  </div>

<script>
const form=document.getElementById('login-form');
const errBox=document.getElementById('err-box');
const errText=document.getElementById('err-text');
const btn=document.getElementById('login-btn');

form.addEventListener('submit', async (e)=>{
  e.preventDefault();
  errBox.classList.remove('show');
  btn.disabled=true;
  btn.innerHTML='<i class="ti ti-loader-2"></i> در حال ورود...';
  const username=document.getElementById('username').value;
  const password=document.getElementById('password').value;
  try{
    const r=await fetch('/api/login',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({username, password})
    });
    if(!r.ok){
      const d=await r.json().catch(()=>({}));
      throw new Error(d.detail||'نام کاربری یا رمز عبور اشتباه است.');
    }
    location.href='/dashboard';
  }catch(err){
    errText.textContent=err.message;
    errBox.classList.add('show');
    btn.disabled=false;
    btn.innerHTML='<i class="ti ti-login-2"></i> ورود';
  }
});
</script>
</body>
</html>"""


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if await is_valid_session(token):
        return RedirectResponse(url="/dashboard")
    return HTMLResponse(content=LOGIN_HTML)





# ───────── Dashboard (SPA) ─────────
DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>tryak · داشبورد</title>
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;600;700;800&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@tabler/icons-webfont@3.19.0/dist/tabler-icons.min.css">
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{
  --accent:#6366f1;--accent2:#4f46e5;--accent-glow:rgba(99,102,241,0.35);
  --green-text:#7ee0a8;--green-dot:#4ce090;
  --red-text:#f5a3a3;--red-dot:#f56565;
  --amber-text:#f0c878;--amber-dot:#f0b14a;
  --bg:#070b14;--card:#10172a;--card2:#151d33;--border:rgba(255,255,255,0.10);
  --text-1:#eef2ff;--text-2:#9aa8c7;--text-3:#5a6b8c;
  --glass:rgba(255,255,255,0.05);--glass-hi:rgba(255,255,255,0.10);
  --shadow:0 8px 32px rgba(0,0,0,.45);
}
html,body{height:100%}
body{font-family:'Vazirmatn',sans-serif;background:var(--bg);color:var(--text-1);min-height:100vh;display:flex;font-size:14px;position:relative}
body::before{content:'';position:fixed;inset:-25%;z-index:0;background:radial-gradient(38% 38% at 20% 22%,rgba(99,102,241,.22),transparent 70%),radial-gradient(36% 36% at 82% 78%,rgba(56,189,248,.16),transparent 70%);filter:blur(48px);animation:aurora 26s ease-in-out infinite alternate;pointer-events:none}
@keyframes aurora{0%{transform:translate3d(-3%,-2%,0) scale(1)}100%{transform:translate3d(2%,3%,0) scale(1.06)}}
::-webkit-scrollbar{width:5px;height:5px}
::-webkit-scrollbar-thumb{background:rgba(255,255,255,.12);border-radius:3px}

/* SIDEBAR */
.sidebar{width:228px;min-height:100vh;background:linear-gradient(180deg,rgba(16,23,42,.95) 0%,rgba(7,11,20,.98) 100%);border-left:1px solid var(--border);display:flex;flex-direction:column;flex-shrink:0;position:fixed;right:0;top:0;bottom:0;z-index:200;transition:transform .25s ease;backdrop-filter:blur(20px)}
.logo{display:flex;align-items:center;gap:10px;padding:20px 16px 18px;border-bottom:1px solid var(--border)}
.logo-icon{font-size:36px;font-weight:900;color:#6366f1;line-height:1;flex-shrink:0}
.logo-name{color:#fff;font-size:15px;font-weight:800}
.logo-sub{color:var(--accent);font-size:10.5px;margin-top:1px}
.sidebar-close{display:none;position:absolute;left:12px;top:22px;background:rgba(255,255,255,.08);border:none;color:#fff;width:32px;height:32px;border-radius:8px;font-size:17px;align-items:center;justify-content:center;cursor:pointer}
.nav-scroll{flex:1;overflow-y:auto;padding:8px 0 10px}
.nav-label{color:var(--text-3);font-size:10px;letter-spacing:.1em;padding:14px 18px 5px;text-transform:uppercase;font-weight:600}
.nav-item{display:flex;align-items:center;gap:9px;padding:10px 18px;color:var(--text-2);font-size:12.5px;cursor:pointer;border-right:3px solid transparent;transition:.15s;user-select:none}
.nav-item i{font-size:17px;width:19px;text-align:center}
.nav-item:hover{background:rgba(255,255,255,.04);color:var(--text-1)}
.nav-item.active{background:linear-gradient(90deg,rgba(99,102,241,.18),transparent);color:#fff;border-right-color:var(--accent);box-shadow:inset 2px 0 14px -8px var(--accent)}
.sidebar-footer{padding:14px 16px;border-top:1px solid var(--border)}
.logout-btn{display:flex;align-items:center;justify-content:center;gap:7px;background:rgba(245,101,101,.08);color:var(--red-text);border-radius:9px;padding:9px;font-size:12px;font-weight:600;font-family:inherit;border:1px solid rgba(245,101,101,.18);cursor:pointer;width:100%;transition:.15s}
.logout-btn:hover{background:rgba(245,101,101,.16)}

/* MOBILE */
.mobile-topbar{display:none;position:fixed;top:0;right:0;left:0;height:54px;background:rgba(7,11,20,.9);backdrop-filter:blur(16px);border-bottom:1px solid var(--border);z-index:150;align-items:center;justify-content:space-between;padding:0 14px}
.mt-title{color:#fff;font-size:14px;font-weight:700}
.menu-btn{background:rgba(255,255,255,.08);border:none;color:#fff;width:38px;height:38px;border-radius:9px;font-size:18px;display:flex;align-items:center;justify-content:center;cursor:pointer}
.sidebar-overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:190;backdrop-filter:blur(2px)}
.sidebar-overlay.show{display:block}

/* MAIN */
.main{margin-right:228px;flex:1;padding:26px 26px 50px;max-width:calc(100% - 228px);position:relative;z-index:1}
.page{display:none}
.page.active{display:block;animation:fadeIn .25s ease}
@keyframes fadeIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}

/* TOPBAR */
.topbar{display:flex;align-items:center;justify-content:space-between;margin-bottom:24px;flex-wrap:wrap;gap:10px}
.topbar-title{font-size:19px;font-weight:700;color:var(--text-1);display:flex;align-items:center;gap:8px}
.topbar-title i{color:var(--accent);font-size:21px}
.topbar-sub{font-size:11.5px;color:var(--text-2);margin-top:3px}
.topbar-right{display:flex;align-items:center;gap:8px;flex-wrap:wrap}

/* METRICS */
.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px}
.metric{background:var(--glass);backdrop-filter:blur(16px) saturate(140%);-webkit-backdrop-filter:blur(16px) saturate(140%);border-radius:15px;border:1px solid var(--border);padding:16px 18px;box-shadow:var(--shadow);transition:transform .25s ease,border-color .25s ease}
.metric:hover{transform:translateY(-3px);border-color:rgba(99,102,241,.4)}
.metric-label{font-size:10.5px;color:var(--text-2);font-weight:600;text-transform:uppercase;letter-spacing:.06em;margin-bottom:10px;display:flex;align-items:center;gap:6px}
.metric-label i{font-size:16px;color:var(--accent)}
.metric-val{font-size:24px;font-weight:700;color:var(--text-1);line-height:1}
.metric-sub{font-size:11px;color:var(--text-2);margin-top:5px}
.metric-unit{font-size:14px;font-weight:500;color:var(--text-2);margin-right:2px}

/* GAUGE BARS */
.gauge-wrap{margin-top:8px;height:5px;border-radius:3px;background:rgba(255,255,255,.08);overflow:hidden}
.gauge-fill{height:100%;border-radius:3px;transition:width 1s ease}
.gauge-cpu{background:linear-gradient(90deg,#6366f1,#818cf8)}
.gauge-ram{background:linear-gradient(90deg,#4ce090,#22a96b)}

/* CARDS */
.card{background:var(--glass);backdrop-filter:blur(16px) saturate(140%);-webkit-backdrop-filter:blur(16px) saturate(140%);border-radius:15px;border:1px solid var(--border);padding:18px 20px;box-shadow:var(--shadow);transition:border-color .25s ease}
.card:hover{border-color:rgba(99,102,241,.28)}
.card-title{font-size:13px;font-weight:700;color:var(--text-1);margin-bottom:14px;display:flex;align-items:center;gap:7px}
.card-title i{font-size:17px;color:var(--accent)}
.card-title .ml-auto{margin-right:auto}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:18px}
.grid3{display:grid;grid-template-columns:2fr 1fr;gap:14px;margin-bottom:18px}

/* STATUS ROWS */
.status-row{display:flex;align-items:center;justify-content:space-between;padding:9px 0;border-bottom:1px solid var(--border);font-size:12.5px}
.status-row:last-child{border-bottom:none}
.status-key{color:var(--text-2);display:flex;align-items:center;gap:7px}
.status-key i{font-size:14px}
.status-val{color:#93c5fd;font-weight:600}

/* VLESS BOX */
.vless-box{background:linear-gradient(135deg,rgba(99,102,241,.22) 0%,rgba(56,189,248,.06) 100%);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border-radius:15px;padding:20px 22px;margin-bottom:20px;box-shadow:var(--shadow);border:1px solid rgba(99,102,241,.28)}
.vless-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;flex-wrap:wrap;gap:8px}
.vless-title{color:#a5b4fc;font-size:12px;display:flex;align-items:center;gap:7px;font-weight:600}
.vless-title i{font-size:16px}
.vless-link-wrap{background:rgba(0,0,0,.25);border:1px solid rgba(255,255,255,.1);border-radius:10px;padding:12px 14px}
.vless-link{color:#93c5fd;font-size:11px;font-family:ui-monospace,monospace;word-break:break-all;line-height:1.7}
.vless-actions{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}

/* BUTTONS */
.btn{font-family:inherit;font-size:12.5px;font-weight:600;border-radius:9px;padding:8px 14px;cursor:pointer;display:inline-flex;align-items:center;gap:6px;border:none;transition:.15s;white-space:nowrap}
.btn-primary{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;box-shadow:0 6px 18px var(--accent-glow),inset 0 1px 0 rgba(255,255,255,.25)}
.btn-primary:hover{filter:brightness(1.1);transform:translateY(-1px)}
.btn-outline{background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.15);color:var(--text-2)}
.btn-outline:hover{background:rgba(255,255,255,.08);color:#fff}
.btn-light-outline{background:rgba(255,255,255,.04);border:1px solid var(--border);color:var(--text-2)}
.btn-light-outline:hover{background:rgba(255,255,255,.08);color:var(--text-1)}
.btn-danger{background:rgba(245,101,101,.1);color:var(--red-text);border:1px solid rgba(245,101,101,.25)}
.btn-danger:hover{background:rgba(245,101,101,.2)}
.btn-sm{padding:5px 10px;font-size:11.5px;border-radius:7px}
.btn i{font-size:14px}
.btn:disabled{opacity:.5;cursor:not-allowed}

/* BADGES / PILLS */
.badge{font-size:11px;padding:4px 10px;border-radius:20px;font-weight:600;display:inline-flex;align-items:center;gap:5px}
.badge-green{background:rgba(76,224,144,.1);border:1px solid rgba(76,224,144,.2);color:var(--green-text)}
.badge-blue{background:rgba(99,102,241,.12);border:1px solid rgba(99,102,241,.2);color:#a5b4fc}
.badge-amber{background:rgba(240,177,74,.1);border:1px solid rgba(240,177,74,.2);color:var(--amber-text)}
.badge-red{background:rgba(245,101,101,.1);border:1px solid rgba(245,101,101,.2);color:var(--red-text)}
.pill{display:inline-flex;align-items:center;gap:4px;padding:3px 9px;border-radius:20px;font-size:10.5px;font-weight:600}
.pill-green{background:rgba(76,224,144,.1);border:1px solid rgba(76,224,144,.2);color:var(--green-text)}
.pill-red{background:rgba(245,101,101,.1);border:1px solid rgba(245,101,101,.2);color:var(--red-text)}
.pill-amber{background:rgba(240,177,74,.1);border:1px solid rgba(240,177,74,.2);color:var(--amber-text)}
.pill-dot{width:5px;height:5px;border-radius:50%;background:currentColor;box-shadow:0 0 6px currentColor}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block}
.dot-green{background:var(--green-dot);box-shadow:0 0 6px var(--green-dot)}
.dot-red{background:var(--red-dot)}
.pulse{animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}

/* TABLE */
.links-table{width:100%;border-collapse:collapse}
.links-table th{text-align:right;font-size:11px;color:var(--text-2);font-weight:600;padding:8px 7px;border-bottom:2px solid var(--border);white-space:nowrap}
.links-table td{padding:12px 7px;border-bottom:1px solid var(--border);font-size:12px;vertical-align:middle;color:var(--text-1)}
.links-table tr:last-child td{border-bottom:none}
.links-table tr:hover td{background:rgba(255,255,255,.035)}
.link-uuid{font-family:ui-monospace,monospace;font-size:10px;color:#93c5fd;background:rgba(99,102,241,.1);padding:2px 7px;border-radius:5px;display:inline-block}
.usage-bar{height:6px;border-radius:3px;background:rgba(255,255,255,.08);overflow:hidden;margin-bottom:3px;min-width:90px}
.usage-bar-fill{height:100%;border-radius:3px;transition:width .3s}
.usage-text{font-size:10px;color:var(--text-2)}
.empty-state{text-align:center;padding:44px 20px;color:var(--text-2)}
.empty-state i{font-size:40px;color:var(--border);margin-bottom:10px;display:block}

/* FILTER */
.filter-tabs{display:flex;gap:6px;margin-bottom:14px;flex-wrap:wrap}
.filter-tab{background:rgba(255,255,255,.04);border:1px solid var(--border);color:var(--text-2)}
.filter-tab:hover{background:rgba(255,255,255,.08)}
.filter-tab.active{background:var(--accent);color:#fff;border-color:var(--accent)}

/* TOGGLE */
.toggle{width:36px;height:20px;border-radius:20px;background:rgba(255,255,255,.1);position:relative;cursor:pointer;transition:.2s;flex-shrink:0;border:none}
.toggle::after{content:'';position:absolute;width:14px;height:14px;border-radius:50%;background:#fff;top:3px;right:3px;transition:.2s;box-shadow:0 1px 3px rgba(0,0,0,.4)}
.toggle.on{background:var(--green-dot)}
.toggle.on::after{right:19px}

/* FORM */
.form-row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
.form-group{display:flex;flex-direction:column;gap:5px}
.form-label{font-size:11px;color:var(--text-2);font-weight:600}
.form-input,.form-select{padding:9px 12px;border-radius:10px;border:1px solid var(--border);font-family:inherit;font-size:12.5px;outline:none;color:var(--text-1);background:rgba(255,255,255,.04);min-width:100px;transition:.18s}
.form-input:focus,.form-select:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-glow)}
.form-select option{background:var(--card2)}

/* MODAL */
.modal-overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,.65);z-index:500;align-items:center;justify-content:center;backdrop-filter:blur(3px);padding:16px}
.modal-overlay.show{display:flex}
.modal{background:rgba(10,14,23,.9);backdrop-filter:blur(28px) saturate(150%);-webkit-backdrop-filter:blur(28px) saturate(150%);border-radius:18px;border:1px solid var(--border);padding:26px 24px;width:100%;max-width:460px;max-height:90vh;overflow-y:auto;box-shadow:0 24px 70px rgba(0,0,0,.5),inset 0 1px 0 var(--glass-hi);animation:modalIn .3s cubic-bezier(.2,.7,.3,1)}
@keyframes modalIn{from{opacity:0;transform:translateY(14px) scale(.97)}to{opacity:1;transform:none}}
.modal-title{font-size:15px;font-weight:700;color:var(--text-1);margin-bottom:18px;display:flex;align-items:center;gap:8px}
.modal-title i{font-size:18px;color:var(--accent)}
.modal-footer{display:flex;gap:10px;justify-content:flex-end;margin-top:18px;padding-top:14px;border-top:1px solid var(--border)}
.modal .form-group{margin-bottom:12px}

/* ERRORS */
.err-row{padding:9px 0;border-bottom:1px solid var(--border);font-size:11.5px}
.err-row:last-child{border-bottom:none}
.err-time{color:var(--text-2);font-size:10px;margin-bottom:3px}
.err-msg{color:var(--red-text);font-family:ui-monospace,monospace;background:rgba(245,101,101,.06);padding:6px 10px;border-radius:6px;word-break:break-all;border:1px solid rgba(245,101,101,.12)}

/* EXPIRY */
.expiry-ok{color:#93c5fd}
.expiry-warn{color:var(--amber-dot);font-weight:600}
.expiry-danger{color:var(--red-dot);font-weight:600}
.expiry-forever{color:var(--text-2)}

/* CONN ACCORDION */
.conn-link-item{border:1px solid var(--border);border-radius:12px;margin-bottom:10px;overflow:hidden}
.conn-link-header{display:flex;align-items:center;justify-content:space-between;padding:13px 16px;cursor:pointer;user-select:none;transition:.15s}
.conn-link-header:hover{background:var(--card2)}
.conn-link-info{display:flex;align-items:center;gap:10px;flex-wrap:wrap;font-size:13px}
.conn-chevron{font-size:18px;color:var(--text-2);transition:transform .2s}
.conn-chevron.open{transform:rotate(180deg)}
.conn-link-body{display:none;border-top:1px solid var(--border)}
.conn-link-body.open{display:block}
.badge-gray{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);color:var(--text-2)}
.dot-gray{background:var(--text-3)}

/* TOAST */
.toast{position:fixed;bottom:26px;left:50%;transform:translateX(-50%) translateY(40px);background:var(--card);color:#fff;border:1px solid var(--border);border-radius:10px;padding:10px 20px;font-size:13px;opacity:0;transition:all .3s;z-index:999;pointer-events:none;display:flex;align-items:center;gap:8px;box-shadow:0 6px 24px rgba(0,0,0,.4)}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
.toast.err{background:#3b1515;border-color:var(--red-dot)}

/* CHART */
.chart-card{padding-bottom:8px}
.chart-header{display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:16px;gap:10px;flex-wrap:wrap}
.chart-wrap{position:relative;height:200px;width:100%}
.chart-x-labels{display:flex;justify-content:space-between;padding:4px 4px 0;font-size:9.5px;color:var(--text-3);margin-top:4px}

/* FOOTER */
.dash-footer{border-top:1px solid var(--border);margin-top:14px;padding-top:14px;display:flex;align-items:center;justify-content:space-between}
.footer-text{font-size:11px;color:var(--text-3)}

/* SKELETON */
.skeleton{background:linear-gradient(90deg,rgba(255,255,255,.06) 25%,rgba(255,255,255,.12) 50%,rgba(255,255,255,.06) 75%);background-size:200% 100%;animation:shimmer 1.4s infinite;border-radius:6px;display:inline-block}
@keyframes shimmer{0%{background-position:200% 0}100%{background-position:-200% 0}}
.metric-val.loading .skeleton{width:70px;height:24px;display:block}

/* RESPONSIVE */
@media(max-width:900px){
  .sidebar{transform:translateX(100%)}
  .sidebar.open{transform:translateX(0);box-shadow:-8px 0 30px rgba(0,0,0,.5)}
  .sidebar-close{display:flex}
  .main{margin-right:0;max-width:100%;padding-top:68px}
  .mobile-topbar{display:flex}
  .metrics{grid-template-columns:1fr 1fr}
  .grid2,.grid3{grid-template-columns:1fr}
}
@media(max-width:480px){
  .metrics{grid-template-columns:1fr 1fr}
  .main{padding-left:12px;padding-right:12px}
}
@keyframes spin{to{transform:rotate(360deg)}}
.ti-loader-2{display:inline-block;animation:spin 1s linear infinite}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}body::before{animation:none!important}}
</style>
</head>
<body>
<div class="toast" id="toast"></div>

<!-- MOBILE TOPBAR -->
<div class="mobile-topbar">
  <span class="mt-title">tryak</span>
  <button class="menu-btn" onclick="openSidebar()"><i class="ti ti-menu-2"></i></button>
</div>
<div class="sidebar-overlay" id="overlay" onclick="closeSidebar()"></div>

<!-- SIDEBAR -->
<aside class="sidebar" id="sidebar">
  <button class="sidebar-close" onclick="closeSidebar()"><i class="ti ti-x"></i></button>
  <div class="logo">
    <div class="logo-icon">T</div>
    <div><div class="logo-name">tryak</div><div class="logo-sub">Gateway</div></div>
  </div>
  <div class="nav-scroll">
    <div class="nav-label">منو</div>
    <div class="nav-item active" onclick="showPage('overview')"><i class="ti ti-layout-dashboard"></i>داشبورد</div>
    <div class="nav-item" onclick="showPage('links')"><i class="ti ti-link-plus"></i>لینک‌ها <span id="links-count-badge" style="margin-right:auto;background:rgba(99,102,241,.16);color:#a5b4fc;font-size:10px;padding:2px 7px;border-radius:20px;font-weight:600">0</span></div>
    <div class="nav-item" onclick="showPage('connections')"><i class="ti ti-plug-connected"></i>اتصالات</div>
    <div class="nav-item" onclick="showPage('security')"><i class="ti ti-shield-lock"></i>امنیت</div>
    <div class="nav-item" onclick="showPage('errors')"><i class="ti ti-alert-triangle"></i>خطاها</div>
  </div>
  <div class="sidebar-footer">
    <button class="logout-btn" onclick="doLogout()"><i class="ti ti-logout"></i>خروج</button>
  </div>
</aside>

<!-- MAIN -->
<main class="main">

  <!-- ═══════ OVERVIEW ═══════ -->
  <div class="page active" id="page-overview">
    <div class="topbar">
      <div>
        <div class="topbar-title"><i class="ti ti-layout-dashboard"></i>داشبورد</div>
        <div class="topbar-sub" id="last-update">در حال بارگذاری...</div>
      </div>
      <div class="topbar-right">
        <span class="badge badge-green"><span class="dot dot-green pulse"></span>سرور فعال</span>
        <span class="badge badge-blue" id="uptime-badge">—</span>
        <button class="btn btn-outline" onclick="loadStats()"><i class="ti ti-refresh"></i>بروزرسانی</button>
      </div>
    </div>

    <!-- Metrics -->
    <div class="metrics">
      <div class="metric">
        <div class="metric-label"><i class="ti ti-plug-connected"></i>اتصالات فعال</div>
        <div class="metric-val loading" id="m-conns"><span class="skeleton"></span></div>
        <div class="metric-sub" id="m-conns-sub">در حال بارگذاری</div>
      </div>
      <div class="metric">
        <div class="metric-label"><i class="ti ti-database"></i>مصرف کل</div>
        <div class="metric-val loading" id="m-traffic"><span class="skeleton"></span></div>
        <div class="metric-sub">کل ترافیک رله‌شده</div>
      </div>
      <div class="metric">
        <div class="metric-label"><i class="ti ti-cpu"></i>CPU</div>
        <div class="metric-val loading" id="m-cpu"><span class="skeleton"></span></div>
        <div class="metric-sub">درصد مصرف پردازنده</div>
        <div class="gauge-wrap"><div class="gauge-fill gauge-cpu" id="g-cpu" style="width:0%"></div></div>
      </div>
      <div class="metric">
        <div class="metric-label"><i class="ti ti-brain"></i>RAM</div>
        <div class="metric-val loading" id="m-ram"><span class="skeleton"></span></div>
        <div class="metric-sub">درصد مصرف حافظه</div>
        <div class="gauge-wrap"><div class="gauge-fill gauge-ram" id="g-ram" style="width:0%"></div></div>
      </div>
    </div>

    <!-- Quick link to links page -->
    <div class="vless-box" style="display:flex;align-items:center;justify-content:space-between;gap:16px;padding:16px 22px;margin-bottom:20px">
      <div style="display:flex;align-items:center;gap:12px">
        <div style="width:42px;height:42px;border-radius:12px;background:linear-gradient(135deg,rgba(99,102,241,.3),rgba(56,189,248,.15));display:flex;align-items:center;justify-content:center;font-size:20px;color:#a5b4fc"><i class="ti ti-link-plus"></i></div>
        <div>
          <div style="font-size:13px;font-weight:700;color:var(--text-1)">مدیریت لینک‌ها</div>
          <div style="font-size:11px;color:var(--text-2);margin-top:2px">ساخت · مشاهده · مدیریت لینک‌های اختصاصی</div>
        </div>
      </div>
      <button class="btn btn-primary" onclick="showPage('links')"><i class="ti ti-arrow-left"></i>رفتن به لینک‌ها</button>
    </div>

    <div class="grid2">
      <div class="card">
        <div class="card-title"><i class="ti ti-activity"></i>وضعیت سیستم</div>
        <div id="sys-rows"><div style="color:var(--text-2);font-size:12px">در حال بارگذاری...</div></div>
      </div>
      <div class="card">
        <div class="card-title"><i class="ti ti-users"></i>لینک‌های فعال</div>
        <div id="links-summary-list" style="font-size:12px;color:var(--text-2)">در حال بارگذاری...</div>
      </div>
    </div>

    <div class="card chart-card">
      <div class="chart-header">
        <div>
          <div class="card-title" style="margin-bottom:2px"><i class="ti ti-chart-area-line"></i>ترافیک ساعتی</div>
          <div style="font-size:11px;color:var(--text-3)">مجموع داده‌های رله‌شده بر حسب مگابایت</div>
        </div>
        <div id="chart-peak-badge" class="badge badge-blue" style="font-size:10.5px">اوج: —</div>
      </div>
      <div class="chart-wrap"><canvas id="trafficChart"></canvas></div>
      <div class="chart-x-labels" id="chart-x-labels"></div>
    </div>

    <div class="dash-footer">
      <span class="footer-text">tryak Gateway · 2025</span>
    </div>
  </div>

  <!-- ═══════ LINKS ═══════ -->
  <div class="page" id="page-links">
    <div class="topbar">
      <div>
        <div class="topbar-title"><i class="ti ti-link-plus"></i>مدیریت لینک‌ها</div>
        <div class="topbar-sub">ساخت لینک با محدودیت ترافیک اختصاصی</div>
      </div>
      <div class="topbar-right">
        <span class="badge badge-blue" id="links-page-count">۰ لینک</span>
      </div>
    </div>

    <!-- لینک پیش‌فرض -->
    <div class="card" id="default-link-card" style="margin-bottom:16px">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">
        <div style="display:flex;align-items:center;gap:10px">
          <div style="width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,rgba(99,102,241,.25),rgba(56,189,248,.1));display:flex;align-items:center;justify-content:center;color:#a5b4fc;font-size:18px"><i class="ti ti-star"></i></div>
          <div>
            <div style="font-size:13px;font-weight:700;color:var(--text-1)">لینک پیش‌فرض</div>
            <div style="font-size:10.5px;color:var(--text-2);margin-top:2px">بدون محدودیت · TLS 443</div>
          </div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="btn btn-primary btn-sm" onclick="copyHidden('vless-default-hidden')"><i class="ti ti-copy"></i>کپی VLESS</button>
        </div>
      </div>
      <span id="vless-default-hidden" style="display:none"></span>
    </div>

    <div class="card" style="margin-bottom:16px">
      <div class="card-title"><i class="ti ti-plus"></i>ساخت لینک جدید</div>
      <div class="form-row">
        <div class="form-group" style="flex:1;min-width:160px">
          <label class="form-label">عنوان لینک</label>
          <input class="form-input" id="new-link-label" placeholder="مثلاً: برای علی" style="width:100%">
        </div>
        <div class="form-group">
          <label class="form-label">سهمیه</label>
          <input class="form-input" id="new-link-value" type="number" min="0" step="0.1" placeholder="0=بی‌نهایت" style="width:120px">
        </div>
        <div class="form-group">
          <label class="form-label">واحد</label>
          <select class="form-select" id="new-link-unit"><option>GB</option><option>MB</option></select>
        </div>
        <div class="form-group">
          <label class="form-label">انقضا (روز)</label>
          <input class="form-input" id="new-link-expire" type="number" min="0" placeholder="0=همیشگی" style="width:110px">
        </div>
        <div class="form-group">
          <label class="form-label">حداکثر دستگاه</label>
          <input class="form-input" id="new-link-devices" type="number" min="0" placeholder="0=نامحدود" style="width:120px">
        </div>
        <div class="form-group" style="justify-content:flex-end">
          <button class="btn btn-primary" onclick="createLink()"><i class="ti ti-plus"></i>ساخت</button>
        </div>
      </div>
    </div>

    <!-- Filter tabs -->
    <div class="filter-tabs">
      <button class="btn filter-tab active" data-filter="all" onclick="setLinksFilter('all')">همه</button>
      <button class="btn filter-tab" data-filter="active" onclick="setLinksFilter('active')">فعال</button>
      <button class="btn filter-tab" data-filter="paused" onclick="setLinksFilter('paused')">غیرفعال</button>
      <button class="btn filter-tab" data-filter="expired" onclick="setLinksFilter('expired')">منقضی</button>
    </div>

    <div class="card" style="overflow-x:auto">
      <table class="links-table">
        <thead>
          <tr>
            <th>عنوان</th>
            <th>UUID</th>
            <th>مصرف</th>
            <th>انقضا</th>
            <th>وضعیت</th>
            <th>عملیات</th>
          </tr>
        </thead>
        <tbody id="links-tbody"></tbody>
      </table>
      <div id="links-empty" style="display:none" class="empty-state">
        <i class="ti ti-link-off"></i>
        <div id="links-empty-text">هنوز لینکی ساخته نشده.</div>
      </div>
    </div>
  </div>

  <!-- ═══════ CONNECTIONS ═══════ -->
  <div class="page" id="page-connections">
    <div class="topbar">
      <div>
        <div class="topbar-title"><i class="ti ti-plug-connected"></i>اتصالات فعال</div>
        <div class="topbar-sub">لیست اتصالات WebSocket باز در همین لحظه</div>
      </div>
      <div class="topbar-right">
        <span class="badge badge-green" id="conns-live-badge"><span class="dot dot-green pulse"></span> ۰ اتصال زنده</span>
        <button class="btn btn-outline" onclick="loadConnections()"><i class="ti ti-refresh"></i>بروزرسانی</button>
      </div>
    </div>
    <div class="card">
      <div class="card-title"><i class="ti ti-list"></i>اتصالات بر اساس لینک</div>
      <div id="conns-links-list"></div>
      <div class="empty-state" id="conns-empty" style="display:none">
        <i class="ti ti-plug-off"></i>
        هنوز هیچ لینکی ساخته نشده است.
      </div>
    </div>
  </div>

  <!-- ═══════ SECURITY ═══════ -->
  <div class="page" id="page-security">
    <div class="topbar">
      <div class="topbar-title"><i class="ti ti-shield-lock"></i>امنیت</div>
    </div>
    <div class="card" style="margin-bottom:16px">
      <div class="card-title"><i class="ti ti-ban"></i>بلاک کردن IP</div>
      <div class="form-row">
        <input class="form-input" id="new-block-ip" placeholder="آدرس IP" style="min-width:200px">
        <button class="btn btn-danger" onclick="blockIPManual()"><i class="ti ti-ban"></i>بلاک</button>
      </div>
    </div>
    <div class="card">
      <div class="card-title"><i class="ti ti-list"></i>IP‌های بلاک‌شده</div>
      <div id="blocked-ips-list"></div>
      <div id="blocked-empty" class="empty-state" style="display:none"><i class="ti ti-shield-check"></i>هیچ IP بلاک‌شده‌ای وجود ندارد.</div>
    </div>
  </div>

  <!-- ═══════ ERRORS ═══════ -->
  <div class="page" id="page-errors">
    <div class="topbar">
      <div class="topbar-title"><i class="ti ti-alert-triangle"></i>خطاها</div>
    </div>
    <div class="card">
      <div class="card-title"><i class="ti ti-list"></i>آخرین خطاها <span id="errors-count-badge" class="badge badge-red ml-auto">۰ خطا</span></div>
      <div id="errors-list-full"></div>
    </div>
  </div>

</main>

<!-- EDIT MODAL -->
<div class="modal-overlay" id="edit-modal">
  <div class="modal">
    <div class="modal-title"><i class="ti ti-edit"></i>ویرایش لینک</div>
    <input type="hidden" id="edit-uuid">
    <div class="form-group">
      <label class="form-label">عنوان</label>
      <input class="form-input" id="edit-label" style="width:100%">
    </div>
    <div class="form-row">
      <div class="form-group">
        <label class="form-label">سهمیه</label>
        <input class="form-input" id="edit-limit-value" type="number" min="0" style="width:110px">
      </div>
      <div class="form-group">
        <label class="form-label">واحد</label>
        <select class="form-select" id="edit-limit-unit"><option>GB</option><option>MB</option></select>
      </div>
      <div class="form-group">
        <label class="form-label">انقضا (روز)</label>
        <input class="form-input" id="edit-expire" type="number" min="0" style="width:110px">
      </div>
      <div class="form-group">
        <label class="form-label">حداکثر دستگاه</label>
        <input class="form-input" id="edit-devices" type="number" min="0" style="width:120px">
      </div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-outline" onclick="closeEditModal()">لغو</button>
      <button class="btn btn-primary" onclick="saveEdit()"><i class="ti ti-check"></i>ذخیره</button>
    </div>
  </div>
</div>

<!-- QR MODAL -->
<div class="modal-overlay" id="qr-modal">
  <div class="modal" style="max-width:320px;text-align:center">
    <div class="modal-title" style="justify-content:center"><i class="ti ti-qrcode"></i>اسکن کنید</div>
    <div id="qr-box" style="background:#fff;padding:14px;border-radius:12px;display:inline-flex;align-items:center;justify-content:center;min-height:220px"></div>
    <div class="modal-footer" style="justify-content:center">
      <button class="btn btn-outline" onclick="closeQR()">بستن</button>
    </div>
  </div>
</div>

<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.js"></script>
<script>
// ── Nav ──
function showPage(name){
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n=>n.classList.remove('active'));
  const pg=document.getElementById('page-'+name);
  if(pg) pg.classList.add('active');
  const ni=document.querySelector(`.nav-item[onclick="showPage('${name}')"]`);
  if(ni) ni.classList.add('active');
  closeSidebar();
  if(name==='overview') loadStats();
  if(name==='links') loadLinks();
  if(name==='connections') loadConnections();
  if(name==='security') loadBlockedIPs();
  if(name==='errors') loadErrorsFull();
  window.scrollTo({top:0,behavior:'smooth'});
}
function openSidebar(){document.getElementById('sidebar').classList.add('open');document.getElementById('overlay').classList.add('show')}
function closeSidebar(){document.getElementById('sidebar').classList.remove('open');document.getElementById('overlay').classList.remove('show')}

// ── Toast ──
function toast(msg,err=false){
  const t=document.getElementById('toast');
  t.innerHTML=(err?'<i class="ti ti-alert-circle"></i>':'<i class="ti ti-check"></i>')+msg;
  t.className='toast show'+(err?' err':'');
  setTimeout(()=>t.classList.remove('show'),2800);
}

// ── Helpers ──
function fmtBytes(b){
  if(b>=1073741824) return (b/1073741824).toFixed(1)+' GB';
  if(b>=1048576) return (b/1048576).toFixed(1)+' MB';
  if(b>=1024) return (b/1024).toFixed(1)+' KB';
  return b+' B';
}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function toFa(n){return String(n).replace(/\d/g,d=>'۰۱۲۳۴۵۶۷۸۹'[d])}

async function doLogout(){
  await fetch('/api/logout',{method:'POST'});
  location.href='/login';
}

// ── Auth fetch ──
async function authFetch(url,opts){
  const r=await fetch(url,opts);
  if(r.status===401){location.href='/login';throw new Error('unauthorized')}
  return r;
}

// ── Stats ──
let trafficChart=null;
async function loadStats(){
  try{
    const r=await authFetch('/stats');
    const d=await r.json();

    ['m-conns','m-traffic','m-cpu','m-ram'].forEach(id=>{
      const el=document.getElementById(id);
      if(el) el.classList.remove('loading');
    });

    document.getElementById('m-conns').textContent=d.active_connections||0;
    document.getElementById('links-count-badge').textContent=d.links_count||0;

    // مصرف کل
    const tb=d.total_bytes||0;
    document.getElementById('m-traffic').innerHTML=
      (tb>=1073741824?`${(tb/1073741824).toFixed(1)}<span class="metric-unit">GB</span>`:
       tb>=1048576?`${(tb/1048576).toFixed(1)}<span class="metric-unit">MB</span>`:
       `${(tb/1024).toFixed(1)}<span class="metric-unit">KB</span>`);

    // CPU
    const cpu=d.cpu_percent||0;
    document.getElementById('m-cpu').innerHTML=`${cpu}<span class="metric-unit">%</span>`;
    document.getElementById('g-cpu').style.width=Math.min(cpu,100)+'%';

    // RAM
    const ram=d.memory_percent||0;
    document.getElementById('m-ram').innerHTML=`${ram}<span class="metric-unit">%</span>`;
    document.getElementById('g-ram').style.width=Math.min(ram,100)+'%';

    document.getElementById('uptime-badge').textContent=`${d.platform||'—'} · ${d.uptime||'—'}`;
    document.getElementById('last-update').textContent='آخرین بروزرسانی: '+new Date().toLocaleTimeString('fa-IR');

    // sys rows
    document.getElementById('sys-rows').innerHTML=`
      <div class="status-row"><span class="status-key"><i class="ti ti-plug-connected"></i>اتصالات فعال</span><span class="status-val">${d.active_connections||0}</span></div>
      <div class="status-row"><span class="status-key"><i class="ti ti-send"></i>کل درخواست‌ها</span><span class="status-val">${d.total_requests||0}</span></div>
      <div class="status-row"><span class="status-key"><i class="ti ti-alert-circle"></i>خطاها</span><span class="status-val" style="color:var(--red-text)">${d.total_errors||0}</span></div>
      <div class="status-row"><span class="status-key"><i class="ti ti-clock"></i>آپتایم</span><span class="status-val">${d.uptime||'—'}</span></div>
      <div class="status-row"><span class="status-key"><i class="ti ti-cloud"></i>پلتفرم</span><span class="status-val" style="display:flex;align-items:center;gap:5px">${d.platform==='HuggingFace'?'🤗':''} ${d.platform||'—'}</span></div>
      <div class="status-row"><span class="status-key"><i class="ti ti-link"></i>تعداد لینک‌ها</span><span class="status-val">${d.links_count||0}</span></div>
    `;
    document.getElementById('errors-count-badge').textContent=`${d.total_errors||0} خطا`;
    if(d.recent_errors) renderErrors(d.recent_errors);

    if(d.hourly){
      const labels=Object.keys(d.hourly).sort().slice(-24);
      const vals=labels.map(k=>+(d.hourly[k]/(1024*1024)).toFixed(2));
      const peak=Math.max(...vals,0.01);
      const peakLabel=vals.indexOf(peak);
      document.getElementById('chart-peak-badge').textContent=`اوج: ${peak.toFixed(1)} MB`;

      // x labels (show every 4th)
      const xEl=document.getElementById('chart-x-labels');
      if(xEl){
        const step=Math.ceil(labels.length/6);
        xEl.innerHTML=labels.map((l,i)=>i%step===0?`<span>${l}</span>`:'<span></span>').join('');
      }

      if(!trafficChart){
        const ctx=document.getElementById('trafficChart').getContext('2d');
        const grad=ctx.createLinearGradient(0,0,0,200);
        grad.addColorStop(0,'rgba(99,102,241,0.45)');
        grad.addColorStop(0.6,'rgba(99,102,241,0.12)');
        grad.addColorStop(1,'rgba(99,102,241,0.0)');
        trafficChart=new Chart(ctx,{
          type:'line',
          data:{
            labels,
            datasets:[{
              label:'MB',
              data:vals,
              backgroundColor:grad,
              borderColor:'rgba(99,102,241,1)',
              borderWidth:2,
              fill:true,
              tension:0.42,
              pointRadius:(ctx)=>ctx.raw===peak?6:0,
              pointHoverRadius:6,
              pointBackgroundColor:'#6366f1',
              pointBorderColor:'#fff',
              pointBorderWidth:2,
            }]
          },
          options:{
            responsive:true,
            maintainAspectRatio:false,
            interaction:{mode:'index',intersect:false},
            plugins:{
              legend:{display:false},
              tooltip:{
                backgroundColor:'rgba(10,14,23,0.92)',
                borderColor:'rgba(99,102,241,0.4)',
                borderWidth:1,
                titleColor:'#a5b4fc',
                bodyColor:'#eef2ff',
                padding:10,
                cornerRadius:10,
                callbacks:{label:c=>`  ${c.raw} MB`}
              }
            },
            scales:{
              x:{display:false},
              y:{
                ticks:{color:'#5a6b8c',font:{size:9},maxTicksLimit:5,callback:v=>`${v}M`},
                grid:{color:'rgba(255,255,255,0.04)',drawBorder:false},
                border:{display:false}
              }
            }
          }
        });
      } else {
        trafficChart.data.labels=labels;
        trafficChart.data.datasets[0].data=vals;
        trafficChart.update('active');
      }
    }
  }catch(e){console.error(e)}
}

// ── Errors ──
function renderErrors(errors){
  const el=document.getElementById('errors-list-full');
  if(!el) return;
  if(!errors.length){el.innerHTML='<div style="color:var(--green-text);padding:10px 0;display:flex;align-items:center;gap:6px"><i class="ti ti-circle-check"></i>هیچ خطایی ثبت نشده</div>';return;}
  el.innerHTML=errors.slice().reverse().map(e=>`
    <div class="err-row">
      <div class="err-time"><i class="ti ti-clock" style="font-size:11px"></i> ${new Date(e.time).toLocaleString('fa-IR')}</div>
      <div class="err-msg">${escapeHtml(e.error)}${e.url?' — '+escapeHtml(e.url):''}</div>
    </div>`).join('');
}
async function loadErrorsFull(){
  try{
    const r=await authFetch('/stats');
    const d=await r.json();
    renderErrors(d.recent_errors||[]);
  }catch(e){}
}

// ── Links ──
let currentLinks=[];
let linksFilter='all';

function setLinksFilter(f){
  linksFilter=f;
  document.querySelectorAll('.filter-tab').forEach(b=>b.classList.toggle('active',b.dataset.filter===f));
  renderLinksTable();
}
function expiryCell(l){
  if(!l.expires_at) return '<span class="expiry-forever"><i class="ti ti-infinity"></i> همیشگی</span>';
  if(l.is_expired) return '<span class="expiry-danger"><i class="ti ti-calendar-x"></i> منقضی</span>';
  const days=Math.ceil(l.days_left);
  const cls=days<=3?'expiry-danger':days<=7?'expiry-warn':'expiry-ok';
  return `<span class="${cls}"><i class="ti ti-calendar-time"></i> ${toFa(days)} روز</span>`;
}
function statusCell(l){
  if(l.is_expired) return '<span class="pill pill-red"><span class="pill-dot"></span>منقضی</span>';
  if(!l.active) return '<span class="pill pill-amber"><span class="pill-dot"></span>غیرفعال</span>';
  if(l.quota_exceeded) return '<span class="pill pill-red"><span class="pill-dot"></span>اتمام سهمیه</span>';
  return '<span class="pill pill-green"><span class="pill-dot"></span>فعال</span>';
}
function renderLinksTable(){
  const tbody=document.getElementById('links-tbody');
  const empty=document.getElementById('links-empty');
  let filtered=currentLinks;
  if(linksFilter==='active') filtered=currentLinks.filter(l=>l.active&&!l.is_expired);
  else if(linksFilter==='paused') filtered=currentLinks.filter(l=>!l.active);
  else if(linksFilter==='expired') filtered=currentLinks.filter(l=>l.is_expired);
  if(!filtered.length){
    tbody.innerHTML='';empty.style.display='block';
    document.getElementById('links-empty-text').textContent=currentLinks.length?'هیچ لینکی با این فیلتر مطابقت ندارد.':'هنوز هیچ لینکی ساخته نشده.';
    return;
  }
  empty.style.display='none';
  tbody.innerHTML=filtered.map(l=>{
    const limitTxt=l.limit_bytes===0?'بی‌نهایت':fmtBytes(l.limit_bytes);
    const pct=l.limit_bytes===0?0:Math.min(100,(l.used_bytes/l.limit_bytes)*100);
    const barColor=pct>90?'#f56565':pct>70?'#f0b14a':'#6366f1';
    return `<tr>
      <td><b>${escapeHtml(l.label)}</b><div style="font-size:10px;color:var(--text-2);margin-top:1px">${new Date(l.created_at).toLocaleDateString('fa-IR')}</div></td>
      <td><span class="link-uuid">${l.uuid.slice(0,8)}…</span></td>
      <td>
        <div class="usage-bar"><div class="usage-bar-fill" style="width:${pct}%;background:${barColor}"></div></div>
        <div class="usage-text">${fmtBytes(l.used_bytes)} / ${limitTxt}</div>
      </td>
      <td style="font-size:11.5px">${expiryCell(l)}</td>
      <td>${statusCell(l)} <button class="toggle ${l.active?'on':''}" onclick="toggleLink('${l.uuid}',${!l.active})" style="margin-right:6px" title="فعال/غیرفعال"></button></td>
      <td>
        <button class="btn btn-sm btn-light-outline" onclick="openEditModal('${l.uuid}')" title="ویرایش"><i class="ti ti-edit"></i></button>
        <button class="btn btn-sm btn-light-outline" onclick="copyVless('${l.vless_link.replace(/'/g,"\\'")}')"><i class="ti ti-copy"></i> VLESS</button>
        <button class="btn btn-sm btn-light-outline" onclick="qrForText('${l.vless_link.replace(/'/g,"\\'")}')"><i class="ti ti-qrcode"></i></button>
        <button class="btn btn-sm btn-light-outline" onclick="window.open('/sub/${l.uuid}','_blank')" title="صفحه کاربر"><i class="ti ti-user-circle"></i></button>
        <button class="btn btn-sm btn-light-outline" onclick="resetUsage('${l.uuid}')" title="ریست مصرف"><i class="ti ti-rotate"></i></button>
        <button class="btn btn-sm btn-danger" onclick="deleteLink('${l.uuid}')"><i class="ti ti-trash"></i></button>
      </td>
    </tr>`;
  }).join('');
}
async function loadLinks(){
  try{
    const r=await authFetch('/api/links');
    const d=await r.json();
    currentLinks=d.links||[];
    document.getElementById('links-count-badge').textContent=currentLinks.length;
    document.getElementById('links-page-count').textContent=`${toFa(currentLinks.length)} لینک`;
    renderLinksTable();

    // لینک پیش‌فرض
    const defLink=currentLinks.find(l=>l.label==='لینک پیش‌فرض')||currentLinks[currentLinks.length-1];
    if(defLink){
      const vh=document.getElementById('vless-default-hidden');
      if(vh) vh.textContent=defLink.vless_link||'';
    }

    // overview summary
    const sumEl=document.getElementById('links-summary-list');
    if(sumEl){
      if(!currentLinks.length){sumEl.innerHTML='هنوز لینکی ساخته نشده.';}
      else sumEl.innerHTML=currentLinks.slice(0,6).map(l=>{
        const limitTxt=l.limit_bytes===0?'بی‌نهایت':fmtBytes(l.limit_bytes);
        return `<div class="status-row">
          <span class="status-key"><i class="ti ${l.active?'ti-circle-check':'ti-circle-x'}" style="color:${l.active?'var(--green-dot)':'var(--red-dot)'}"></i>${escapeHtml(l.label)}</span>
          <span class="status-val">${fmtBytes(l.used_bytes)} / ${limitTxt}</span>
        </div>`;
      }).join('');
    }
  }catch(e){console.error(e)}
}
async function createLink(){
  const label=document.getElementById('new-link-label').value.trim()||'لینک جدید';
  const value=document.getElementById('new-link-value').value;
  const unit=document.getElementById('new-link-unit').value;
  const expireDays=document.getElementById('new-link-expire').value;
  const devices=document.getElementById('new-link-devices').value;
  try{
    const r=await authFetch('/api/links',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({label,limit_value:value||0,limit_unit:unit,expire_days:expireDays||0,max_devices:devices||0})});
    if(!r.ok) throw new Error();
    ['new-link-label','new-link-value','new-link-expire','new-link-devices'].forEach(id=>document.getElementById(id).value='');
    toast('✓ لینک جدید ساخته شد');
    loadLinks();
  }catch(e){toast('✗ خطا در ساخت لینک',true)}
}
async function toggleLink(uuid,newState){
  try{
    await authFetch(`/api/links/${uuid}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({active:newState})});
    toast(newState?'✓ لینک فعال شد':'✓ لینک غیرفعال شد');
    loadLinks();
  }catch(e){toast('✗ خطا',true)}
}
async function resetUsage(uuid){
  try{
    await authFetch(`/api/links/${uuid}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({reset_usage:true})});
    toast('✓ مصرف ریست شد');loadLinks();
  }catch(e){toast('✗ خطا',true)}
}
async function deleteLink(uuid){
  if(!confirm('حذف این لینک؟')) return;
  try{
    await authFetch(`/api/links/${uuid}`,{method:'DELETE'});
    toast('✓ حذف شد');loadLinks();
  }catch(e){toast('✗ خطا',true)}
}

// ── Edit Modal ──
function openEditModal(uuid){
  const l=currentLinks.find(x=>x.uuid===uuid);
  if(!l) return;
  document.getElementById('edit-uuid').value=uuid;
  document.getElementById('edit-label').value=l.label;
  document.getElementById('edit-limit-value').value=l.limit_bytes>0?(l.limit_bytes>=1073741824?+(l.limit_bytes/1073741824).toFixed(2):+(l.limit_bytes/1048576).toFixed(2)):0;
  document.getElementById('edit-limit-unit').value=l.limit_bytes>=1073741824?'GB':'MB';
  document.getElementById('edit-expire').value='';
  document.getElementById('edit-devices').value=l.max_devices||0;
  document.getElementById('edit-modal').classList.add('show');
}
function closeEditModal(){document.getElementById('edit-modal').classList.remove('show')}
async function saveEdit(){
  const uuid=document.getElementById('edit-uuid').value;
  const label=document.getElementById('edit-label').value.trim();
  const limitValue=parseFloat(document.getElementById('edit-limit-value').value)||0;
  const limitUnit=document.getElementById('edit-limit-unit').value;
  const expireDays=parseFloat(document.getElementById('edit-expire').value)||0;
  const maxDevices=parseInt(document.getElementById('edit-devices').value)||0;
  try{
    await authFetch(`/api/links/${uuid}`,{method:'PATCH',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({label,limit_value:limitValue,limit_unit:limitUnit,expire_days:expireDays||undefined,max_devices:maxDevices})});
    toast('✓ تغییرات ذخیره شد');
    closeEditModal();loadLinks();
  }catch(e){toast('✗ خطا',true)}
}

// ── VLESS / QR ──
function copyHidden(elId){
  const text=document.getElementById(elId)?.textContent?.trim();
  if(!text){ toast('لینک هنوز آماده نیست', true); return; }
  navigator.clipboard.writeText(text).then(()=>toast('✓ لینک کپی شد')).catch(()=>toast('✗ خطا',true));
}
function copyVless(link){
  navigator.clipboard.writeText(link).then(()=>toast('✓ لینک کپی شد')).catch(()=>toast('✗ خطا در کپی',true));
}
function copyText(id){
  const t=document.getElementById(id).textContent.trim();
  navigator.clipboard.writeText(t).then(()=>toast('✓ کپی شد')).catch(()=>toast('✗ خطا',true));
}
function qrFor(id){
  const t=document.getElementById(id).textContent.trim();
  qrForText(t);
}
function qrForText(t){
  document.getElementById('qr-box').innerHTML=`<img src="https://api.qrserver.com/v1/create-qr-code/?size=260x260&data=${encodeURIComponent(t)}" style="border-radius:8px">`;
  document.getElementById('qr-modal').classList.add('show');
}
function closeQR(){document.getElementById('qr-modal').classList.remove('show')}

// ── Connections ──
async function loadConnections(){
  try{
    const r=await authFetch('/api/links');
    const d=await r.json();
    renderConnsLinksList(d.links||[]);

    const r2=await authFetch('/stats');
    const s=await r2.json();
    document.getElementById('conns-live-badge').innerHTML=`<span class="dot dot-green pulse"></span> ${toFa(s.active_connections||0)} اتصال زنده`;
  }catch(e){ console.error(e); }
}

function renderConnsLinksList(links){
  const list=document.getElementById('conns-links-list');
  const empty=document.getElementById('conns-empty');
  if(!links.length){
    list.innerHTML='';
    empty.style.display='block';
    return;
  }
  empty.style.display='none';
  list.innerHTML=links.map(l=>{
    const activeBadge = l.active_devices>0
      ? `<span class="badge badge-green"><span class="dot dot-green pulse"></span> ${toFa(l.active_devices)} آنلاین</span>`
      : `<span class="badge badge-gray"><span class="dot dot-gray"></span> آفلاین</span>`;
    return `
    <div class="conn-link-item">
      <div class="conn-link-header" onclick="toggleConnLink('${l.uuid}')">
        <div class="conn-link-info">
          <b>${escapeHtml(l.label)}</b>
          ${activeBadge}
        </div>
        <i class="ti ti-chevron-down conn-chevron" id="chevron-${l.uuid}"></i>
      </div>
      <div class="conn-link-body" id="body-${l.uuid}">
        <div style="padding:14px;color:var(--text-2);font-size:12px">در حال بارگذاری...</div>
      </div>
    </div>`;
  }).join('');
}

async function toggleConnLink(uuid){
  const body=document.getElementById(`body-${uuid}`);
  const chevron=document.getElementById(`chevron-${uuid}`);
  if(!body || !chevron) return;
  const isOpen = body.classList.contains('open');
  if(isOpen){
    body.classList.remove('open');
    chevron.classList.remove('open');
    return;
  }
  body.classList.add('open');
  chevron.classList.add('open');
  try{
    const r=await authFetch(`/api/links/${uuid}/clients`);
    const d=await r.json();
    renderConnClients(uuid, d.clients||[]);
  }catch(e){
    body.innerHTML='<div style="padding:14px;color:var(--red-text);font-size:12px">خطا در بارگذاری اطلاعات</div>';
  }
}

function renderConnClients(uuid, clients){
  const body=document.getElementById(`body-${uuid}`);
  if(!body) return;
  if(!clients.length){
    body.innerHTML='<div style="padding:14px;color:var(--text-2);font-size:12px">هنوز هیچ کاربری از این لینک استفاده نکرده است.</div>';
    return;
  }
  body.innerHTML=`<div style="overflow-x:auto"><table class="links-table">
    <thead><tr><th>کشور / IP</th><th>وضعیت</th><th>ترافیک کل</th><th>اتصالات</th><th>آخرین اتصال</th></tr></thead>
    <tbody>${clients.map(c=>{
      const country = c.country_code ? `${c.flag} ${c.country}` : '🌐 نامشخص';
      const status = c.online
        ? '<span class="badge badge-green"><span class="dot dot-green pulse"></span> آنلاین</span>'
        : '<span class="badge badge-gray"><span class="dot dot-gray"></span> آفلاین</span>';
      const lastSeen = c.last_seen ? new Date(c.last_seen).toLocaleString('fa-IR') : '—';
      return `<tr>
        <td><div>${country}</div><div style="font-size:10.5px;color:var(--text-2);margin-top:2px;direction:ltr;text-align:right">${c.ip}</div></td>
        <td>${status}</td>
        <td>${fmtBytes(c.total_bytes||0)}</td>
        <td>${toFa(c.sessions||0)}</td>
        <td style="font-size:11px;white-space:nowrap">${lastSeen}</td>
      </tr>`;
    }).join('')}</tbody>
  </table></div>`;
}

// ── Blocked IPs ──
async function loadBlockedIPs(){
  try{
    const r=await authFetch('/api/blocked');
    const d=await r.json();
    const el=document.getElementById('blocked-ips-list');
    const empty=document.getElementById('blocked-empty');
    if(!d.blocked_ips||!d.blocked_ips.length){
      el.innerHTML='';if(empty) empty.style.display='block';return;
    }
    if(empty) empty.style.display='none';
    el.innerHTML=d.blocked_ips.map(ip=>`
      <div class="status-row">
        <span class="status-key" style="font-family:monospace">${escapeHtml(ip)}</span>
        <button class="btn btn-sm btn-danger" onclick="unblockIPManual('${ip}')"><i class="ti ti-x"></i>آنبلاک</button>
      </div>`).join('');
  }catch(e){console.error(e)}
}
async function blockIPManual(){
  const ip=document.getElementById('new-block-ip').value.trim();
  if(!ip) return;
  try{
    await authFetch('/api/blocked',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})});
    document.getElementById('new-block-ip').value='';
    toast('✓ IP بلاک شد');loadBlockedIPs();
  }catch(e){toast('✗ خطا',true)}
}
async function unblockIPManual(ip){
  try{
    await authFetch(`/api/blocked/${encodeURIComponent(ip)}`,{method:'DELETE'});
    toast('✓ آنبلاک شد');loadBlockedIPs();
  }catch(e){toast('✗ خطا',true)}
}

// ── Init ──
(async()=>{
  loadStats();
  loadLinks();
  setInterval(loadStats, 30000);
})();
</script>
</body>
</html>"""


@app.get("/sub/{uid}/config")
async def sub_config(uid: str, request: Request):
    """لینک ساب‌اسکریپشن برای کلاینت‌ها (base64) — بدون نیاز به لاگین"""
    await ensure_default_link()
    async with LINKS_LOCK:
        link = LINKS.get(uid)
        link = dict(link) if link else None

    if not link:
        return PlainTextResponse("link not found", status_code=404)

    if not link.get("active") or is_link_expired(link):
        return PlainTextResponse("link expired or disabled", status_code=403)

    host = get_host()
    label = link.get("label", "tryak")
    vless = generate_vless_link(uid, host, remark=f"tryak-{label}")
    sub_url = f"https://{host}/sub/{uid}/config"

    encoded = base64.b64encode(vless.encode()).decode()
    return PlainTextResponse(
        encoded,
        headers={
            "Content-Type": "text/plain; charset=utf-8",
            "Profile-Title": label,
            "Subscription-Userinfo": (
                f"upload={link.get('used_upload', 0)}; download={link.get('used_download', 0)}; "
                f"total={link.get('limit_bytes', 0)}; "
                + (f"expire={int(datetime.fromisoformat(link['expires_at']).timestamp())}" if link.get('expires_at') else "expire=0")
            ),
        }
    )


@app.get("/sub/{uid}")
async def sub_page(uid: str, request: Request):
    """صفحه اطلاعات اشتراک — مرورگر: HTML، کلاینت v2ray: base64"""
    user_agent = request.headers.get("user-agent", "").lower()
    is_client = any(k in user_agent for k in [
        "v2ray", "xray", "clash", "sing-box", "hiddify", "vittoria",
        "shadowrocket", "quantumult", "surge", "stash", "nekoray",
        "matsuri", "v2box", "streisand", "fair", "foxray"
    ])
    if is_client:
        return await sub_config(uid, request)
    await ensure_default_link()
    async with LINKS_LOCK:
        link = LINKS.get(uid)
        link = dict(link) if link else None

    if not link:
        return HTMLResponse("<html><body style='font-family:sans-serif;text-align:center;padding:60px;background:#0a0e17;color:#eef2ff'><h2>❌ لینک یافت نشد</h2></body></html>", status_code=404)

    host = get_host()
    label = link.get("label", "کاربر")
    used_bytes = link.get("used_bytes", 0)
    limit_bytes = link.get("limit_bytes", 0)
    expires_at = link.get("expires_at")
    is_active = link.get("active", True) and not is_link_expired(link)
    vless = generate_vless_link(uid, host, remark=f"tryak-{label}")

    created_at = link.get("created_at", datetime.now().isoformat())
    try:
        days_since = max(1, (datetime.now() - datetime.fromisoformat(created_at)).days)
    except Exception:
        days_since = 1
    daily_avg = used_bytes / days_since if days_since > 0 else 0

    if expires_at:
        try:
            exp_dt = datetime.fromisoformat(expires_at)
            days_left = max(0, (exp_dt - datetime.now()).days)
            hours_left = max(0, int((exp_dt - datetime.now()).total_seconds() / 3600))
            exp_str = exp_dt.strftime("%Y-%m-%d")
            never_expire = False
        except Exception:
            days_left = 0
            hours_left = 0
            exp_str = "نامشخص"
            never_expire = False
    else:
        days_left = 9999
        hours_left = 0
        exp_str = "بدون انقضا"
        never_expire = True

    if limit_bytes > 0:
        pct = min(100, round(used_bytes / limit_bytes * 100))
        limit_str = fmt_bytes(limit_bytes)
    else:
        pct = 0
        limit_str = "نامحدود"

    def fmt_usage(b: int) -> str:
        if b == 0:
            return "0 B"
        if b >= 1024 ** 3:
            return f"{b/1024**3:.2f} GB"
        if b >= 1024 ** 2:
            return f"{b/1024**2:.1f} MB"
        return f"{b/1024:.1f} KB"

    used_str = fmt_usage(used_bytes)
    daily_avg_str = fmt_usage(int(daily_avg))

    if pct >= 90:
        bar_color = "#f56565"
    elif pct >= 70:
        bar_color = "#f0b14a"
    else:
        bar_color = "#3b82f6"

    status_color = "#4ce090" if is_active else "#f56565"
    status_text = "فعال ✓" if is_active else "غیرفعال ✗"
    sub_url = f"https://{host}/sub/{uid}/config"

    sub_html = f"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>tryak · {label}</title>
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@tabler/icons-webfont@3.19.0/dist/tabler-icons.min.css">
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
:root{{
  --accent:#6366f1;--accent2:#4f46e5;--accent-glow:rgba(99,102,241,0.35);
  --bg:#0a0e17;--card:#10172a;--card2:#151d33;
  --border:#1f2940;--text-1:#eef2ff;--text-2:#7b8aab;--text-3:#475370;
  --green:#4ce090;--red:#f56565;--amber:#f0b14a;
}}
body{{
  font-family:'Vazirmatn',sans-serif;
  background:
    radial-gradient(circle at 20% 20%, rgba(59,130,246,0.12), transparent 40%),
    radial-gradient(circle at 80% 80%, rgba(29,78,216,0.12), transparent 45%),
    var(--bg);
  min-height:100vh;display:flex;align-items:center;justify-content:center;
  padding:20px;color:var(--text-1);
}}
.card{{
  background:var(--card);border-radius:24px;padding:0;
  width:100%;max-width:420px;
  box-shadow:0 24px 70px rgba(0,0,0,0.6);
  border:1px solid var(--border);overflow:hidden;
}}
.card-header{{
  background:linear-gradient(135deg, var(--accent2) 0%, #070e22 100%);
  padding:28px 28px 24px;position:relative;overflow:hidden;
}}
.card-header::before{{
  content:'';position:absolute;top:-40px;left:-40px;
  width:200px;height:200px;
  background:radial-gradient(circle, rgba(59,130,246,0.2), transparent 70%);
  pointer-events:none;
}}
.logo-row{{display:flex;align-items:center;gap:14px;margin-bottom:20px}}
.logo-icon{{
  display:flex;align-items:center;justify-content:center;
  font-size:52px;font-weight:900;color:#6366f1;
  font-family:'Vazirmatn',sans-serif;line-height:1;flex-shrink:0;
}}
.logo-text .name{{font-size:18px;font-weight:800;color:#fff}}
.logo-text .sub{{font-size:11px;color:rgba(147,197,253,0.8);margin-top:2px}}
.user-section{{display:flex;align-items:center;gap:12px}}
.avatar{{
  width:44px;height:44px;border-radius:50%;
  background:rgba(59,130,246,0.18);border:2px solid rgba(59,130,246,0.3);
  display:flex;align-items:center;justify-content:center;font-size:20px;flex-shrink:0;
}}
.user-name{{font-size:17px;font-weight:700;color:#fff}}
.user-id{{font-size:10px;color:rgba(147,197,253,0.6);font-family:ui-monospace,monospace;margin-top:3px;word-break:break-all}}
.status-pill{{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 12px;border-radius:20px;font-size:11px;font-weight:600;
  background:rgba(76,224,144,0.1);border:1px solid rgba(76,224,144,0.2);
  color:var(--green);margin-top:10px;
}}
.status-pill.inactive{{background:rgba(245,101,101,0.1);border-color:rgba(245,101,101,0.2);color:var(--red)}}
.status-dot{{width:6px;height:6px;border-radius:50%;background:currentColor;animation:pulse 2s infinite}}
@keyframes pulse{{0%,100%{{opacity:1}}50%{{opacity:.35}}}}
.card-body{{padding:24px 28px 28px}}
.stats-grid{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:22px}}
.stat-box{{background:var(--card2);border-radius:14px;border:1px solid var(--border);padding:14px 16px;}}
.stat-label{{font-size:10px;color:var(--text-2);font-weight:600;text-transform:uppercase;letter-spacing:.06em;margin-bottom:8px;display:flex;align-items:center;gap:5px}}
.stat-label i{{font-size:13px}}
.stat-val{{font-size:20px;font-weight:700;color:var(--text-1);line-height:1}}
.stat-unit{{font-size:11px;color:var(--text-2);margin-top:3px}}
.usage-section{{margin-bottom:22px}}
.usage-header{{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:10px}}
.usage-title{{font-size:12px;font-weight:600;color:var(--text-2);display:flex;align-items:center;gap:6px}}
.usage-title i{{font-size:14px;color:var(--accent)}}
.usage-numbers{{font-size:12px;color:var(--text-2)}}
.usage-numbers span{{color:var(--text-1);font-weight:700}}
.progress-track{{height:10px;border-radius:6px;background:var(--card2);border:1px solid var(--border);overflow:hidden}}
.progress-fill{{height:100%;border-radius:6px;transition:width .6s ease;background:linear-gradient(90deg, {bar_color}, {bar_color}cc)}}
.progress-pct{{text-align:left;font-size:10.5px;color:var(--text-2);margin-top:5px}}
.info-rows{{margin-bottom:22px}}
.info-row{{display:flex;justify-content:space-between;align-items:center;padding:10px 0;border-bottom:1px solid var(--border);font-size:12.5px}}
.info-row:last-child{{border-bottom:none}}
.info-key{{color:var(--text-2);display:flex;align-items:center;gap:7px}}
.info-key i{{font-size:15px}}
.info-val{{color:var(--text-1);font-weight:600}}
.vless-section{{background:var(--card2);border-radius:14px;border:1px solid var(--border);padding:16px}}
.proto-row{{display:flex;align-items:center;gap:12px}}
.proto-icon{{width:40px;height:40px;border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:18px;flex-shrink:0}}
.vless-icon{{background:rgba(99,102,241,0.15);color:#a5b4fc}}
.proto-info{{flex:1;min-width:0}}
.proto-name{{font-size:13px;font-weight:700;color:var(--text-1);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.proto-type{{font-size:10.5px;color:var(--text-2);margin-top:2px}}
.proto-copy{{width:36px;height:36px;border-radius:9px;background:rgba(99,102,241,0.15);border:1px solid rgba(99,102,241,0.25);color:#a5b4fc;cursor:pointer;display:flex;align-items:center;justify-content:center;font-size:16px;flex-shrink:0;transition:.15s}}
.proto-copy:hover{{background:rgba(99,102,241,0.3)}}
.vless-label{{font-size:11px;font-weight:600;color:var(--text-2);margin-bottom:8px;display:flex;align-items:center;gap:6px}}
.vless-label i{{font-size:14px;color:var(--accent)}}
.vless-text{{font-family:ui-monospace,monospace;font-size:10px;color:#93c5fd;word-break:break-all;line-height:1.7;background:rgba(0,0,0,0.2);border-radius:8px;padding:10px 12px;margin-bottom:12px}}
.btn-row{{display:flex;gap:8px;flex-wrap:wrap}}
.btn{{font-family:inherit;font-size:12.5px;font-weight:600;border-radius:9px;padding:10px 16px;cursor:pointer;display:inline-flex;align-items:center;gap:6px;border:none;transition:.15s;flex:1;justify-content:center}}
.btn-primary{{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;box-shadow:0 2px 12px var(--accent-glow)}}
.btn-primary:hover{{filter:brightness(1.1)}}
.btn-outline{{background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.12);color:var(--text-1)}}
.btn-outline:hover{{background:rgba(255,255,255,0.08)}}
.btn i{{font-size:14px}}
.footer{{text-align:center;font-size:10.5px;color:var(--text-3);padding-top:18px}}
.days-left-warn{{color:var(--amber);}}
.days-left-danger{{color:var(--red);}}
.days-left-ok{{color:var(--green);}}
</style>
</head>
<body>
<div class="card">
  <div class="card-header">
    <div class="logo-row">
      <div class="logo-icon">T</div>
      <div class="logo-text">
        <div class="name">tryak</div>
        <div class="sub">پروفایل اشتراک</div>
      </div>
    </div>
    <div class="user-section">
      <div class="avatar"><i class="ti ti-user"></i></div>
      <div>
        <div class="user-name">{label}</div>
        <div class="user-id">{uid}</div>
        <div class="status-pill{'' if is_active else ' inactive'}">
          <span class="status-dot"></span>
          {status_text}
        </div>
      </div>
    </div>
  </div>

  <div class="card-body">
    <div class="stats-grid">
      <div class="stat-box">
        <div class="stat-label"><i class="ti ti-database"></i> کل مصرف</div>
        <div class="stat-val">{used_str.split()[0]}</div>
        <div class="stat-unit">{used_str.split()[-1] if len(used_str.split()) > 1 else ''} / {limit_str}</div>
      </div>
      <div class="stat-box">
        <div class="stat-label"><i class="ti ti-calendar-stats"></i> مصرف روزانه</div>
        <div class="stat-val">{daily_avg_str.split()[0]}</div>
        <div class="stat-unit">{daily_avg_str.split()[-1] if len(daily_avg_str.split()) > 1 else ''} در روز</div>
      </div>
    </div>

    <div class="usage-section">
      <div class="usage-header">
        <div class="usage-title"><i class="ti ti-chart-bar"></i> مصرف ترافیک</div>
        <div class="usage-numbers"><span>{used_str}</span> از {limit_str}</div>
      </div>
      <div class="progress-track">
        <div class="progress-fill" style="width:{pct if limit_bytes > 0 else 0}%"></div>
      </div>
      <div class="progress-pct">{pct}٪ مصرف شده</div>
    </div>

    <div class="info-rows">
      <div class="info-row">
        <span class="info-key"><i class="ti ti-calendar"></i> تاریخ انقضا</span>
        <span class="info-val">{'بدون انقضا ♾️' if never_expire else exp_str}</span>
      </div>
      <div class="info-row">
        <span class="info-key"><i class="ti ti-clock"></i> روزهای باقی‌مانده</span>
        <span class="info-val {'days-left-ok' if days_left > 30 or never_expire else 'days-left-warn' if days_left > 7 else 'days-left-danger'}">
          {'♾️ نامحدود' if never_expire else f'{days_left} روز'}
        </span>
      </div>
      <div class="info-row">
        <span class="info-key"><i class="ti ti-server"></i> سرور</span>
        <span class="info-val">{host}</span>
      </div>
      <div class="info-row">
        <span class="info-key"><i class="ti ti-shield-lock"></i> پروتکل</span>
        <span class="info-val">VLESS · TLS · WS</span>
      </div>
    </div>

    <div class="vless-section">
      <div class="proto-row">
        <div class="proto-icon vless-icon"><i class="ti ti-bolt"></i></div>
        <div class="proto-info">
          <div class="proto-name">tryak-{label}</div>
          <div class="proto-type">VLESS · TLS · WS</div>
        </div>
        <button class="proto-copy" onclick="copyProto('vless-data-hidden')"><i class="ti ti-copy"></i></button>
      </div>
      <span id="vless-data-hidden" style="display:none">{vless}</span>
    </div>

    <div class="footer">tryak · اطلاعات لحظه‌ای</div>
  </div>
</div>

<script>
function copyProto(elId){{
  const text=document.getElementById(elId).textContent.trim();
  navigator.clipboard.writeText(text).then(()=>{{
    const btn=event.currentTarget;
    const orig=btn.innerHTML;
    btn.innerHTML='<i class="ti ti-check"></i>';
    btn.style.color='#4ce090';
    setTimeout(()=>{{btn.innerHTML=orig;btn.style.color='';}}, 2000);
  }});
}}
</script>
</body>
</html>"""
    return HTMLResponse(content=sub_html)



@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    await ensure_default_link()
    token = request.cookies.get(SESSION_COOKIE)
    if not await is_valid_session(token):
        return RedirectResponse(url="/login")
    return HTMLResponse(content=DASHBOARD_HTML)


# ───────── Secret Path (باید آخرین route باشه) ─────────
@app.get("/{secret_path_segment:path}", response_class=HTMLResponse, include_in_schema=False)
async def secret_path_redirect(secret_path_segment: str, request: Request):
    sp = CONFIG.get("secret_path", "")
    if sp and secret_path_segment == sp:
        token = request.cookies.get(SESSION_COOKIE)
        if await is_valid_session(token):
            return RedirectResponse(url="/dashboard")
        return RedirectResponse(url="/login")
    raise HTTPException(status_code=404)


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=CONFIG["port"],
        log_level="info",
        workers=1,
    )
