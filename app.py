"""
KDeSteenPT Maker Panel — Flask Backend
PlayTime account registration with CapSolver + proxy.
"""

import asyncio
import hashlib
import json
import os
import re
import sqlite3
import aiohttp
import time
import uuid
from datetime import datetime
from functools import wraps
from threading import Lock

import requests
from flask import Flask, jsonify, request, send_from_directory

app = Flask(__name__, static_folder="static", static_url_path="")

# ═══════════════════════════════════════════════════════════════════════
# CONFIG — loaded from config.json, editable via admin panel
# ═══════════════════════════════════════════════════════════════════════
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
DB_FILE = os.path.join(BASE_DIR, "maker.db")

DEFAULT_CONFIG = {
    "admin_password": os.environ.get("ADMIN_PASSWORD", "admin123"),
    "lock_password": os.environ.get("LOCK_PASSWORD", "Jovelyn143"),
    "capsolver_key": os.environ.get("CAPSOLVER_KEY", "CAP-C90208DB27A85243E7353174BE50D7475ECDBE9C7423CC14904977F15BC849B7"),
    "proxy": os.environ.get("PROXY", "e7037d489cc45f6d0446:29e235d58ceca4a4@gw.dataimpulse.com:823"),
    "solver_mode": "capsolver",
    "max_slots": 300,
    "current_batch": 1,
}

_config_lock = Lock()


def load_config():
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE) as f:
            cfg = json.load(f)
        # Merge defaults for any missing keys
        for k, v in DEFAULT_CONFIG.items():
            cfg.setdefault(k, v)
        return cfg
    return dict(DEFAULT_CONFIG)


def save_config(cfg):
    with _config_lock:
        with open(CONFIG_FILE, "w") as f:
            json.dump(cfg, f, indent=2)


# Init config
if not os.path.exists(CONFIG_FILE):
    save_config(DEFAULT_CONFIG)


# ═══════════════════════════════════════════════════════════════════════
# DATABASE
# ═══════════════════════════════════════════════════════════════════════
def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            phone TEXT NOT NULL,
            balance REAL DEFAULT 0,
            maker TEXT NOT NULL,
            batch INTEGER NOT NULL,
            status TEXT DEFAULT 'done',
            created_at TEXT DEFAULT (datetime('now')),
            token TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS archives (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id INTEGER NOT NULL,
            account_count INTEGER NOT NULL,
            archived_at TEXT DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_accounts_batch ON accounts(batch);
        CREATE INDEX IF NOT EXISTS idx_accounts_maker ON accounts(maker);
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            data TEXT NOT NULL,
            created_at REAL NOT NULL
        );
    """)
    # Clean old sessions on startup
    conn.execute("DELETE FROM sessions WHERE created_at < ?", (time.time() - 600,))
    conn.commit()
    conn.close()


init_db()


# ═══════════════════════════════════════════════════════════════════════
# PLAYTIME CONSTANTS
# ═══════════════════════════════════════════════════════════════════════
PT_BASE = "https://io.playgame.zone"
PT_SITEKEY = "0x4AAAAAABvE6wH9brzCpDfh"
PT_SITEKEY_SIGNIN = "0x4AAAAAABvE6lIyPtYqmihP"
PT_SECRET_SIGN = os.environ.get("PT_SECRET_SIGN", "")
PT_SECRET_KEY = os.environ.get("PT_SECRET_KEY", "")
PT_VERSION = "2.10.6.1"
PT_PAGE_URL = "https://www.playtime.com.ph/"


# ═══════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════
def rand_device_id():
    return uuid.uuid4().hex[:12]


def rand_ua():
    v = 148
    return f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"


def pt_gen_sign(params, terminal, ts):
    def proc(v):
        if v is None:
            return ""
        if isinstance(v, str):
            return "" if v in ["", "null", "undefined", "false", "NaN"] else v
        if isinstance(v, (int, float)):
            return str(v)
        if isinstance(v, bool):
            return "true" if v else ""
        if isinstance(v, list):
            return "||".join([proc(x) for x in v if proc(x)])
        if isinstance(v, dict):
            return "||".join(
                [proc(v[k]) for k in sorted(v) if v[k] not in [None, "", "null", "undefined", "false", "NaN"] and proc(v[k])]
            )
        return str(v)

    p = dict(params)
    p["terminal"] = str(terminal)
    p["ts"] = str(ts)
    sig_str = proc(p)
    payload = sig_str + "||" + PT_SECRET_SIGN + PT_SECRET_KEY
    return hashlib.md5(payload.encode()).hexdigest()


def pt_calc_s(sign, did, ts):
    return hashlib.md5(sign.encode()).hexdigest()


def get_proxy_dict():
    cfg = load_config()
    p = cfg.get("proxy", "")
    if not p:
        return {}
    url = f"http://{p}" if not p.startswith("http") else p
    return {"http": url, "https": url}


def get_proxy_url(sticky_id=None):
    """Return proxy URL for aiohttp. If sticky_id given, adds DataImpulse
    sticky session so all calls with same ID use the same exit IP."""
    cfg = load_config()
    p = cfg.get("proxy", "")
    if not p:
        return None
    # DataImpulse sticky: append __session-{id} to username
    if sticky_id and "dataimpulse" in p and "@" in p:
        userpass, hostport = p.rsplit("@", 1)
        user, passwd = userpass.split(":", 1)
        p = f"{user}__session-{sticky_id}:{passwd}@{hostport}"
    return f"http://{p}" if not p.startswith("http") else p


# Thread-local sticky session ID for each registration flow
import threading
_proxy_sticky = threading.local()


def _run_async(coro):
    """Run an async coroutine from sync Flask context."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


async def _aio_post(url, *, data=None, json_data=None, headers=None, use_proxy=True, timeout=30):
    """POST via aiohttp with ssl=False — matches working script exactly.
    Retries up to 3 times on connection errors."""
    sticky_id = getattr(_proxy_sticky, 'session_id', None)
    proxy = get_proxy_url(sticky_id=sticky_id) if use_proxy else None
    print(f"[AIO] POST {url.split('/')[-1]} proxy={'yes' if proxy else 'no'}")
    ct = aiohttp.ClientTimeout(total=timeout)
    last_err = None
    for attempt in range(3):
        try:
            connector = aiohttp.TCPConnector(ssl=False)
            async with aiohttp.ClientSession(connector=connector) as session:
                if json_data is not None:
                    async with session.post(url, json=json_data, headers=headers, proxy=proxy, timeout=ct) as resp:
                        return await resp.json()
                else:
                    async with session.post(url, data=data, headers=headers, proxy=proxy, timeout=ct) as resp:
                        return await resp.json()
        except (aiohttp.ClientError, OSError) as e:
            last_err = e
            print(f"[AIO] attempt {attempt+1} failed: {e}")
            if attempt < 2:
                await asyncio.sleep(2)
    raise last_err


def pt_headers(did, ua, suid="", token="", cf_token="", cf_scene=""):
    h = {
        "User-Agent": ua,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://www.playtime.com.ph",
        "Referer": "https://www.playtime.com.ph/",
        "client-version": PT_VERSION,
        "dudd": did,
    }
    if suid:
        h["suid"] = suid
    if token:
        h["token"] = token
    if cf_token:
        h["cf-token"] = cf_token
    if cf_scene:
        h["cf-scene"] = cf_scene
    return h


# ═══════════════════════════════════════════════════════════════════════
# CAPTCHA SOLVERS — CapSolver + Solverify fallback
# ═══════════════════════════════════════════════════════════════════════
CAPSOLVER_CREATE = "https://api.capsolver.com/createTask"
CAPSOLVER_RESULT = "https://api.capsolver.com/getTaskResult"
CAPSOLVER_BALANCE = "https://api.capsolver.com/getBalance"

# Solverify — same solver used in the WORKING PT_ACCOUNT_MAKER_SELLER1.py
SOLVERIFY_KEY = os.environ.get("SOLVERIFY_KEY", "N09hM7aflAQsxXmrgmCThSgf2yvM7YBG3iuyE5fUq9HIk09FIzUoEf307ETbBbwu")
SOLVERIFY_CREATE = "https://solver.solverify.net/createTask"
SOLVERIFY_RESULT = "https://solver.solverify.net/getTaskResult"


def solverify_solve(sitekey, page_url=PT_PAGE_URL):
    """Solve Turnstile via Solverify — exact same code as the working SELLER1.py."""
    task = {
        "type": "turnstile",
        "websiteURL": page_url,
        "websiteKey": sitekey,
        "action": "login",
    }
    for att in range(8):
        r = requests.post(SOLVERIFY_CREATE, json={"clientKey": SOLVERIFY_KEY, "task": task}, timeout=30)
        data = r.json()
        if data.get("errorId") == 0 and data.get("taskId"):
            break
        ec = str(data.get("errorCode") or data.get("errorDescription") or "")
        if "CAPACITY" in ec.upper():
            time.sleep(3 * (att + 1))
            continue
        raise Exception(f"Solverify create: {ec}")
    task_id = data.get("taskId")
    if not task_id:
        raise Exception(f"Solverify: no taskId ({data})")
    deadline = time.time() + 135
    while time.time() < deadline:
        time.sleep(2.5)
        r = requests.post(SOLVERIFY_RESULT, json={"clientKey": SOLVERIFY_KEY, "taskId": task_id}, timeout=30)
        res = r.json()
        if res.get("errorId") not in (0, None):
            raise Exception(f"Solverify result: {res.get('errorCode')}")
        if res.get("status") == "completed":
            tok = (res.get("solution") or {}).get("value")
            if tok:
                return tok
            raise Exception(f"Solverify: completed but no value ({res})")
    raise Exception("Solverify timeout")


def capsolver_solve(sitekey, page_url=PT_PAGE_URL):
    """Solve Turnstile via CapSolver with proxy (IP must match PT requests)."""
    cfg = load_config()
    api_key = cfg.get("capsolver_key", "")
    if not api_key:
        raise Exception("CapSolver API key not configured")

    # Build proxy string for CapSolver: http:host:port:user:pass
    # Include sticky session ID so captcha is solved from same IP as PT requests
    proxy_raw = cfg.get("proxy", "")
    sticky_id = getattr(_proxy_sticky, 'session_id', None)
    capsolver_proxy = ""
    if proxy_raw and "@" in proxy_raw:
        userpass, hostport = proxy_raw.rsplit("@", 1)
        user, passwd = userpass.split(":", 1)
        host, port = hostport.rsplit(":", 1)
        # Add sticky session for DataImpulse
        if sticky_id and "dataimpulse" in proxy_raw:
            user = f"{user}__session-{sticky_id}"
        capsolver_proxy = f"http:{host}:{port}:{user}:{passwd}"
    print(f"[CAPSOLVER] proxy={'yes' if capsolver_proxy else 'no'} sticky={sticky_id or 'none'}")

    for attempt in range(10):
        task = {
            "type": "AntiTurnstileTask" if capsolver_proxy else "AntiTurnstileTaskProxyLess",
            "websiteURL": page_url,
            "websiteKey": sitekey,
            "metadata": {"action": "login"},
        }
        if capsolver_proxy:
            task["proxy"] = capsolver_proxy
        r = requests.post(
            CAPSOLVER_CREATE,
            json={"clientKey": api_key, "task": task},
            timeout=30,
        )
        data = r.json()
        if data.get("errorId") == 0 and data.get("taskId"):
            break
        err = data.get("errorCode", data.get("errorDescription", ""))
        if "SLOT" in str(err).upper() or "CAPACITY" in str(err).upper():
            time.sleep(10 * (attempt + 1))
            continue
        raise Exception(f"CapSolver create: {err}")

    task_id = data.get("taskId")
    if not task_id:
        raise Exception(f"CapSolver: no taskId ({data})")

    deadline = time.time() + 90
    while time.time() < deadline:
        time.sleep(5)
        r = requests.post(
            CAPSOLVER_RESULT,
            json={"clientKey": api_key, "taskId": task_id},
            timeout=30,
        )
        res = r.json()
        if res.get("errorId") not in (0, None):
            raise Exception(f"CapSolver result: {res.get('errorCode')}")
        if res.get("status") == "ready":
            tok = (res.get("solution") or {}).get("token")
            if tok:
                return tok
            raise Exception(f"CapSolver: ready but no token ({res})")
    raise Exception("CapSolver timeout")


def solve_captcha(sitekey, page_url=PT_PAGE_URL):
    """Try CapSolver first, fallback to Solverify if it fails at PT validation.
    Config solver_mode: 'capsolver' (default), 'solverify', 'auto' (try both)."""
    cfg = load_config()
    mode = cfg.get("solver_mode", "capsolver")

    if mode == "solverify":
        print(f"[CAPTCHA] Solving for {sitekey[:20]}...")
        return solverify_solve(sitekey, page_url)
    elif mode == "capsolver":
        for retry in range(3):
            try:
                print(f"[CAPTCHA] Using CapSolver for {sitekey[:20]}... (attempt {retry+1})")
                return capsolver_solve(sitekey, page_url)
            except Exception as e:
                if "SOLVE_FAILED" in str(e) and retry < 2:
                    print(f"[CAPTCHA] CapSolver failed, retrying: {e}")
                    continue
                raise
    else:  # auto — try capsolver first, fallback to solverify
        try:
            print(f"[CAPTCHA] Trying CapSolver for {sitekey[:20]}...")
            return capsolver_solve(sitekey, page_url)
        except Exception as e:
            print(f"[CAPTCHA] CapSolver failed: {e}, falling back to Solverify")
            return solverify_solve(sitekey, page_url)


def capsolver_balance():
    cfg = load_config()
    api_key = cfg.get("capsolver_key", "")
    if not api_key:
        return None
    try:
        r = requests.post(CAPSOLVER_BALANCE, json={"clientKey": api_key}, timeout=10)
        data = r.json()
        if data.get("errorId") == 0:
            return float(data.get("balance", 0))
    except:
        pass
    return None


# ═══════════════════════════════════════════════════════════════════════
# PLAYTIME API CALLS — aiohttp with ssl=False (matches working script)
# ═══════════════════════════════════════════════════════════════════════
def pt_send_otp(phone, did, ua):
    """Send registration OTP. Matches working script lines 263-286."""
    cf_token = solve_captcha(PT_SITEKEY)
    ts = int(time.time()); terminal = "128"
    params = {"phone": phone, "type": "2", "appPackageName": "com.playmate.playzone",
              "telephoneCode": "+63", "deviceId": did}
    sign = pt_gen_sign(params, terminal, ts)
    s = pt_calc_s(sign, did, ts)
    headers = {
        "User-Agent": ua, "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "https://www.playtime.com.ph", "Referer": "https://www.playtime.com.ph/",
        "client-version": PT_VERSION, "dudd": did,
        "terminal": terminal, "ts": str(ts), "sign": sign, "s": s,
        "cf-scene": "COMMON_MANAGED", "cf-token": cf_token,
        "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9"
    }
    print(f"[OTP] Sending to {phone}...")
    result = _run_async(_aio_post(f"{PT_BASE}/api/v2/sms/send/short/msg", data=params, headers=headers, use_proxy=True))
    print(f"[OTP] Response: {result}")
    if result.get("code") != 200:
        raise Exception(f"OTP send: {result.get('msg','')} (code: {result.get('code')})")
    # Pre-solve sign-in captcha
    signin_cf = None
    try:
        signin_cf = solve_captcha(PT_SITEKEY_SIGNIN)
    except Exception as e:
        print(f"[OTP] sign-in pre-solve failed: {e}")
    return signin_cf


def pt_sign_in(phone, otp, did, ua, pre_cf_token=None):
    """Sign in with OTP. Matches working script lines 288-320."""
    cf_token = pre_cf_token or solve_captcha(PT_SITEKEY_SIGNIN)
    ts = int(time.time()); terminal = "128"
    idfa = f"{rand_device_id()[:8]}-{rand_device_id()[:4]}-{rand_device_id()[:4]}-{rand_device_id()[:4]}-{rand_device_id()[:12]}"
    params = {
        "appChannel": "h5", "appPackageName": "com.playmate.playzone",
        "deviceId": did, "deviceModel": "WEB", "deviceVersion": "WEB",
        "appVersion": PT_VERSION, "version": PT_VERSION,
        "sysTimezone": "null", "sysLanguage": "null",
        "source": "4", "isNative": "0", "telephoneCode": "+63",
        "registration_channel": "H5", "phone": phone, "verifyCode": otp,
        "referral_code": "", "type": "2",
        "cf-token": cf_token, "cf-scene": "COMMON_INVISABLE",
        "idfa": idfa, "gclid": "", "gbraid": "", "wbraid": "", "twclid": ""
    }
    sign = pt_gen_sign(params, terminal, ts)
    s = pt_calc_s(sign, did, ts)
    headers = {
        "User-Agent": ua, "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://www.playtime.com.ph", "Referer": "https://www.playtime.com.ph/",
        "client-version": PT_VERSION, "dudd": did,
        "cf-scene": "COMMON_INVISABLE", "cf-token": cf_token,
        "terminal": terminal, "ts": str(ts), "sign": sign, "s": s
    }
    print(f"[SIGN-IN] phone={phone} otp={otp}")
    result = _run_async(_aio_post(f"{PT_BASE}/api/v2/player/sign-in", data=params, headers=headers, use_proxy=True))
    print(f"[SIGN-IN] code={result.get('code')}")
    if result.get("code") != 200:
        raise Exception(f"{result.get('msg','')} (code: {result.get('code')})")
    d = result.get("data", {}); ui = d.get("user_info", {})
    return {"token": d.get("token"), "suid": ui.get("suid"), "login_password": ui.get("login_password")}


def pt_check_balance(token, suid, did, ua):
    """Check balance. Matches working script lines 379-395."""
    ts = int(time.time()); terminal = "128"
    params = {"token": token}
    sign = pt_gen_sign(params, terminal, ts)
    s = pt_calc_s(sign, did, ts)
    headers = {
        "User-Agent": ua, "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://www.playtime.com.ph", "Referer": "https://www.playtime.com.ph/",
        "client-version": PT_VERSION, "dudd": did, "suid": suid,
        "terminal": terminal, "ts": str(ts), "sign": sign, "s": s
    }
    result = _run_async(_aio_post(f"{PT_BASE}/api/v2/jili/backhall", data=params, headers=headers, use_proxy=True))
    if result.get("code") != 200:
        raise Exception(f"Balance failed (code: {result.get('code')})")
    return result.get("balance", 0) / 100.0


def pt_claim_cashback(token, suid, did, ua):
    """Claim ₱20 bonus. Matches working script lines 397-414."""
    ts = int(time.time()); terminal = "128"
    sign = pt_gen_sign({"token": token, "update_type": "94"}, terminal, ts)
    s = pt_calc_s(sign, did, ts)
    params = {"token": token, "update_type": 94, "task_id": None, "task_type": None, "bonus_id": None}
    headers = {
        "User-Agent": ua, "Content-Type": "application/json",
        "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://www.ptgaming.ph", "Referer": "https://www.ptgaming.ph/",
        "Client-Version": "2.9.4", "Dudd": did, "Suid": suid,
        "Terminal": "128", "Ts": str(ts), "Sign": sign, "S": s, "Token": token,
        "sec-fetch-dest": "empty", "sec-fetch-mode": "cors", "sec-fetch-site": "cross-site"
    }
    result = _run_async(_aio_post("https://io.playgame.zone/api/task/claim", json_data=params, headers=headers, use_proxy=True))
    print(f"[CLAIM] cashback: {result}")
    if result.get("code") != 200:
        raise Exception(f"Cashback: {result.get('msg','')} (code: {result.get('code')})")
    return result.get("data", {}).get("cashback", 0)


def pt_send_pwd_otp(phone, token, did, ua, pre_cf=None):
    """Send pwd OTP. Matches working script lines 322-340. NO proxy."""
    cf_token = pre_cf or solve_captcha(PT_SITEKEY)
    ts = int(time.time()); terminal = "128"
    params = {"phone": phone, "telephoneCode": "+63", "type": "22", "deviceId": did}
    sign = pt_gen_sign(params, terminal, ts)
    s = pt_calc_s(sign, did, ts)
    headers = {
        "User-Agent": ua, "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://www.playtime.com.ph", "Referer": "https://www.playtime.com.ph/",
        "client-version": PT_VERSION, "dudd": did,
        "cf-scene": "COMMON_MANAGED", "cf-token": cf_token,
        "terminal": terminal, "ts": str(ts), "sign": sign, "s": s
    }
    print(f"[PWD-OTP] sending to {phone}...")
    result = _run_async(_aio_post(f"{PT_BASE}/api/v2/sms/send/short/msg", data=params, headers=headers, use_proxy=True))
    print(f"[PWD-OTP] response: {result}")
    if result.get("code") != 200:
        raise Exception(f"PWD OTP: {result.get('msg','')} (code: {result.get('code')})")


def pt_verify_and_set_password(token, phone, pwd_otp, password, suid, did, ua, pre_cf=None):
    """Verify pwd OTP + set password in ONE aiohttp session (same connection).
    Matches working script lines 342-377 — back-to-back, same session."""
    cf_token = pre_cf or solve_captcha(PT_SITEKEY_SIGNIN)

    async def _do():
        proxy = get_proxy_url(sticky_id=getattr(_proxy_sticky, 'session_id', None))
        connector = aiohttp.TCPConnector(ssl=False)
        ct = aiohttp.ClientTimeout(total=60)
        async with aiohttp.ClientSession(connector=connector) as session:
            # Step 1: Verify pwd OTP
            ts1 = int(time.time()); terminal = "128"
            params1 = {"token": token, "phone": phone, "telephoneCode": "+63", "code": pwd_otp, "type": "22"}
            sign1 = pt_gen_sign(params1, terminal, ts1)
            s1 = pt_calc_s(sign1, did, ts1)
            headers1 = {
                "User-Agent": ua, "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
                "Origin": "https://www.playtime.com.ph", "Referer": "https://www.playtime.com.ph/",
                "client-version": PT_VERSION, "dudd": did, "suid": suid,
                "terminal": terminal, "ts": str(ts1), "sign": sign1, "s": s1
            }
            print(f"[PWD-VERIFY] verifying...")
            async with session.post(f"{PT_BASE}/api/v2/sms/verify/short/msg/code",
                                    data=params1, headers=headers1, proxy=proxy, timeout=ct) as resp:
                r1 = await resp.json()
            print(f"[PWD-VERIFY] response: {r1}")
            if r1.get("code") != 200:
                raise Exception(f"PWD verify: {r1.get('msg','')} (code: {r1.get('code')})")

            # Step 2: Set password IMMEDIATELY in same session
            ts2 = int(time.time())
            params2 = {"token": token, "phone": phone, "telephone_code": "+63",
                        "upd_column": "password", "password": hashlib.md5(password.encode()).hexdigest(), "type": "22"}
            sign2 = pt_gen_sign(params2, terminal, ts2)
            s2 = pt_calc_s(sign2, did, ts2)
            headers2 = {
                "User-Agent": ua, "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
                "Origin": "https://www.playtime.com.ph", "Referer": "https://www.playtime.com.ph/",
                "client-version": PT_VERSION, "dudd": did, "suid": suid,
                "cf-scene": "COMMON_INVISABLE", "cf-token": cf_token,
                "terminal": terminal, "ts": str(ts2), "sign": sign2, "s": s2
            }
            print(f"[SET-PWD] setting password (same session)...")
            async with session.post(f"{PT_BASE}/api/v2/set/phone/passwd",
                                    data=params2, headers=headers2, proxy=proxy, timeout=ct) as resp:
                r2 = await resp.json()
            print(f"[SET-PWD] response: {r2}")
            if r2.get("code") != 200:
                raise Exception(f"Set password failed: {r2.get('msg','')} (code: {r2.get('code')})")

    _run_async(_do())


# ═══════════════════════════════════════════════════════════════════════
# SESSION STORE (SQLite-backed, survives restarts)
# ═══════════════════════════════════════════════════════════════════════
_session_lock = Lock()


def _save_session(session_id, data):
    conn = get_db()
    conn.execute(
        "INSERT OR REPLACE INTO sessions (id, data, created_at) VALUES (?, ?, ?)",
        (session_id, json.dumps(data), data.get("created", time.time())),
    )
    conn.commit()
    conn.close()


def _load_session(session_id):
    conn = get_db()
    row = conn.execute("SELECT data FROM sessions WHERE id=?", (session_id,)).fetchone()
    conn.close()
    if not row:
        return None
    sess = json.loads(row["data"])
    # Expire after 10 minutes
    if time.time() - sess.get("created", 0) > 600:
        _delete_session(session_id)
        return None
    return sess


def _update_session(session_id, updates):
    sess = _load_session(session_id)
    if not sess:
        return
    sess.update(updates)
    _save_session(session_id, sess)


def _delete_session(session_id):
    conn = get_db()
    conn.execute("DELETE FROM sessions WHERE id=?", (session_id,))
    conn.commit()
    conn.close()


# ═══════════════════════════════════════════════════════════════════════
# ROUTES — STATIC
# ═══════════════════════════════════════════════════════════════════════
@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


# ═══════════════════════════════════════════════════════════════════════
# ROUTES — MAKER API
# ═══════════════════════════════════════════════════════════════════════
@app.route("/api/preflight", methods=["GET"])
def api_preflight():
    """Check that password, proxy, and solver are configured before makers start.
    Called on page load and before each Send OTP."""
    cfg = load_config()
    errors = []
    if not cfg.get("lock_password", "").strip():
        errors.append("Password not set by admin")
    if not cfg.get("proxy", "").strip():
        errors.append("Proxy not configured")
    # Check solver based on mode
    mode = cfg.get("solver_mode", "capsolver")
    if mode == "capsolver" and not cfg.get("capsolver_key", "").strip():
        errors.append("CapSolver key not configured")
    # Quick proxy test — just check we can reach PT through it
    if cfg.get("proxy", "").strip() and not errors:
        try:
            proxies = get_proxy_dict()
            r = requests.head("https://io.playgame.zone/", proxies=proxies, timeout=10, verify=False, allow_redirects=True)
            # Any response means proxy works (even 404/403 — the host is reachable)
        except Exception as e:
            errors.append(f"Proxy connection failed: {str(e)[:60]}")
    if errors:
        return jsonify({"ok": False, "errors": errors})
    return jsonify({"ok": True})


@app.route("/api/send-otp", methods=["POST"])
def api_send_otp():
    """Step 1: Solve captcha + send registration OTP."""
    data = request.json or {}
    phone = data.get("phone", "").strip()
    maker = data.get("maker", "").strip()

    if not maker:
        return jsonify({"ok": False, "error": "Name required"}), 400
    if not re.match(r"^9\d{9}$", phone):
        return jsonify({"ok": False, "error": "Format: 9XXXXXXXXX"}), 400

    # Pre-flight: check admin config
    cfg = load_config()
    if not cfg.get("lock_password", "").strip():
        return jsonify({"ok": False, "error": "⚠ Admin hasn't set a password yet. Contact admin."}), 400
    if not cfg.get("proxy", "").strip():
        return jsonify({"ok": False, "error": "⚠ Proxy not configured. Contact admin."}), 400

    # Check slots
    conn = get_db()
    batch_count = conn.execute(
        "SELECT COUNT(*) FROM accounts WHERE batch=?", (cfg["current_batch"],)
    ).fetchone()[0]
    conn.close()
    if batch_count >= cfg["max_slots"]:
        return jsonify({"ok": False, "error": "No slots available"}), 400

    did = rand_device_id()
    ua = rand_ua()
    session_id = uuid.uuid4().hex
    # Set sticky proxy session so all PT calls for this registration use same IP
    _proxy_sticky.session_id = session_id[:16]

    try:
        signin_cf = pt_send_otp(phone, did, ua)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)[:200]}), 500

    _save_session(session_id, {
        "phone": phone,
        "maker": maker,
        "did": did,
        "ua": ua,
        "signin_cf": signin_cf,
        "created": time.time(),
    })

    return jsonify({"ok": True, "session_id": session_id})


@app.route("/api/verify-otp", methods=["POST"])
def api_verify_otp():
    """Step 2: Verify OTP → sign in → check if fresh → claim ₱20 → send pwd OTP."""
    data = request.json or {}
    session_id = data.get("session_id", "")
    otp = data.get("otp", "").strip()

    if not otp or len(otp) != 6:
        return jsonify({"ok": False, "error": "Enter 6-digit OTP"}), 400

    sess = _load_session(session_id)
    if not sess:
        return jsonify({"ok": False, "error": "Session expired, start over"}), 400

    # Use same sticky proxy IP as the OTP send step
    _proxy_sticky.session_id = session_id[:16]

    phone = sess["phone"]
    did = sess["did"]
    ua = sess["ua"]

    try:
        # PT requires captcha — use pre-solved token, or solve fresh
        cf = sess.get("signin_cf")
        if not cf:
            cf = solve_captcha(PT_SITEKEY_SIGNIN)
        result = pt_sign_in(phone, otp, did, ua, pre_cf_token=cf)
        token = result["token"]
        suid = result["suid"]
        has_password = result["login_password"] == 1

        # Pre-solve pwd OTP captcha NOW while we do balance/claim
        # This way it's ready instantly when we need it (avoids token expiry)
        pwd_cf = None
        if not has_password:
            try:
                print(f"[VERIFY] pre-solving pwd OTP captcha...")
                pwd_cf = solve_captcha(PT_SITEKEY)
                print(f"[VERIFY] pwd captcha ready")
            except Exception as e:
                print(f"[VERIFY] pwd captcha pre-solve failed: {e}")

        # Check balance BEFORE claiming
        bal = pt_check_balance(token, suid, did, ua)
        print(f"[VERIFY] initial balance: ₱{bal:.2f}, has_password={has_password}")

        # If already has ₱20+ AND already has password → truly used, reject
        if bal >= 20 and has_password:
            return jsonify({
                "ok": False,
                "error": "Account already used (balance ₱{:.2f}, password set). Not fresh.".format(bal),
                "abort": True,
            })
        # If has ₱20+ but NO password → bonus was claimed before but password step failed
        # Skip claim, go straight to password
        if bal >= 20 and not has_password:
            print(f"[VERIFY] account has ₱{bal:.2f} but no password — resuming password step")

        # Try to claim the free ₱20 bonus (only if not already claimed)
        if bal < 20:
            claim_ok = False
            try:
                pt_claim_cashback(token, suid, did, ua)
                claim_ok = True
            except Exception as ce:
                print(f"[VERIFY] cashback claim failed: {ce}")

            # Verify balance after claim
            bal = pt_check_balance(token, suid, did, ua)
            print(f"[VERIFY] balance after claim: ₱{bal:.2f} (claim_ok={claim_ok})")

        # Account is fresh with bonus — now set password
        cfg = load_config()
        password = cfg.get("lock_password", "")
        if not password:
            return jsonify({"ok": False, "error": "Admin hasn't set a password yet"}), 500

        # Store session FIRST so if pwd OTP fails, user can retry
        _update_session(session_id, {
            "token": token,
            "suid": suid,
            "balance": bal,
            "has_password": has_password,
            "needs_pwd_otp": not has_password,
        })

        if not has_password:
            # Send password OTP with pre-solved captcha
            try:
                print(f"[VERIFY] sending pwd OTP to {phone}...")
                pt_send_pwd_otp(phone, token, did, ua, pre_cf=pwd_cf)
                print(f"[VERIFY] pwd OTP sent OK")
            except Exception as pwd_err:
                print(f"[VERIFY] pwd OTP send FAILED: {pwd_err}")
                return jsonify({
                    "ok": False,
                    "error": f"Password OTP failed: {str(pwd_err)[:100]}. Try again.",
                    "retry": True,
                }), 400

            # Pre-solve the set-password captcha NOW while user reads the SMS
            set_pwd_cf = None
            try:
                print(f"[VERIFY] pre-solving set-password captcha...")
                set_pwd_cf = solve_captcha(PT_SITEKEY_SIGNIN)
                print(f"[VERIFY] set-password captcha ready")
            except Exception as e:
                print(f"[VERIFY] set-password captcha failed: {e}")
            _update_session(session_id, {"set_pwd_cf": set_pwd_cf})

        if has_password:
            # Password already set — we're done, save account
            conn = get_db()
            conn.execute(
                "INSERT INTO accounts (phone, balance, maker, batch, token) VALUES (?,?,?,?,?)",
                (phone, bal, sess["maker"], cfg["current_batch"], token),
            )
            conn.commit()
            conn.close()

            _delete_session(session_id)

            return jsonify({
                "ok": True,
                "done": True,
                "phone": phone,
                "balance": bal,
                "message": "Account already had password set",
            })

        # Needs password OTP — tell frontend to collect it
        return jsonify({
            "ok": True,
            "done": False,
            "needs_pwd_otp": True,
            "phone": phone,
            "balance": bal,
            "message": "Bonus claimed! Now enter password OTP.",
        })

    except Exception as e:
        err_str = str(e)
        # If it's an OTP/verification error, let the maker retry
        if "102007" in err_str or "verification code" in err_str.lower():
            # Pre-solve a fresh captcha for the retry
            try:
                fresh_cf = solve_captcha(PT_SITEKEY_SIGNIN)
                _update_session(session_id, {"signin_cf": fresh_cf})
            except Exception:
                pass
            return jsonify({
                "ok": False,
                "error": "Wrong OTP code. Check and try again.",
                "retry": True,  # tells frontend to let user re-enter OTP
            }), 400
        return jsonify({"ok": False, "error": err_str[:200]}), 500


@app.route("/api/set-password", methods=["POST"])
def api_set_password():
    """Step 3: Verify password OTP + set password."""
    data = request.json or {}
    session_id = data.get("session_id", "")
    pwd_otp = data.get("otp", "").strip()

    if not pwd_otp or len(pwd_otp) != 6:
        return jsonify({"ok": False, "error": "Enter 6-digit password OTP"}), 400

    sess = _load_session(session_id)
    if not sess or "token" not in sess:
        return jsonify({"ok": False, "error": "Session expired, start over"}), 400

    # Use same sticky proxy IP
    _proxy_sticky.session_id = session_id[:16]

    phone = sess["phone"]
    did = sess["did"]
    ua = sess["ua"]
    token = sess["token"]
    suid = sess["suid"]
    bal = sess["balance"]

    cfg = load_config()
    password = cfg.get("lock_password", "")

    try:
        set_pwd_cf = sess.get("set_pwd_cf")
        print(f"[SET-PWD] has pre-solved cf: {'yes' if set_pwd_cf else 'no'}")

        # Verify + set in ONE aiohttp session (same TCP connection, same proxy tunnel)
        pt_verify_and_set_password(token, phone, pwd_otp, password, suid, did, ua, pre_cf=set_pwd_cf)

        # Save to DB
        conn = get_db()
        conn.execute(
            "INSERT INTO accounts (phone, balance, maker, batch, token) VALUES (?,?,?,?,?)",
            (phone, bal, sess["maker"], cfg["current_batch"], token),
        )
        conn.commit()
        conn.close()

        _delete_session(session_id)

        return jsonify({
            "ok": True,
            "done": True,
            "phone": phone,
            "balance": bal,
        })

    except Exception as e:
        return jsonify({"ok": False, "error": str(e)[:200]}), 500


@app.route("/api/my-accounts", methods=["GET"])
def api_my_accounts():
    """Get accounts for a specific maker in current batch."""
    maker = request.args.get("maker", "").strip()
    if not maker:
        return jsonify({"accounts": []})
    cfg = load_config()
    conn = get_db()
    rows = conn.execute(
        "SELECT phone, balance, created_at, maker FROM accounts WHERE batch=? AND LOWER(maker)=LOWER(?) ORDER BY id DESC",
        (cfg["current_batch"], maker),
    ).fetchall()
    conn.close()
    return jsonify({
        "accounts": [dict(r) for r in rows],
        "slots_remaining": max(0, cfg["max_slots"] - len(rows)),
    })


@app.route("/api/slots", methods=["GET"])
def api_slots():
    cfg = load_config()
    conn = get_db()
    batch_count = conn.execute(
        "SELECT COUNT(*) FROM accounts WHERE batch=?", (cfg["current_batch"],)
    ).fetchone()[0]
    conn.close()
    return jsonify({"remaining": max(0, cfg["max_slots"] - batch_count), "total": cfg["max_slots"]})


# ═══════════════════════════════════════════════════════════════════════
# ROUTES — ADMIN API
# ═══════════════════════════════════════════════════════════════════════
def require_admin(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        # Check header first, then query param (for download links)
        auth = request.headers.get("X-Admin-Key", "") or request.args.get("admin_key", "")
        cfg = load_config()
        if auth != cfg["admin_password"]:
            return jsonify({"ok": False, "error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    data = request.json or {}
    cfg = load_config()
    if data.get("password") == cfg["admin_password"]:
        return jsonify({"ok": True, "token": cfg["admin_password"]})
    return jsonify({"ok": False, "error": "Wrong password"}), 401


@app.route("/api/admin/config", methods=["GET"])
@require_admin
def admin_get_config():
    cfg = load_config()
    bal = capsolver_balance()
    return jsonify({
        "lock_password": cfg.get("lock_password", ""),
        "capsolver_key": cfg.get("capsolver_key", ""),
        "proxy": cfg.get("proxy", ""),
        "max_slots": cfg.get("max_slots", 300),
        "capsolver_balance": bal,
    })


@app.route("/api/admin/config", methods=["POST"])
@require_admin
def admin_save_config():
    data = request.json or {}
    cfg = load_config()
    for key in ("lock_password", "capsolver_key", "proxy", "max_slots"):
        if key in data:
            cfg[key] = data[key]
    save_config(cfg)
    return jsonify({"ok": True})


@app.route("/api/admin/stats", methods=["GET"])
@require_admin
def admin_stats():
    cfg = load_config()
    conn = get_db()
    batch_count = conn.execute(
        "SELECT COUNT(*) FROM accounts WHERE batch=?", (cfg["current_batch"],)
    ).fetchone()[0]
    total = conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
    makers = conn.execute(
        "SELECT COUNT(DISTINCT maker) FROM accounts WHERE batch=?", (cfg["current_batch"],)
    ).fetchone()[0]
    conn.close()
    bal = capsolver_balance()
    return jsonify({
        "batch": cfg["current_batch"],
        "batch_count": batch_count,
        "total": total,
        "makers": makers,
        "slots_remaining": max(0, cfg["max_slots"] - batch_count),
        "capsolver_balance": bal,
    })


@app.route("/api/admin/accounts", methods=["GET"])
@require_admin
def admin_accounts():
    cfg = load_config()
    q = request.args.get("q", "").strip().lower()
    conn = get_db()
    if q:
        rows = conn.execute(
            "SELECT phone, balance, created_at, maker, status FROM accounts WHERE batch=? AND (LOWER(phone) LIKE ? OR LOWER(maker) LIKE ?) ORDER BY LOWER(maker), id DESC",
            (cfg["current_batch"], f"%{q}%", f"%{q}%"),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT phone, balance, created_at, maker, status FROM accounts WHERE batch=? ORDER BY LOWER(maker), id DESC",
            (cfg["current_batch"],),
        ).fetchall()
    conn.close()
    return jsonify({"accounts": [dict(r) for r in rows]})


@app.route("/api/admin/archive", methods=["POST"])
@require_admin
def admin_archive():
    cfg = load_config()
    conn = get_db()
    batch_count = conn.execute(
        "SELECT COUNT(*) FROM accounts WHERE batch=?", (cfg["current_batch"],)
    ).fetchone()[0]
    if batch_count == 0:
        conn.close()
        return jsonify({"ok": False, "error": "No accounts in current batch"}), 400
    conn.execute(
        "INSERT INTO archives (batch_id, account_count) VALUES (?, ?)",
        (cfg["current_batch"], batch_count),
    )
    conn.commit()
    conn.close()
    cfg["current_batch"] += 1
    save_config(cfg)
    return jsonify({"ok": True, "new_batch": cfg["current_batch"]})


@app.route("/api/admin/archives", methods=["GET"])
@require_admin
def admin_archives():
    conn = get_db()
    rows = conn.execute(
        "SELECT batch_id, account_count, archived_at FROM archives ORDER BY id DESC"
    ).fetchall()
    conn.close()
    return jsonify({"archives": [dict(r) for r in rows]})


@app.route("/api/admin/export/<int:batch_id>", methods=["GET"])
@require_admin
def admin_export(batch_id):
    """Export batch as XLSX with columns per maker — matching client's format.
    Title row, maker count row, then phone numbers in columns."""
    from io import BytesIO

    conn = get_db()
    rows = conn.execute(
        "SELECT phone, maker FROM accounts WHERE batch=? ORDER BY LOWER(maker), id",
        (batch_id,),
    ).fetchall()
    total = conn.execute("SELECT COUNT(*) FROM accounts WHERE batch=?", (batch_id,)).fetchone()[0]
    conn.close()

    # Group by maker
    from collections import OrderedDict
    makers = OrderedDict()
    for r in rows:
        name = r["maker"]
        makers.setdefault(name, []).append("0" + r["phone"] if not r["phone"].startswith("0") else r["phone"])

    cfg = load_config()
    now_str = datetime.now().strftime("%m/%d/%Y, %I:%M:%S %p")
    maker_names = list(makers.keys())
    n_makers = len(maker_names)
    max_rows = max((len(v) for v in makers.values()), default=0)

    # Build XLSX with openpyxl
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    except ImportError:
        # Fallback: CSV
        csv_data = "Phone,Maker\n"
        csv_data += "\n".join(f"0{r['phone']},{r['maker']}" for r in rows)
        return csv_data, 200, {"Content-Type": "text/csv", "Content-Disposition": f"attachment; filename=batch{batch_id}.csv"}

    wb = Workbook()
    ws = wb.active
    ws.title = "Accounts"

    # Colors
    purple_fill = PatternFill(start_color="4A148C", end_color="4A148C", fill_type="solid")
    light_purple = PatternFill(start_color="E8D5F5", end_color="E8D5F5", fill_type="solid")
    white_font = Font(color="FFFFFF", bold=True, size=14)
    header_font = Font(color="4A148C", bold=True, size=11)
    count_font = Font(color="333333", bold=True, size=10)
    info_font = Font(color="666666", size=9)
    phone_font = Font(color="333333", size=10)
    thin_border = Border(
        left=Side(style="thin", color="CCCCCC"),
        right=Side(style="thin", color="CCCCCC"),
        top=Side(style="thin", color="CCCCCC"),
        bottom=Side(style="thin", color="CCCCCC"),
    )

    # Set column widths
    for col_idx in range(1, n_makers + 2):
        ws.column_dimensions[chr(64 + col_idx)].width = 20

    # Row 1: Title bar (merged)
    ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=max(n_makers, 1))
    title_cell = ws.cell(row=1, column=1, value=f"KLARE DESTEEN | ACCOUNTS BY MAKER")
    title_cell.font = white_font
    title_cell.fill = purple_fill
    title_cell.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 35
    for c in range(1, n_makers + 1):
        ws.cell(row=1, column=c).fill = purple_fill

    # Row 2: Info line
    ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=max(n_makers, 1))
    info_cell = ws.cell(row=2, column=1, value=f"{total} total accounts  •  {n_makers} makers  •  Exported {now_str}")
    info_cell.font = info_font
    info_cell.alignment = Alignment(horizontal="center")

    # Row 3: empty spacer
    # Row 4: Maker name headers (purple background)
    for i, name in enumerate(maker_names):
        c = ws.cell(row=4, column=i + 1, value=name)
        c.font = header_font
        c.fill = light_purple
        c.alignment = Alignment(horizontal="center")
        c.border = thin_border

    # Row 5: Account counts
    for i, name in enumerate(maker_names):
        c = ws.cell(row=5, column=i + 1, value=f"{len(makers[name])} ACCOUNTS")
        c.font = count_font
        c.alignment = Alignment(horizontal="center")
        c.border = thin_border

    # Row 6+: Phone numbers
    for row_idx in range(max_rows):
        for col_idx, name in enumerate(maker_names):
            phones = makers[name]
            if row_idx < len(phones):
                c = ws.cell(row=6 + row_idx, column=col_idx + 1, value=phones[row_idx])
                c.font = phone_font
                c.alignment = Alignment(horizontal="center")
                c.border = thin_border

    buf = BytesIO()
    wb.save(buf)
    buf.seek(0)
    fname = f"batch{batch_id}_accounts.xlsx"
    return buf.getvalue(), 200, {
        "Content-Type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "Content-Disposition": f"attachment; filename={fname}",
    }


@app.route("/api/admin/makers/<int:batch_id>", methods=["GET"])
@require_admin
def admin_makers(batch_id):
    """List distinct makers in a batch."""
    conn = get_db()
    rows = conn.execute(
        "SELECT DISTINCT maker, COUNT(*) as cnt FROM accounts WHERE batch=? GROUP BY LOWER(maker) ORDER BY LOWER(maker)",
        (batch_id,),
    ).fetchall()
    conn.close()
    return jsonify({"ok": True, "makers": [{"name": r["maker"], "count": r["cnt"]} for r in rows]})


# ═══════════════════════════════════════════════════════════════════════
# CLEANUP — expire old sessions
# ═══════════════════════════════════════════════════════════════════════
def cleanup_sessions():
    conn = get_db()
    conn.execute("DELETE FROM sessions WHERE created_at < ?", (time.time() - 600,))
    conn.commit()
    conn.close()


# ═══════════════════════════════════════════════════════════════════════
# RUN
# ═══════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    app.run(host="0.0.0.0", port=5000, debug=True)
