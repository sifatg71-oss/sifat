# -*- coding: utf-8 -*-
# language: Python 3.10+, file: guest_generator.py, target: Windows/Linux
# QURA XITERS GLORY — Guest ID Generator (proxy-aware, signature-correct)
# ---------------------------------------------------------------------------
# What this fixes vs. the old copy:
#   1. guest:register builds a fresh signed body per call and keeps its own
#      Session, so the datadome Set-Cookie from the first probe is reused
#      instead of a shared, burned cookie.
#   2. Every account can ride a different proxy (proxies.txt) — one IP per
#      guest ID, or a pool rotating under load.
#   3. token:grant carries the HMAC signature and the same session cookie.
#   4. 429 / 403 / 5xx rotate proxy + backoff instead of dying silently.
#   5. UID is extracted from every shape Garena has returned (data.uid,
#      data.account_id, bare uid, string uid).
# ---------------------------------------------------------------------------

import base64
import hashlib
import hmac
import json
import os
import random
import re
import string
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ==================== CONFIG ====================

CURRENT_DIR = os.path.dirname(os.path.abspath(sys.argv[0])) if not globals().get("__file__") \
    else os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(CURRENT_DIR, "accounts.json")
PROXIES_FILE = os.path.join(CURRENT_DIR, "proxies.txt")
COOKIES_FILE = os.path.join(CURRENT_DIR, "cookies.txt")


class Config:
    ACCOUNTS_FILE = ACCOUNTS_FILE
    PROXIES_FILE = PROXIES_FILE
    COOKIES_FILE = COOKIES_FILE

    API_HEX_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
    API_SECRET_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"

    AES_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    AES_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

    CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
    APP_ID = 100067
    RELEASE_VER = "OB55"
    GAME_VERSION = "1.132.21"
    GAME_VERSION_CODE = "2019121229"
    GA_SV = "1794926872"
    UNITY_VERSION = "2018.4.12f1"

    API_HOST = "100067.connect.garena.com"
    URL_GUEST_REGISTER = "https://100067.connect.garena.com/api/v2/oauth/guest:register"
    URL_TOKEN_GRANT = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
    URL_MAJOR_LOGIN = "https://loginbp.ppmainecoonghj.com/MajorLogin"
    URL_MAJOR_REGISTER = "https://loginbp.ppmainecoonghj.com/MajorRegister"
    URL_NEWBIE_CHOICE = "https://loginbp.ppmainecoonghj.com/ChooseNewbieChoice"
    URL_GETLOGIN_IND = "https://client.ind.freefiremobile.com/GetLoginData"

    REGION_LANG = {
        "BD": "bn", "IND": "hi", "PK": "ur", "SG": "en", "ID": "id",
        "ME": "ar", "CIS": "ru", "TH": "th", "EU": "en", "US": "en",
        "SAC": "es", "LK": "en", "VN": "vi", "BR": "pt", "NA": "en",
    }

    BRAND = "QURA XITERS GLORY"
    PASSWORD_PREFIX = "QURA XITERS GLORY"
    NICK_PREFIX = "QURA XITERS GLORY"

    REGISTER_RETRIES = 2
    REGISTER_BACKOFF = 0.5
    RATE_LIMIT_WAIT = 1.0         # base sleep when Garena answers 1006
    PROXY_COOLDOWN = 20.0          # seconds a proxy sits out after a 429
    REQUEST_TIMEOUT = 10.0


# Regional IP pools used inside the login proto (not routing IPs).
REGIONAL_IPS = {
    "BD": ["103.145.210.140", "103.191.178.178", "103.191.179.228", "103.205.180.12", "103.108.144.50"],
    "IND": ["103.212.144.10", "49.36.128.45", "106.51.72.18", "117.211.89.20"],
    "ME": ["178.130.120.15", "82.167.12.33", "212.100.220.14"],
    "SG": ["103.252.112.5", "118.189.15.22", "165.225.112.44"],
    "ID": ["103.10.66.12", "180.252.88.19", "114.124.200.55"],
    "PK": ["110.37.224.15", "182.185.120.25"],
}

REGIONAL_AREAS = {
    "BD": [("Dhaka", "A"), ("Chittagong", "B"), ("Rajshahi", "C"), ("Sylhet", "E"), ("Khulna", "D")],
    "IND": [("Mumbai", "A"), ("Delhi", "B"), ("Bangalore", "C"), ("Kolkata", "D")],
    "ME": [("Riyadh", "A"), ("Dubai", "B"), ("Jeddah", "C"), ("Cairo", "D")],
    "SG": [("Singapore", "A")],
    "ID": [("Jakarta", "A"), ("Surabaya", "B"), ("Bandung", "C")],
    "PK": [("Karachi", "A"), ("Lahore", "B"), ("Islamabad", "C")],
}

DEVICES = [
    ("Asus ASUS_AI2501_B", "Android OS 12 / API-31 (SP1A.210812.016.C2)", "Adreno (TM) 640", "OpenGL ES 3.2"),
    ("Redmi Note 12 Pro", "Android OS 13 / API-33 (TP1A.220624.014)", "Adreno (TM) 618", "OpenGL ES 3.2"),
    ("Samsung SM-M135F", "Android OS 13 / API-33 (TP1A.220624.014)", "Mali-G68", "OpenGL ES 3.2"),
    ("Realme RMX3630", "Android OS 12 / API-31 (SP1A.210812.016)", "Adreno (TM) 610", "OpenGL ES 3.2"),
    ("Vivo V2149", "Android OS 13 / API-33 (TP1A.220624.014)", "Adreno (TM) 642L", "OpenGL ES 3.2"),
    ("OnePlus CPH2411", "Android OS 13 / API-33 (TP1A.220624.014)", "Adreno (TM) 730", "OpenGL ES 3.2"),
    ("Poco M4 Pro 5G", "Android OS 12 / API-31 (SP1A.210812.016)", "Mali-G57 MC2", "OpenGL ES 3.2"),
]

USER_AGENTS = [
    "GarenaMSDK/4.0.44(Redmi Note 12 Pro;Android 13;bn;BD;app 1.132.21 2019121229;)",
    "GarenaMSDK/4.0.44(Samsung SM-M135F;Android 13;bn;BD;app 1.132.21 2019121229;)",
    "GarenaMSDK/4.0.44(Realme RMX3630;Android 12;bn;BD;app 1.132.21 2019121229;)",
    "GarenaMSDK/4.0.44(Vivo V2149;Android 13;en;BD;app 1.132.21 2019121229;)",
    "GarenaMSDK/4.0.44(OnePlus CPH2411;Android 13;en;BD;app 1.132.21 2019121229;)",
]

# Garena rate-limits guest:register per client fingerprint (User-Agent), so a
# rotating user agent lets us mint many guests per minute from one IP.
_UA_LANGS = ("en", "bn", "hi", "id", "ar", "th", "vi", "pt", "es", "ur", "ru")
_UA_REGIONS = ("BD", "IND", "ID", "PK", "SG", "ME", "TH", "VN", "BR", "US",
               "CIS", "SAC", "LK", "NA", "EG", "MY")
_UA_ANDROIDS = ("Android 10", "Android 11", "Android 12", "Android 13", "Android 14")
_UA_BUILDS = ("2019121229", "2019121220", "2019121207", "2019121196")


def _synthesize_ua() -> str:
    model = random.choice(DEVICES)[0]
    return (
        f"GarenaMSDK/4.0.44({model};{random.choice(_UA_ANDROIDS)};"
        f"{random.choice(_UA_LANGS)};{random.choice(_UA_REGIONS)};"
        f"app 1.132.21 {random.choice(_UA_BUILDS)};)"
    )


class _UARotator:
    """Hands out unique User-Agents and never reuses one for `cooldown` sec."""

    def __init__(self, cooldown: float = 75.0):
        self._lock = threading.Lock()
        self._last: Dict[str, float] = {}
        self._cooldown = float(cooldown)

    def next(self) -> str:
        with self._lock:
            now = time.time()
            for _ in range(60):
                ua = _synthesize_ua()
                if self._last.get(ua, 0.0) + self._cooldown <= now:
                    self._last[ua] = now
                    return ua
            # every sampled UA still cooling down — take the oldest one
            if self._last:
                ua = min(self._last, key=self._last.get)
                self._last[ua] = now
                return ua
            ua = _synthesize_ua()
            self._last[ua] = now
            return ua


UA_ROTATOR = _UARotator()

FIELD_22 = bytes.fromhex(
    "47475245010101006d020000b260ee08e1f86b4c57f9c70f86bba26ed5d1436bcf52e142db3249d905eded757764991ca31a8373cdd26eab"
    "91b80f3f1f6f262f4f10b895d7b6937ddba30a27197453890e9da49373f736c679b8254e2f8e1623e91084a5fdd5374fe478ff99e010834553fddeb"
    "0bec4018d142e49df9bb236675b67e852f92a43586f7a7d4d0d7a197a1d4da32714dab4d069ad53214e2c33b3877420a12459738c4c619cbd815fa8"
    "78bbd104776bb3e1ac7818d5397b04a666ac57f682763ff2df31bc2f846ddc7904f3dce1bda0c4b01f9698e9166f98c84f92640abe3f6317834a42e"
    "5c12573b46842c1a6ea8fe6ca9c006dca48a2087e1f983dfb5692771e4a0b15b337ad669b1d08b40862b176bace5331b49a767375b1a8469012aa70"
    "a67b55fe71b72478201d0b3ac7269c064c960361e92ee7ba8a42cc6b582bf9b965fb388fa9172ad44c4b073ac23c02080a6bcd106b691ffdf4c7cf7"
    "1e42f2063fcf196e9bddc5e85be1fe5048eb1b31b460efbb46d76195eef9904c4cba326f2e17ff51fec17dd965aa06dadd4ab07d6966e4a7c38e8af"
    "d66dfde56c872bb87516a8f7313c797e4d80e5ad4a5f7afad95c1e0449254adae052e71a3fb98399f93ab30848e0d23252dd45e6fd41bc5fa7303df"
    "b846a8fd713a0032a0b0ae96dfba1bbe41d20abd8099e2cb7fccc329d25bd153029139ef05d090a5093ea557693c0a8d491395b8a23ca844b3887dd"
    "5dfc29ac06f4b9be87883a793211b973465e2644c4f5de02b8ab01571401203fc2740423826858cc6da0194c195d27aac4ec4b9d23d506c1501d064"
    "40aca3fc180926d75d4a004d3dff21eb4ea1e8c86e6c9627248eff953e1d192d5c8efc006a7e512388ef2ebdb72ee3ad42d719f28e8f994e12ebf4c"
    "79f2ffe3abd7408ccd2236a7b89b2606247a732c10c4"
)
KEYSTREAM = bytes([0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
                   0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30])

_VERSION_CONFIG_CACHE: Dict[str, Tuple[str, str, str, str, str]] = {}
_VERCFG_SIGN_CACHE: Dict[str, str] = {}
DEFAULT_VERCFG_SIGN = "1.ca0297f5195a4bdf"


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ==================== PROTOBUF HELPERS ====================

def encode_varint(n: int) -> bytes:
    if n < 0:
        return b""
    out = bytearray()
    while True:
        towrite = n & 0x7F
        n >>= 7
        if n:
            out.append(towrite | 0x80)
        else:
            out.append(towrite)
            break
    return bytes(out)


def decode_varint(data: bytes, offset: int) -> Tuple[Optional[int], int]:
    result = 0
    shift = 0
    while offset < len(data):
        b = data[offset]
        offset += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, offset
        shift += 7
        if shift > 64:
            return None, offset
    return None, offset


def decode_protobuf_dict(data: bytes) -> dict:
    result: Dict[str, Any] = {}
    offset = 0
    while offset < len(data):
        tag, offset = decode_varint(data, offset)
        if tag is None:
            break
        wire_type = tag & 0x07
        field_num = str(tag >> 3)
        if wire_type == 0:
            val, offset = decode_varint(data, offset)
            result[field_num] = {"type": "int", "data": val}
        elif wire_type == 2:
            length, offset = decode_varint(data, offset)
            if length is None or offset + length > len(data):
                break
            val_bytes = data[offset:offset + length]
            offset += length
            try:
                result[field_num] = {"type": "str", "data": val_bytes.decode("utf-8")}
            except Exception:
                result[field_num] = {"type": "bytes", "data": val_bytes}
        else:
            break
    return result


def create_proto(fields: Dict[Any, Any]) -> bytes:
    buf = bytearray()
    for fn in sorted(int(k) for k in fields.keys()):
        value = fields[fn] if fn in fields else fields.get(str(fn))
        if value is None:
            continue
        if isinstance(value, bool):
            buf.extend(encode_varint((fn << 3) | 0))
            buf.extend(encode_varint(int(value)))
        elif isinstance(value, int):
            buf.extend(encode_varint((fn << 3) | 0))
            buf.extend(encode_varint(value))
        elif isinstance(value, str):
            enc = value.encode("utf-8")
            buf.extend(encode_varint((fn << 3) | 2))
            buf.extend(encode_varint(len(enc)))
            buf.extend(enc)
        elif isinstance(value, (bytes, bytearray)):
            buf.extend(encode_varint((fn << 3) | 2))
            buf.extend(encode_varint(len(value)))
            buf.extend(value)
        elif isinstance(value, dict):
            sub = create_proto(value)
            buf.extend(encode_varint((fn << 3) | 2))
            buf.extend(encode_varint(len(sub)))
            buf.extend(sub)
    return bytes(buf)


_FIELD_102_BYTES = create_proto({8: 3602980918476556118})
DEVICES_FILE = os.path.join(CURRENT_DIR, "devices.json")


# ==================== PROXY POOL ====================

def _normalize_proxy(raw: str) -> Optional[str]:
    """Accept host:port, host:port:user:pass, user:pass@host:port, scheme://..."""
    raw = raw.strip()
    if not raw or raw.startswith("#"):
        return None
    if "://" in raw:
        return raw

    parts = raw.split(":")
    if len(parts) == 2 and parts[1].isdigit():
        return f"http://{parts[0]}:{parts[1]}"
    if len(parts) == 4 and parts[1].isdigit():
        host, port, user, pwd = parts
        return f"http://{quote(user, safe='')}:{quote(pwd, safe='')}@{host}:{port}"
    if "@" in raw:
        return f"http://{raw}"
    return None


def load_proxies(path: Optional[str] = None) -> List[str]:
    """Read proxies from file + PROXIES env var. Format: one proxy per line."""
    out: List[str] = []
    p = path or Config.PROXIES_FILE
    if p and os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    norm = _normalize_proxy(line)
                    if norm:
                        out.append(norm)
        except Exception:
            pass
    for line in os.environ.get("PROXIES", "").replace(";", "\n").replace(",", "\n").splitlines():
        norm = _normalize_proxy(line)
        if norm and norm not in out:
            out.append(norm)
    return out


class ProxyPool:
    """Round-robin proxy provider with per-proxy cooldown after rate limits."""

    def __init__(self, proxies: Optional[List[str]] = None, cooldown: float = Config.PROXY_COOLDOWN):
        self._lock = threading.Lock()
        raw = proxies if proxies is not None else load_proxies()
        cleaned: List[str] = []
        for p in raw:
            if not p:
                continue
            norm = p if "://" in p else _normalize_proxy(p)
            if norm:
                cleaned.append(norm)
        self._proxies = cleaned
        self._index = 0
        self._cooldown = cooldown
        self._blocked_until: Dict[str, float] = {}
        self.used = 0

    def __bool__(self) -> bool:
        return bool(self._proxies)

    def __len__(self) -> int:
        return len(self._proxies)

    def next(self) -> Optional[Dict[str, str]]:
        if not self._proxies:
            return None
        with self._lock:
            now = time.time()
            for _ in range(len(self._proxies)):
                proxy = self._proxies[self._index % len(self._proxies)]
                self._index += 1
                if self._blocked_until.get(proxy, 0) <= now:
                    self.used += 1
                    return {"http": proxy, "https": proxy}
            # everything cooling down — take the one that clears first
            proxy = min(self._proxies, key=lambda p: self._blocked_until.get(p, 0))
            self.used += 1
            return {"http": proxy, "https": proxy}

    def mark_rate_limited(self, proxies: Optional[Dict[str, str]]) -> None:
        if not proxies:
            return
        proxy = proxies.get("https") or proxies.get("http")
        if not proxy:
            return
        with self._lock:
            self._blocked_until[proxy] = time.time() + self._cooldown

    def mark_dead(self, proxies: Optional[Dict[str, str]]) -> None:
        if not proxies:
            return
        proxy = proxies.get("https") or proxies.get("http")
        if not proxy:
            return
        with self._lock:
            if proxy in self._proxies:
                self._proxies.remove(proxy)


# ==================== SESSION / COOKIES ====================

def _read_cookie_file(path: Optional[str] = None) -> str:
    """cookies.txt: either a raw Cookie header line or 'datadome=...' lines."""
    p = path or Config.COOKIES_FILE
    if not p or not os.path.exists(p):
        return ""
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            lines = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
        return "; ".join(lines)
    except Exception:
        return ""


def make_session(proxy: Optional[Dict[str, str]] = None,
                 cookie_header: str = "") -> requests.Session:
    s = requests.Session()
    s.verify = False
    s.trust_env = False
    if proxy:
        s.proxies.update(proxy)
    if cookie_header:
        try:
            s.headers["Cookie"] = cookie_header
        except Exception:
            pass
    s.headers.update({
        "Connection": "Keep-Alive",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
    })
    return s


def _warm_datadome(session: requests.Session, proxy: Optional[Dict[str, str]],
                   timeout: float = 4.0) -> None:
    """Optional first contact for a datadome cookie.

    Off by default: the known-good fast generator talks straight to
    guest:register and that extra GET only spends the same IP budget.
    Enable with KZ_DATADOME_WARM=1 if Garena ever starts answering 403.
    """
    if str(os.environ.get("KZ_DATADOME_WARM", "0")).strip().lower() not in (
        "1", "true", "yes", "on"
    ):
        return
    if session.cookies.get("datadome"):
        return
    try:
        session.get(f"https://{Config.API_HOST}/", timeout=timeout, verify=False)
    except Exception:
        pass


def _harvest_cookies(session: requests.Session, response: requests.Response) -> None:
    try:
        for cookie in response.cookies:
            session.cookies.set_cookie(cookie)
    except Exception:
        pass


# ==================== CORE GUEST API ====================

def sign_payload(payload: str) -> str:
    return hmac.new(Config.API_SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()


def _api_headers(user_agent: Optional[str] = None, signature: Optional[str] = None,
                 extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    # Wire format matches the known-good RCX generator byte-for-byte:
    # only these 6 headers, fixed X-GA-SV. Extra headers made Garena's edge
    # throttle the IP sooner, so they are deliberately not sent.
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": user_agent or UA_ROTATOR.next(),
        "X-GA-SV": Config.GA_SV,
        "ReleaseVersion": Config.RELEASE_VER,
    }
    if signature:
        headers["Authorization"] = f"Signature {signature}"
    if extra:
        headers.update(extra)
    return headers


def _extract_uid(payload: Any) -> Optional[int]:
    """Pull a uid out of every response shape seen in the wild."""
    if payload is None:
        return None
    if isinstance(payload, (int, str)) and str(payload).strip().isdigit():
        return int(str(payload).strip())
    if isinstance(payload, dict):
        for key in ("uid", "user_id", "account_id"):
            val = payload.get(key)
            if isinstance(val, (int, str)) and str(val).strip().isdigit():
                return int(str(val).strip())
        for key in ("data", "result", "account"):
            if key in payload:
                found = _extract_uid(payload[key])
                if found:
                    return found
    if isinstance(payload, list):
        for item in payload:
            found = _extract_uid(item)
            if found:
                return found
    return None


def _response_reason(response: requests.Response) -> str:
    try:
        body = response.json()
        if isinstance(body, dict):
            msg = body.get("message") or body.get("msg") or body.get("error")
            code = body.get("code")
            if msg or code is not None:
                return f"api_{code}:{msg}" if msg else f"api_{code}"
    except Exception:
        pass
    text = (response.text or "").strip().replace("\n", " ")
    return f"HTTP_{response.status_code}:{text[:80]}"


def register_guest(password: Optional[str] = None,
                   proxy: Optional[Dict[str, str]] = None,
                   session: Optional[requests.Session] = None,
                   cookie_header: Optional[str] = None,
                   region: str = "BD",
                   retries: int = Config.REGISTER_RETRIES,
                   timeout: float = Config.REQUEST_TIMEOUT) -> Dict[str, Any]:
    """Create one guest identity.

    Returns {ok, uid, password, session, proxy, reason}. The session is handed
    back so token grant can reuse the exact datadome cookie that registered.
    """
    password = password or generate_password()
    own_session = session is None
    s = session or make_session(proxy, cookie_header if cookie_header is not None else _read_cookie_file())
    proxy = proxy or (s.proxies or None)
    last_reason = "unknown"

    _warm_datadome(s, proxy)

    for attempt in range(max(1, retries)):
        body = {"app_id": Config.APP_ID, "client_type": 2, "password": password, "source": 2}
        text = json.dumps(body, separators=(",", ":"))
        headers = _api_headers(signature=sign_payload(text))
        try:
            r = s.post(Config.URL_GUEST_REGISTER, headers=headers, data=text,
                       proxies=proxy, timeout=timeout, verify=False)
        except requests.RequestException as exc:
            last_reason = f"req:{type(exc).__name__}"
            time.sleep(min(0.4 + attempt * 0.4, 1.6))
            continue

        _harvest_cookies(s, r)

        if r.status_code == 200:
            try:
                payload = r.json()
            except Exception:
                last_reason = "bad_json"
                time.sleep(0.15)
                continue
            if isinstance(payload, dict) and payload.get("code") not in (0, None, "0"):
                last_reason = _response_reason(r)
                # 1006 = fingerprint/rate limit. The next attempt is sent with
                # a fresh User-Agent, which has its own quota bucket.
                if str(payload.get("code")) == "1006" or "too_many" in str(last_reason):
                    if attempt < max(1, retries) - 1:
                        time.sleep(random.uniform(0.1, 0.35))
                        continue
                    break
                # name/password style rejections won't heal on retry — bail out
                if payload.get("code") in (1001, 1002, 1003, 1004):
                    break
                time.sleep(0.2)
                continue
            uid = _extract_uid(payload)
            if uid:
                return {"ok": True, "uid": uid, "password": password,
                        "session": s, "proxy": proxy, "raw": payload}
            last_reason = "no_uid"
            time.sleep(0.15)
            continue

        last_reason = _response_reason(r)
        if r.status_code in (401, 403):
            # datadome usually sets the cookie on the rejection itself
            if attempt == 0:
                time.sleep(0.3)
                continue
        if r.status_code == 429:
            if attempt < max(1, retries) - 1:
                time.sleep(random.uniform(0.1, 0.35))
                continue
            break
        if r.status_code >= 500:
            time.sleep(min(0.4 * (attempt + 1), 1.2))
            continue
        break

    if own_session:
        try:
            s.close()
        except Exception:
            pass
    return {"ok": False, "password": password, "reason": last_reason,
            "proxy": proxy, "session": None}


def grant_guest_token(uid: int, password: str,
                      session: Optional[requests.Session] = None,
                      proxy: Optional[Dict[str, str]] = None,
                      device_id: Optional[str] = None,
                      region: str = "BD",
                      retries: int = 3,
                      timeout: float = Config.REQUEST_TIMEOUT) -> Dict[str, Any]:
    """Exchange uid+password for {open_id, access_token}. Signature is required."""
    own_session = session is None
    s = session or make_session(proxy, _read_cookie_file())
    proxy = proxy or (s.proxies or None)
    device_id = device_id or f"Google|{uuid.uuid4()}"
    last_reason = "unknown"

    _warm_datadome(s, proxy)

    for attempt in range(max(1, retries)):
        body = {
            "client_id": Config.APP_ID,
            "client_secret": Config.CLIENT_SECRET,
            "client_type": 2,
            "device_id": device_id,
            "password": password,
            "response_type": "token",
            "uid": int(uid),
        }
        text = json.dumps(body, separators=(",", ":"))
        headers = _api_headers(signature=sign_payload(text))
        try:
            r = s.post(Config.URL_TOKEN_GRANT, headers=headers, data=text,
                       proxies=proxy, timeout=timeout, verify=False)
        except requests.RequestException as exc:
            last_reason = f"req:{type(exc).__name__}"
            time.sleep(0.25)
            continue

        _harvest_cookies(s, r)

        if r.status_code == 200:
            try:
                payload = r.json()
            except Exception:
                last_reason = "bad_json"
                time.sleep(0.15)
                continue
            data = payload.get("data") if isinstance(payload, dict) else None
            if isinstance(data, dict) and data.get("access_token") and data.get("open_id"):
                return {"ok": True, "open_id": data["open_id"],
                        "access_token": data["access_token"],
                        "platform": data.get("platform", 4),
                        "device_id": device_id, "raw": payload}
            last_reason = _response_reason(r)
            time.sleep(0.15)
            continue

        last_reason = _response_reason(r)
        if r.status_code == 429:
            time.sleep(min(0.6 * (attempt + 1), 2.5))
            continue
        if r.status_code >= 500:
            time.sleep(0.4)
            continue
        break

    if own_session:
        try:
            s.close()
        except Exception:
            pass
    return {"ok": False, "reason": last_reason, "device_id": device_id}


def generate_guest_ids(count: int = 10, region: str = "BD", threads: int = 4,
                       proxy_pool: Optional[ProxyPool] = None,
                       proxies: Optional[List[str]] = None,
                       stop_evt: Optional[threading.Event] = None,
                       fetch_token: bool = True,
                       callback=None) -> List[Dict[str, Any]]:
    """Generate `count` guest identities across `threads`, one proxy per lane."""
    pool = proxy_pool or (ProxyPool(proxies) if proxies else ProxyPool())
    results: List[Dict[str, Any]] = []
    results_lock = threading.Lock()
    target = max(1, int(count))
    max_attempts = max(target * 6, 20)
    attempts = {"n": 0}
    attempts_lock = threading.Lock()

    def worker(tid: int) -> None:
        fail_streak = 0
        while True:
            if stop_evt is not None and stop_evt.is_set():
                return
            with results_lock:
                if len(results) >= target:
                    return
            with attempts_lock:
                if attempts["n"] >= max_attempts:
                    return
                attempts["n"] += 1

            lane_proxy = pool.next() if pool else None
            try:
                reg = register_guest(proxy=lane_proxy, region=region)
            except Exception as _exc:
                reg = {"ok": False, "reason": f"exception:{type(_exc).__name__}"}
            if not reg.get("ok"):
                fail_streak += 1
                if lane_proxy:
                    pool.mark_rate_limited(lane_proxy)
                    time.sleep(random.uniform(0.2, 0.9))
                else:
                    time.sleep(min(2.0 * (2 ** min(fail_streak, 4)), 30.0)
                               + random.uniform(0, 2.0))
                if callback:
                    callback(f"[{tid}] register failed · {reg.get('reason')}")
                continue
            fail_streak = 0

            record = {
                "uid": int(reg["uid"]),
                "password": reg["password"],
                "region": str(region).upper(),
                "date_created": now_str(),
                "proxy": (lane_proxy or {}).get("https", "direct"),
            }

            if fetch_token:
                tok = grant_guest_token(reg["uid"], reg["password"],
                                        session=reg.get("session"), proxy=lane_proxy)
                if tok.get("ok"):
                    record["open_id"] = tok["open_id"]
                    record["access_token"] = tok["access_token"]
                elif callback:
                    callback(f"[{tid}] uid {reg['uid']} · token grant failed ({tok.get('reason')})")

            try:
                reg["session"].close()
            except Exception:
                pass

            with results_lock:
                if len(results) >= target:
                    return
                results.append(record)
                n = len(results)
            _save_account_record(record)
            if callback:
                callback(f"✅ [{n}/{target}] uid {record['uid']} · {record['region']}"
                         + (f" · open_id {record['open_id'][:10]}..." if record.get("open_id") else ""))

    worker_count = 1 if not pool else max(1, min(threads, target))
    workers = [threading.Thread(target=worker, args=(i + 1,), daemon=True)
               for i in range(worker_count)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()

    return results[:target]


# ==================== NAMES / PASSWORDS ====================

NAME_MAX_LEN = 12  # Free Fire nickname hard limit


def generate_random_name(prefix: str = "QURA XITERS GLORY") -> str:
    """RCX-style name: short brand tag + underscore + 5 random chars (<=12)."""
    raw = (prefix or Config.NICK_PREFIX or "QURA").strip().rstrip("_")
    tag = "".join(ch for ch in raw.upper() if ch.isalnum()) or "QURA"
    tag = tag[:max(1, NAME_MAX_LEN - 6)]
    suffix = "".join(random.choices(string.ascii_uppercase + string.digits, k=5))
    return f"{tag}_{suffix}"[:NAME_MAX_LEN]


def generate_password() -> str:
    return hashlib.sha256((str(uuid.uuid4()) + str(time.time())).encode()).hexdigest().upper()


# ==================== VERSION CONFIG ====================

def fetch_version_config(region: str = "BD",
                         session: Optional[requests.Session] = None) -> Tuple[str, str, str, str, str]:
    reg = region.upper()
    if reg in _VERSION_CONFIG_CACHE:
        return _VERSION_CONFIG_CACHE[reg]

    app_version = "1.132.21"
    lang = Config.REGION_LANG.get(reg, "en")
    url = (
        f"https://version.ggwhitehawk.com/live/ver.php?version={app_version}"
        f"&lang={lang}&device=android&channel=android&appstore=googleplay"
        f"&region={reg}&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
    )
    s = session or requests.Session()
    res = ("OB55", "1.132.21", "https://loginbp.ppmainecoonghj.com/",
           "https://ffmconnect.ppmainecoonghj.com", app_version)
    try:
        r = s.get(url, timeout=5, verify=False)
        if r.status_code == 200:
            j = r.json()
            server_url = j.get("server_url") or "https://loginbp.ppmainecoonghj.com/"
            remote_version = j.get("remote_version") or "1.132.21"
            latest_release = j.get("latest_release_version") or "OB55"
            gops = [u.strip() for u in j.get("gop_url", "").split(";") if u.strip()]
            gop_1 = gops[0] if gops else "https://ffmconnect.ppmainecoonghj.com"
            if j.get("vercfg_sign"):
                _VERCFG_SIGN_CACHE[reg] = str(j["vercfg_sign"])
            res = (latest_release, remote_version, server_url, gop_1, app_version)
    except Exception:
        pass

    _VERSION_CONFIG_CACHE[reg] = res
    return res


_REAL_CLIENT_PROFILE = {
    8:  "Android OS 10 / API-29 (QQ3A.200805.001/135998ea76)",
    9:  "Handheld",
    12: 1666,
    13: 750,
    14: "400",
    15: "ARM64 FP ASIMD AES | 2304 | 8",
    16: 5602,
    17: "Adreno (TM) 618",
    18: "OpenGL ES 3.2 V@415.0 (GIT@29668c6, I386ada412e, 1599643163) (Date:09/09/20)",
    24: "Handheld",
    25: "Xiaomi POCO X3",
    57: "7428b253defc164018c604a1ebbfebdf",
    60: 107339,
    61: 98183,
    62: 2477,
    63: 673,
    64: 98311,
    65: 107339,
    66: 98311,
    67: 107339,
    74: "/data/app/com.dts.freefireth-cXks8_q21Wm61sLpm1Mwkw==/lib/arm64",
    77: "b8e0cd5e295eee42f5860d3c86e483dd|/data/app/com.dts.freefireth-cXks8_q21Wm61sLpm1Mwkw==/base.apk",
    90: "Mymensingh",
    91: "H",
    94: "KqsHTwUcsotzm7T5wpHoa7zprR/0nb96MPMDflVhet3xaqMVtM9nR8cyff0bn0DL/AqN+M57YFwW+60+kUocBgoAwICMqslgRX9NHghmHqoVcF9O",
    96: '{"cur_rate":[50,30,60,90,120],"support_etc2":false}',
    104: 25589,
    105: 1,
    106: "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|a4332cb1c1a84e51dd77441e4856ed5a",
    107: DEFAULT_VERCFG_SIGN,
}


def build_login_and_data_payloads(
    access_token: str, open_id: str, platform: Any, game_version: str,
    lang_code: str = "en", region: str = "BD", client_ip: Optional[str] = None,
    device_id: Optional[str] = None, device_profile: Optional[Dict[str, Any]] = None,
) -> Tuple[bytes, bytes]:
    device_id = device_id or f"Google|{uuid.uuid4()}"
    plat_str = str(platform)
    plat_int = int(platform) if str(platform).isdigit() else 4
    now_val = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    reg_upper = region.upper()
    if not client_ip or client_ip == "direct":
        client_ip = random.choice(REGIONAL_IPS.get(reg_upper, REGIONAL_IPS["BD"]))

    major_login = dict(_REAL_CLIENT_PROFILE)
    area_city, area_state = random.choice(REGIONAL_AREAS.get(reg_upper, REGIONAL_AREAS["BD"]))
    major_login[90] = area_city
    major_login[91] = area_state
    major_login[107] = _VERCFG_SIGN_CACHE.get(reg_upper, DEFAULT_VERCFG_SIGN)
    if isinstance(device_profile, dict):
        if device_profile.get("system_software"):
            major_login[8] = str(device_profile["system_software"])
        if device_profile.get("gpu_renderer"):
            major_login[17] = str(device_profile["gpu_renderer"])
        if device_profile.get("gpu_version"):
            major_login[18] = str(device_profile["gpu_version"])
        if device_profile.get("model"):
            major_login[25] = str(device_profile["model"])
    major_login.update({
        3: now_val, 4: "free fire",
        5: 1 if plat_str in ("1", "4") else plat_int,
        7: str(game_version), 11: "WIFI", 19: device_id, 20: client_ip,
        21: lang_code, 22: str(open_id), 23: plat_str, 29: str(access_token),
        30: 1, 42: "WIFI", 73: 2, 76: 1, 78: 3, 79: 2, 81: "64",
        83: "2019121229", 85: 3, 86: "OpenGLES2", 87: 4095, 88: plat_int,
        92: random.randint(5000, 9000), 93: "android", 95: 111207,
        97: 1, 98: 1, 99: plat_str, 100: plat_str, 102: _FIELD_102_BYTES,
    })

    get_login_data = dict(major_login)
    get_login_data[99] = "0"
    get_login_data[103] = 1

    cipher1 = AES.new(Config.AES_KEY, AES.MODE_CBC, Config.AES_IV)
    enc_ml = cipher1.encrypt(pad(create_proto(major_login), AES.block_size))

    cipher2 = AES.new(Config.AES_KEY, AES.MODE_CBC, Config.AES_IV)
    enc_ld = cipher2.encrypt(pad(create_proto(get_login_data), AES.block_size))

    return enc_ml, enc_ld


# ==================== ACCOUNT RECORD ====================

_FILE_LOCK = threading.Lock()
_DEVICES_CACHE: Dict[str, Any] = {}
_DEVICES_LOADED = [False]


def _save_account_record(data: Dict[str, Any], output_filename: Optional[str] = None) -> None:
    filename = output_filename or Config.ACCOUNTS_FILE
    with _FILE_LOCK:
        existing: List[dict] = []
        if os.path.exists(filename):
            try:
                with open(filename, "r", encoding="utf-8") as f:
                    content = json.load(f)
                    if isinstance(content, list):
                        existing = content
            except Exception:
                existing = []
        for acc in existing:
            if str(acc.get("uid")) == str(data.get("uid")):
                return
        existing.append(data)
        tmp = filename + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(existing, f, indent=2, ensure_ascii=False)
            os.replace(tmp, filename)
        except Exception:
            try:
                with open(filename, "w", encoding="utf-8") as f:
                    json.dump(existing, f, indent=2, ensure_ascii=False)
            except Exception:
                pass


def _save_device_entry(uid_key: str, device_id: str, client_ip: str,
                       dev_tuple: Optional[Tuple[str, str, str, str]] = None) -> None:
    model, sys_sw, gpu_r, gpu_v = dev_tuple or random.choice(DEVICES)
    brand = model.split()[0] if model else "Xiaomi"
    with _FILE_LOCK:
        try:
            if not _DEVICES_LOADED[0]:
                if os.path.exists(DEVICES_FILE):
                    with open(DEVICES_FILE, "r", encoding="utf-8") as f:
                        d = json.load(f)
                        if isinstance(d, dict):
                            _DEVICES_CACHE.update(d)
                _DEVICES_LOADED[0] = True
            _DEVICES_CACHE[str(uid_key)] = {
                "unique_device_id": device_id, "client_ip": client_ip, "brand": brand,
                "model": model, "gpu_renderer": gpu_r, "gpu_version": gpu_v,
                "system_software": sys_sw,
            }
            tmp = DEVICES_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(_DEVICES_CACHE, f, separators=(",", ":"))
            os.replace(tmp, DEVICES_FILE)
        except Exception:
            pass


# ==================== CLIENT (full account flow) ====================

class GarenaClient:
    def __init__(self, session: Optional[requests.Session] = None,
                 proxy: Optional[Dict[str, str]] = None):
        self.proxy = proxy
        self.session = session or make_session(proxy, _read_cookie_file())

    def register_account(self, password: str, gop_url: str, app_version: str,
                         retries: int = 2) -> Optional[int]:
        res = register_guest(password, proxy=self.proxy, session=self.session, retries=retries)
        return int(res["uid"]) if res.get("ok") else None

    def grant_token(self, uid: int, password: str, gop_url: str, app_version: str,
                    retries: int = 3) -> Optional[Dict[str, Any]]:
        res = grant_guest_token(uid, password, session=self.session, proxy=self.proxy, retries=retries)
        if not res.get("ok"):
            return None
        return {"open_id": res["open_id"], "access_token": res["access_token"],
                "platform": res.get("platform", 4), "device_id": res.get("device_id")}

    def major_register(self, release_v: str, access_token: str, open_id: str, name: str,
                       game_version: str, login_url: str, lang: str = "en") -> bool:
        url = f"{login_url.rstrip('/')}/MajorRegister"
        field14 = bytes(ord(c) ^ KEYSTREAM[i % 32] for i, c in enumerate(open_id))
        fields = {
            1: name, 2: access_token, 3: open_id, 5: 102000007, 6: 4, 7: 1,
            13: 1, 14: field14, 15: lang, 16: 2, 20: game_version, 21: 1, 22: FIELD_22,
        }
        proto = create_proto(fields)
        cipher = AES.new(Config.AES_KEY, AES.MODE_CBC, Config.AES_IV)
        payload = cipher.encrypt(pad(proto, AES.block_size))
        hdrs = {
            "Accept": "*/*", "Accept-Encoding": "deflate, gzip", "Authorization": "Bearer ",
            "Content-Type": "application/x-www-form-urlencoded", "ReleaseVersion": str(release_v),
            "User-Agent": f"UnityPlayer/{Config.UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1", "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": Config.UNITY_VERSION,
        }
        for _ in range(2):
            try:
                resp = self.session.post(url, headers=hdrs, data=payload,
                                         proxies=self.proxy, verify=False, timeout=8)
                if resp.status_code == 200:
                    return True
            except Exception:
                time.sleep(0.1)
        return False

    def major_login(self, payload: bytes, login_url: str, release_version: str,
                    retries: int = 3) -> Optional[Dict[str, Any]]:
        url = f"{login_url.rstrip('/')}/MajorLogin"
        hdrs = {
            "Host": Config.API_HOST if False else "loginbp.ppmainecoonghj.com",
            "Accept": "*/*", "Accept-Encoding": "deflate, gzip", "Authorization": "Bearer ",
            "Content-Type": "application/x-www-form-urlencoded", "ReleaseVersion": release_version,
            "User-Agent": f"UnityPlayer/{Config.UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1", "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": Config.UNITY_VERSION,
        }
        for _ in range(retries):
            try:
                resp = self.session.post(url, headers=hdrs, data=payload,
                                         proxies=self.proxy, verify=False, timeout=8)
                if resp.status_code != 200 or len(resp.content) < 40:
                    continue
                if b"Protection Bypass" in resp.content or b"account banned" in resp.content.lower():
                    return None
                best, best_score, best_off = None, -1, 0
                for offset in [0, 64, 48, 32, 80, 16, 128, 8, 96, 60, 56, 40, 24, 20, 12, 4]:
                    if offset >= len(resp.content):
                        continue
                    cand = decode_protobuf_dict(resp.content[offset:])
                    if not cand:
                        continue
                    keys = set(cand.keys())
                    has_jwt = 8 in keys or "8" in keys
                    has_url = 10 in keys or "10" in keys
                    score = len(cand) + (100 if has_jwt else 0) + (50 if has_url else 0)
                    if score > best_score:
                        best, best_score, best_off = cand, score, offset
                    if has_jwt and has_url:
                        break
                if best and ((8 in best) or ("8" in best)):
                    best["__RAW_HEX__"] = resp.content.hex()
                    best["__OFFSET__"] = best_off
                    return best
            except Exception:
                time.sleep(0.05)
        return None

    def choose_region(self, region: str, jwt_token: str, login_url: str,
                      release_version: str) -> bool:
        url = f"{login_url.rstrip('/')}/ChooseRegion"
        proto = create_proto({1: region.upper()})
        cipher = AES.new(Config.AES_KEY, AES.MODE_CBC, Config.AES_IV)
        payload = cipher.encrypt(pad(proto, AES.block_size))
        hdrs = {
            "Accept-Encoding": "gzip", "Authorization": f"Bearer {jwt_token}",
            "Connection": "Keep-Alive", "Content-Type": "application/x-www-form-urlencoded",
            "ReleaseVersion": release_version,
            "User-Agent": f"UnityPlayer/{Config.UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1", "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": Config.UNITY_VERSION,
        }
        try:
            r = self.session.post(url, data=payload, headers=hdrs,
                                  proxies=self.proxy, verify=False, timeout=6)
            return r.status_code == 200
        except Exception:
            return False

    def choose_newbie_choice(self, access_token: str, jwt_token: str, login_url: str,
                             release_version: str) -> bool:
        auth_token = jwt_token or access_token
        proto = create_proto({1: 1, 2: 1, 3: 1})
        cipher = AES.new(Config.AES_KEY, AES.MODE_CBC, Config.AES_IV)
        payload = cipher.encrypt(pad(proto, AES.block_size))
        url = f"{login_url.rstrip('/')}/ChooseNewbieChoice"
        hdrs = {
            "User-Agent": f"UnityPlayer/{Config.UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {auth_token}", "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())), "ReleaseVersion": str(release_version),
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": Config.UNITY_VERSION,
        }
        try:
            r = self.session.post(url, headers=hdrs, data=payload,
                                  proxies=self.proxy, verify=False, timeout=6)
            return r.status_code == 200
        except Exception:
            return False

    def get_login_data(self, payload: bytes, jwt_token: str, server_url: str,
                       release_version: str) -> Optional[Dict[str, Any]]:
        url = f"{server_url.rstrip('/')}/GetLoginData"
        hdrs = {
            "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {jwt_token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "ReleaseVersion": str(release_version),
            "User-Agent": f"UnityPlayer/{Config.UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1", "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": Config.UNITY_VERSION, "X-EP-Counter": "1",
        }
        try:
            resp = self.session.post(url, headers=hdrs, data=payload,
                                     proxies=self.proxy, verify=False, timeout=10)
            if resp.status_code != 200 or len(resp.content) < 50:
                return None
            for off in [0, 64, 48, 32, 16, 8, 4]:
                if off >= len(resp.content):
                    continue
                cand = decode_protobuf_dict(resp.content[off:])
                if cand and any(k in cand for k in ("6", "7")):
                    return cand
            return None
        except Exception:
            return None


class AccountGenerator:
    """Full flow: guest register → token grant → MajorRegister → MajorLogin.

    Pass proxy_pool=ProxyPool([...]) or proxies=[...] to spread accounts over
    separate IPs. Without proxies every lane retries on the direct IP.
    """

    @classmethod
    def create_one(
        cls,
        region: str = "BD",
        prefix: str = "QURA XITERS GLORY",
        session: Optional[requests.Session] = None,
        custom_password: Optional[str] = None,
        output_filename: Optional[str] = None,
        active_mode: bool = True,
        proxy: Optional[Dict[str, str]] = None,
    ) -> Optional[Dict[str, Any]]:
        api = GarenaClient(session, proxy=proxy)

        def _gd(rj, k):
            if not rj:
                return None
            v = rj.get(str(k))
            if isinstance(v, dict) and "data" in v:
                return v["data"]
            if k in rj and not isinstance(rj[k], dict):
                return rj[k]
            if isinstance(v, dict):
                return v.get("data")
            return None

        release_v, game_version, login_url, gop_url, app_version = fetch_version_config(region, api.session)
        lang = Config.REGION_LANG.get(region.upper(), "en")

        for _attempt in range(2):
            try:
                password = custom_password or generate_password()

                uid = api.register_account(password, gop_url, app_version)
                if not uid:
                    continue

                tok = api.grant_token(uid, password, gop_url, app_version)
                if not tok:
                    continue

                open_id = tok["open_id"]
                access_token = tok["access_token"]
                platform = tok.get("platform", 4)
                client_ip = random.choice(REGIONAL_IPS.get(region.upper(), REGIONAL_IPS["BD"]))
                device_id = tok.get("device_id") or f"Google|{uuid.uuid4()}"
                dev_tuple = random.choice(DEVICES)
                dev_prof = {
                    "model": dev_tuple[0], "system_software": dev_tuple[1],
                    "gpu_renderer": dev_tuple[2], "gpu_version": dev_tuple[3],
                }
                _save_device_entry(uid, device_id, client_ip, dev_tuple=dev_tuple)
                _save_device_entry(open_id, device_id, client_ip, dev_tuple=dev_tuple)

                major_payload, login_payload = build_login_and_data_payloads(
                    access_token, open_id, platform, game_version, lang, region,
                    client_ip, device_id=device_id, device_profile=dev_prof,
                )

                nick = generate_random_name(prefix)
                reg_ok = False
                for _nick_try in range(4):
                    if api.major_register(release_v, access_token, open_id, nick,
                                          game_version, login_url, lang):
                        reg_ok = True
                        break
                    nick = generate_random_name(prefix)
                    time.sleep(0.05)
                if not reg_ok:
                    continue

                res_json = None
                for _ in range(3):
                    mp, lp = build_login_and_data_payloads(
                        access_token, open_id, platform, game_version, lang, region,
                        client_ip, device_id=device_id, device_profile=dev_prof,
                    )
                    res_json = api.major_login(mp, login_url, release_v)
                    if res_json and ((8 in res_json) or ("8" in res_json)):
                        major_payload, login_payload = mp, lp
                        break
                    time.sleep(0.05)
                if not res_json:
                    continue

                jwt_token = _gd(res_json, 8)
                server_url_raw = _gd(res_json, 10)
                account_id = _gd(res_json, 1)
                if not jwt_token:
                    continue

                if not server_url_raw:
                    api.choose_region(region, jwt_token, login_url, release_v)
                    time.sleep(0.05)
                    for _ in range(3):
                        mp2, lp2 = build_login_and_data_payloads(
                            access_token, open_id, platform, game_version, lang, region,
                            client_ip, device_id=device_id, device_profile=dev_prof,
                        )
                        res_json2 = api.major_login(mp2, login_url, release_v)
                        if res_json2 and ((10 in res_json2) or ("10" in res_json2)):
                            res_json = res_json2
                            login_payload = lp2
                            break
                        time.sleep(0.05)
                    jwt_token = _gd(res_json, 8) or jwt_token
                    server_url_raw = _gd(res_json, 10) or server_url_raw
                    account_id = _gd(res_json, 1) or account_id
                if not server_url_raw:
                    continue

                server_time = _gd(res_json, 21)
                aes_ak = _gd(res_json, 22)
                iv_i = _gd(res_json, 23)
                if "__RAW_HEX__" in res_json and "__OFFSET__" in res_json:
                    try:
                        raw = bytes.fromhex(res_json["__RAW_HEX__"])[int(res_json["__OFFSET__"]):]
                        off = 0
                        rf: Dict[int, bytes] = {}
                        while off < len(raw):
                            tag, off = decode_varint(raw, off)
                            if tag is None:
                                break
                            fn, wt = tag >> 3, tag & 7
                            if wt == 0:
                                _, off = decode_varint(raw, off)
                            elif wt == 2:
                                ln, off = decode_varint(raw, off)
                                if ln is None or off + ln > len(raw):
                                    break
                                rf[fn] = raw[off:off + ln]
                                off += ln
                            elif wt == 1:
                                off += 8
                            elif wt == 5:
                                off += 4
                            else:
                                break
                        if isinstance(rf.get(22), (bytes, bytearray)) and len(rf[22]) == 16:
                            aes_ak = rf[22]
                        if isinstance(rf.get(23), (bytes, bytearray)) and len(rf[23]) == 16:
                            iv_i = rf[23]
                    except Exception:
                        pass
                ak_hex = aes_ak.hex() if isinstance(aes_ak, (bytes, bytearray)) \
                    else (str(aes_ak).encode("latin1").hex()
                          if isinstance(aes_ak, str) and len(aes_ak) == 16 else (str(aes_ak) if aes_ak else ""))
                iv_hex = iv_i.hex() if isinstance(iv_i, (bytes, bytearray)) \
                    else (str(iv_i).encode("latin1").hex()
                          if isinstance(iv_i, str) and len(iv_i) == 16 else (str(iv_i) if iv_i else ""))
                st_val = int(server_time) if (server_time and str(server_time).isdigit()) else int(time.time())

                level, exp = 1, 0
                func_addrs = "202.81.106.94:39699"
                info_addrs = "202.81.106.13:39801"

                if active_mode:
                    try:
                        ld_data = api.get_login_data(login_payload, jwt_token, server_url_raw, release_v)
                        if ld_data:
                            def _gf(f, d=None):
                                v = ld_data.get(str(f), {}).get("data")
                                return v if v is not None else d
                            level = int(_gf(6, 2) or 2)
                            exp = int(_gf(7, 48) or 48)
                            nick = _gf(4, nick) or nick
                            func_addrs = _gf(14, func_addrs) or func_addrs
                            info_addrs = _gf(32, info_addrs) or info_addrs
                            acc_id_ld = _gf(1)
                            if acc_id_ld:
                                account_id = acc_id_ld
                        else:
                            level, exp = 2, 48
                    except Exception:
                        level, exp = 2, 48

                    try:
                        api.choose_newbie_choice(access_token, jwt_token, login_url, release_v)
                    except Exception:
                        pass

                record = {
                    "uid": str(uid), "password": password,
                    "account_id": str(account_id or ""), "name": nick,
                    "region": region.upper(), "date_created": now_str(),
                    "jwt_token": jwt_token, "server_url": server_url_raw,
                    "functional_addrs": func_addrs, "informational_addrs": info_addrs,
                    "access_token": access_token, "open_id": open_id,
                    "server_time": st_val, "aes_ak": ak_hex, "iv_i": iv_hex,
                    "activation": bool(active_mode), "activated": bool(active_mode),
                    "status": "ACTIVE" if active_mode else "NON-ACTIVE",
                    "password_source": "custom" if custom_password else "generated",
                    "level": level, "exp": exp, "bio": None, "bio_status": False,
                }
                _save_account_record(record, output_filename)
                return record
            except Exception:
                time.sleep(0.1)

        return None

    @classmethod
    def generate_batch(
        cls,
        count: int = 4,
        region: str = "BD",
        prefix: str = "QURA XITERS GLORY",
        active_mode: bool = True,
        callback=None,
        proxy_pool: Optional[ProxyPool] = None,
        proxies: Optional[List[str]] = None,
        threads: int = 16,
        max_seconds: int = 900,
    ) -> List[Dict[str, Any]]:
        """Generate `count` full accounts concurrently, one proxy lane per worker.

        No 4-account ceiling: pass count=100 with 10 proxies and it spins 100.
        """
        from concurrent.futures import ThreadPoolExecutor

        results: List[Dict[str, Any]] = []
        results_lock = threading.Lock()
        pool = proxy_pool or (ProxyPool(proxies) if proxies else ProxyPool())
        target = max(1, int(count))
        want = int(threads) or 8
        # Blazing mode: overlap DNS + TLS + API round-trips even on a single IP.
        # Proxy pools get one lane per proxy, a direct IP gets up to 12 lanes
        # and falls back to a short shared cooldown only if Garena answers 1006.
        if pool:
            lanes = max(1, min(want, target, len(pool) * 2))
        else:
            lanes = max(1, min(max(4, want), 6, target))
        deadline = time.time() + max(30, int(max_seconds))

        # Each register call now uses a brand-new User-Agent (its own quota
        # bucket), so we can run many lanes from a single IP.
        pace_limit = max(1, int(os.environ.get("KZ_REG_PER_MIN", "120")))
        window: List[float] = []
        window_lock = threading.Lock()

        def _pace_gate() -> None:
            if pool:
                return
            while True:
                with window_lock:
                    now = time.time()
                    while window and now - window[0] > 60.0:
                        window.pop(0)
                    if len(window) < pace_limit:
                        window.append(now)
                        return
                    wait = 60.0 - (now - window[0]) + 0.05
                time.sleep(min(max(wait, 0.1), 12.0))

        # One keep-alive session per lane: no repeated TLS handshake and no
        # repeated datadome warm-up for every single account.
        session_lock = threading.Lock()
        lane_sessions: Dict[int, Tuple[str, requests.Session]] = {}
        rate_limit_until = [0.0]

        def _session_for(tid: int, proxy: Optional[Dict[str, str]]) -> requests.Session:
            key = (proxy or {}).get("https") or (proxy or {}).get("http") or "__direct__"
            with session_lock:
                got = lane_sessions.get(tid)
                if got is not None and got[0] == key:
                    return got[1]
                if got is not None:
                    try:
                        got[1].close()
                    except Exception:
                        pass
                s = make_session(proxy, _read_cookie_file())
                lane_sessions[tid] = (key, s)
                return s

        if callback:
            mode_label = "Active" if active_mode else "Non-Active"
            ip_label = f"{len(pool)} proxies" if pool else "direct IP"
            callback(f"🚀 QURA XITERS GLORY {mode_label} Guest Generation "
                     f"({target} accounts, Region: {region}, {ip_label}, {lanes} lanes)...")

        def _lane(tid: int) -> None:
            fail_streak = 0
            while True:
                with results_lock:
                    if len(results) >= target:
                        return
                if time.time() >= deadline:
                    return
                gate = rate_limit_until[0] - time.time()
                if gate > 0:
                    time.sleep(min(gate, 3.0))
                    continue
                proxy = pool.next() if pool else None
                _pace_gate()
                try:
                    acc = cls.create_one(region=region, prefix=prefix,
                                         active_mode=active_mode, proxy=proxy,
                                         session=_session_for(tid, proxy))
                except Exception:
                    acc = None
                if not acc:
                    fail_streak += 1
                    if proxy:
                        pool.mark_rate_limited(proxy)
                        time.sleep(random.uniform(0.15, 0.5))
                    else:
                        # Rare fallback: a genuinely IP-wide block. Pause the
                        # batch briefly, then resume with fresh UAs.
                        wait = min(3.0 * fail_streak, 12.0) + random.uniform(0.0, 1.5)
                        rate_limit_until[0] = max(rate_limit_until[0], time.time() + wait)
                        if callback and fail_streak <= 5:
                            callback(
                                f"⏳ Garena guest API is rate-limiting (1006) — "
                                f"pausing {int(wait)}s then retrying (attempt {fail_streak})…"
                            )
                        time.sleep(wait)
                    continue
                fail_streak = 0
                with results_lock:
                    if len(results) >= target:
                        return
                    results.append(acc)
                    n = len(results)
                if callback:
                    callback(f"✅ [{n}/{target}] Created: {acc.get('name')} | "
                             f"UID: {acc.get('uid')} | Status: {acc.get('status')}")

        with ThreadPoolExecutor(max_workers=lanes) as pool_exec:
            for i, _ in enumerate(pool_exec.map(_lane, range(lanes))):
                pass

        with session_lock:
            for _key, s in lane_sessions.values():
                try:
                    s.close()
                except Exception:
                    pass
            lane_sessions.clear()

        if callback:
            callback(f"🎉 Generated {len(results)}/{target} QURA XITERS GLORY accounts successfully.")
        return results[:target]


# ==================== CLI ====================

def _cli() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Guest ID generator (proxy-aware)")
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--region", default="BD")
    parser.add_argument("--proxies", default=None, help="path to proxies.txt")
    parser.add_argument("--token", action="store_true", help="also fetch open_id/access_token")
    args = parser.parse_args()

    proxies = load_proxies(args.proxies) if args.proxies else load_proxies()
    print(f"[*] proxies: {len(proxies)} | region: {args.region} | count: {args.count}")
    results = generate_guest_ids(
        count=args.count, region=args.region, threads=args.threads,
        proxies=proxies, fetch_token=args.token,
        callback=lambda m: print(m),
    )
    print(f"\n[*] done: {len(results)}/{args.count}")
    for r in results:
        print(f"UID: {r['uid']} | PASS: {r['password']} | REGION: {r['region']}")


if __name__ == "__main__":
    _cli()
