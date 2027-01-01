"""Home Connect — Vestaboard Note status for up to 5 appliances.

OAuth: Authorization Code Grant Flow (Home Connect developer portal default).

Portal credentials (labels match Home Connect):
  - API Web Client ID
  - Fiestaboard Client ID
  - Fiestaboard Client Secret

Also: encrypted secrets, refresh-now, 5‑minute default poll, monitor window
07:30–23:45, status abridgment, demo mode, auth status helpers.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import os
import re
import time
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

from src.plugins.base import PluginBase, PluginResult

logger = logging.getLogger(__name__)

NOTE_WIDTH = 15
MAX_APPLIANCES = 5
UA = "FiestaBoard-HomeConnect/2.5 (+https://fiestaboard.app)"

# ---- Rate limit / cache (process memory; survives within container life) ----
_RATE_LIMIT: Dict[str, Any] = {
    "suspended_until": 0.0,  # unix time
    "last_429_message": "",
}
_TOKEN_CACHE: Dict[str, Any] = {
    "access_token": "",
    "expires_at": 0.0,  # unix time — refresh when now >= expires_at (already skewed)
}
_DATA_CACHE: Dict[str, Any] = {
    "fetched_at": 0.0,
    "data": None,  # last successful PluginResult data dict
    "fingerprint": "",
}
_DISCOVERY_CACHE: Dict[str, Any] = {
    "fetched_at": 0.0,
    "appliances": None,  # list of appliance dicts from API
}
_PROGRAM_CACHE: Dict[str, Dict[str, str]] = {}  # active programme key/name by appliance id
_APPLIANCE_POLL_CACHE: Dict[str, Dict[str, Any]] = {}  # durable per-appliance snapshots and schedules
_TOKEN_LOCK = threading.Lock()  # prevent concurrent OAuth refresh exchanges
_API_BUDGET: Dict[str, Any] = {
    "day_key": "",  # YYYY-MM-DD UTC
    "count": 0,
}
MIN_POLL_SECONDS = 300  # max full status poll once per 5 minutes
DISCOVERY_TTL_SECONDS = 6 * 3600  # re-list appliances at most every 6 hours
DAILY_API_BUDGET = 925  # safety ceiling below Home Connect's 1000/day
MAX_STALE_CACHE_SECONDS = 6 * 3600  # do not serve appliance cache older than 6 hours
HTTP_RETRY_STATUS = (500, 502, 503, 504)
HTTP_RETRY_MAX = 3
HTTP_RETRY_BACKOFF_SEC = 1.5
TOKEN_REFRESH_SKEW = 120  # 2-minute safety margin before access_token expiry
_STATE_LOADED = False


def _state_file_path() -> str:
    """Persistent state path (survives plugin/container restart when volume is shared)."""
    for key in (
        "HOME_CONNECT_STATE_PATH",
        "FIESTABOARD_HOME_CONNECT_STATE",
    ):
        p = (os.environ.get(key) or "").strip()
        if p:
            return p
    base = (
        (os.environ.get("FIESTABOARD_APP_DATA") or "").strip()
        or (os.environ.get("APP_DATA") or "").strip()
        or "/app_data"
    )
    # Fallbacks if /app_data is not writable
    candidates = [
        os.path.join(base, "home_connect_state.json"),
        "/data/home_connect_state.json",
        os.path.join(os.path.expanduser("~"), ".fiestaboard", "home_connect_state.json"),
        "/tmp/home_connect_state.json",
    ]
    return candidates[0]


def _find_writable_state_path() -> str:
    primary = _state_file_path()
    paths = [primary]
    for alt in (
        "/app_data/home_connect_state.json",
        "/data/home_connect_state.json",
        os.path.join(os.path.expanduser("~"), ".fiestaboard", "home_connect_state.json"),
        "/tmp/home_connect_state.json",
    ):
        if alt not in paths:
            paths.append(alt)
    for p in paths:
        try:
            d = os.path.dirname(p) or "."
            os.makedirs(d, exist_ok=True)
            test = p + ".write_test"
            with open(test, "w", encoding="utf-8") as f:
                f.write("ok")
            os.remove(test)
            return p
        except OSError:
            continue
    return "/tmp/home_connect_state.json"


_STATE_PATH = ""  # resolved lazily


def _get_state_path() -> str:
    global _STATE_PATH
    if not _STATE_PATH:
        _STATE_PATH = _find_writable_state_path()
        logger.info("Home Connect state file: %s", _STATE_PATH)
    return _STATE_PATH


def _load_persistent_state() -> None:
    """Load budget, suspension, token cache, discovery, and last data from disk."""
    global _STATE_LOADED
    if _STATE_LOADED:
        return
    _STATE_LOADED = True
    path = _get_state_path()
    try:
        with open(path, "r", encoding="utf-8") as f:
            state = json.load(f)
    except FileNotFoundError:
        logger.debug("Home Connect state file not found (first run): %s", path)
        return
    except Exception as e:
        logger.warning("Home Connect state load failed: %s", e)
        return

    bud = state.get("api_budget") or {}
    if isinstance(bud, dict):
        _API_BUDGET["day_key"] = str(bud.get("day_key") or "")
        try:
            _API_BUDGET["count"] = int(bud.get("count") or 0)
        except (TypeError, ValueError):
            _API_BUDGET["count"] = 0

    rl = state.get("rate_limit") or {}
    if isinstance(rl, dict):
        try:
            _RATE_LIMIT["suspended_until"] = float(rl.get("suspended_until") or 0)
        except (TypeError, ValueError):
            _RATE_LIMIT["suspended_until"] = 0.0
        _RATE_LIMIT["last_429_message"] = str(rl.get("last_429_message") or "")[:200]

    tc = state.get("token_cache") or {}
    if isinstance(tc, dict):
        # access token stored encrypted when possible
        tok = str(tc.get("access_token") or "")
        if tok.startswith(("enc:", "obf:")):
            try:
                tok = decrypt_secret(tok)
            except Exception:
                tok = ""
        _TOKEN_CACHE["access_token"] = tok
        try:
            _TOKEN_CACHE["expires_at"] = float(tc.get("expires_at") or 0)
        except (TypeError, ValueError):
            _TOKEN_CACHE["expires_at"] = 0.0

    disc = state.get("discovery_cache") or {}
    if isinstance(disc, dict) and disc.get("appliances") is not None:
        _DISCOVERY_CACHE["appliances"] = disc.get("appliances")
        try:
            _DISCOVERY_CACHE["fetched_at"] = float(disc.get("fetched_at") or 0)
        except (TypeError, ValueError):
            _DISCOVERY_CACHE["fetched_at"] = 0.0

    pc = state.get("program_cache") or {}
    if isinstance(pc, dict):
        _PROGRAM_CACHE.update({str(k): {"key": str((v or {}).get("key") or ""), "name": str((v or {}).get("name") or "")} for k, v in pc.items() if isinstance(v, dict)})

    poll_cache = state.get("appliance_poll_cache") or {}
    if isinstance(poll_cache, dict):
        _APPLIANCE_POLL_CACHE.update({str(k): v for k, v in poll_cache.items() if isinstance(v, dict)})

    data_c = state.get("data_cache") or {}
    if isinstance(data_c, dict) and data_c.get("data") is not None:
        _DATA_CACHE["data"] = data_c.get("data")
        try:
            _DATA_CACHE["fetched_at"] = float(data_c.get("fetched_at") or 0)
        except (TypeError, ValueError):
            _DATA_CACHE["fetched_at"] = 0.0

    logger.info(
        "Home Connect state loaded: budget %s/%s day=%s suspended_until=%s",
        _API_BUDGET.get("count"),
        DAILY_API_BUDGET,
        _API_BUDGET.get("day_key"),
        _RATE_LIMIT.get("suspended_until"),
    )


def _save_persistent_state() -> None:
    """Persist budget, suspension, token expiry, discovery, last appliance snapshot."""
    path = _get_state_path()
    access = _TOKEN_CACHE.get("access_token") or ""
    # Prefer encrypted token at rest
    access_store = encrypt_secret(access) if access and not str(access).startswith(("enc:", "obf:")) else access
    state = {
        "version": 2,
        "saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "api_budget": {
            "day_key": _API_BUDGET.get("day_key") or "",
            "count": int(_API_BUDGET.get("count") or 0),
        },
        "rate_limit": {
            "suspended_until": float(_RATE_LIMIT.get("suspended_until") or 0),
            "last_429_message": str(_RATE_LIMIT.get("last_429_message") or "")[:200],
        },
        "token_cache": {
            "access_token": access_store,
            "expires_at": float(_TOKEN_CACHE.get("expires_at") or 0),
        },
        "discovery_cache": {
            "fetched_at": float(_DISCOVERY_CACHE.get("fetched_at") or 0),
            "appliances": _DISCOVERY_CACHE.get("appliances"),
        },
        "data_cache": {
            "fetched_at": float(_DATA_CACHE.get("fetched_at") or 0),
            "data": _DATA_CACHE.get("data"),
        },
        "program_cache": _PROGRAM_CACHE,
        "appliance_poll_cache": _APPLIANCE_POLL_CACHE,
    }
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=0)
        os.replace(tmp, path)
        logger.debug("Home Connect state saved: %s", path)
    except Exception as e:
        logger.warning("Home Connect state save failed (%s): %s", path, e)




class HomeConnectRateLimitError(Exception):
    """HTTP 429 — daily or short-term rate limit."""

    def __init__(self, message: str, retry_after: int = 3600):
        super().__init__(message)
        self.retry_after = max(60, int(retry_after))


API_HOST = "https://api.home-connect.com"
AUTH_URL = "https://api.home-connect.com/security/oauth/authorize"
TOKEN_URL = "https://api.home-connect.com/security/oauth/token"
SIM_API_HOST = "https://simulator.home-connect.com"
SIM_AUTH_URL = "https://simulator.home-connect.com/security/oauth/authorize"
SIM_TOKEN_URL = "https://simulator.home-connect.com/security/oauth/token"

DEFAULT_SCOPES = "IdentifyAppliance Monitor Control Settings"
DEFAULT_REDIRECT = "http://localhost"

RED = "{63}"
ORANGE = "{64}"
YELLOW = "{65}"
GREEN = "{66}"
BLUE = "{67}"
VIOLET = "{68}"
WHITE = "{69}"


# 5-char type codes (no manufacturer name)
APPLIANCE_CODES = {
    "washingmachine": "WASHM",
    "dishwasher": "DWASH",
    "tumbledryer": "DRYER",
    "microwaveoven": "MWOVN",
    "coffeemaker": "COFFE",
    "refrigerator": "FRIDG",
    "warmingdrawer": "WDRAW",
    "cooktop": "INHOB",
    "inductionhob": "INHOB",
    "induction": "INHOB",
    "microwave": "MWOVN",
    "washer": "WASHM",
    "washing": "WASHM",
    "dryer": "DRYER",
    "dish": "DWASH",
    "oven": "MOVEN",
    "stove": "MOVEN",
    "hob": "INHOB",
    "coffee": "COFFE",
    "espresso": "COFFE",
    "fridge": "FRIDG",
    "freezer": "FREEZ",
    "hood": "HOODX",
    "ventilator": "HOODX",
    "drawer": "WDRAW",
}


def appliance_type_code(name: str, type_str: str = "") -> str:
    """Map appliance name/type to a 5-character code (no manufacturer).

    Microwave → MWOVN (never MOVEN). Main oven → MOVEN.
    """
    # Name wins for microwave so it never becomes MOVEN
    name_l = (name or "").lower()
    if "microwave" in name_l or "microwave" in (type_str or "").lower():
        return "MWOVN"

    # Direct API type enum (Home Connect)
    t = (type_str or "").strip().lower().replace(" ", "").replace("_", "")
    enum_map = {
        "washingmachine": "WASHM",
        "washer": "WASHM",
        "dryer": "DRYER",
        "dishwasher": "DWASH",
        "microwave": "MWOVN",
        "microwaveoven": "MWOVN",
        "oven": "MOVEN",
        "cookprocessor": "COOKP",
        "coffeemaker": "COFFE",
        "coffeemachine": "COFFE",
        "fridgefreezer": "FRIDG",
        "refrigerator": "FRIDG",
        "freezer": "FREEZ",
        "hob": "INHOB",
        "cooktop": "INHOB",
        "hood": "HOODX",
        "warmingdrawer": "WDRAW",
    }
    if t in enum_map:
        return enum_map[t]
    raw = f"{name} {type_str}".lower()
    raw = re.sub(r"[^a-z0-9]+", " ", raw)
    for brand in (
        "bosch", "siemens", "neff", "gaggenau", "balay", "constructa",
        "profilo", "thermador", "home", "connect",
    ):
        raw = re.sub(rf"\b{brand}\b", " ", raw)
    compact = re.sub(r"\s+", "", raw)
    # Longest keys first so microwaveoven wins over oven, dishwasher over washer
    keys = sorted(APPLIANCE_CODES.keys(), key=len, reverse=True)
    for key in keys:
        if key in compact:
            return APPLIANCE_CODES[key]
    # Token match
    tokens = set(raw.split())
    for key in keys:
        if key in tokens:
            return APPLIANCE_CODES[key]
    letters = re.sub(r"[^A-Z]", "", (name or type_str or "APPL").upper())
    return (letters + "XXXXX")[:5]


def _value_to_minutes(key: str, val: Any, disp: str = "") -> Optional[int]:
    """Convert Home Connect option/status value to whole minutes (round up)."""
    key_l = (key or "").lower()
    disp = str(disp or "")

    # Explicit display strings first (e.g. "1 h 5 min", "45 min")
    m = re.search(r"(\d+)\s*h(?:ours?)?\s*(\d+)?\s*m?", disp, re.I)
    if m:
        return int(m.group(1)) * 60 + int(m.group(2) or 0)
    m = re.search(r"(\d+)\s*m(?:in(?:ute)?s?)?", disp, re.I)
    if m and "remaining" in key_l or "finish" in key_l or "duration" in key_l or not key_l:
        if m:
            return int(m.group(1))

    try:
        n = float(val)
    except (TypeError, ValueError):
        m3 = re.search(r"(\d+)", disp)
        return int(m3.group(1)) if m3 else None

    # Home Connect RemainingProgramTime is almost always SECONDS
    if "remaining" in key_l or "finishin" in key_l:
        if "minute" in key_l and "second" not in key_l:
            return max(0, int(n + 0.999))
        # seconds → minutes, round up
        return max(0, int((n + 59) // 60)) if n >= 0 else None

    if "duration" in key_l or "elapsed" in key_l:
        if "minute" in key_l:
            return max(0, int(n + 0.999))
        return max(0, int((n + 59) // 60))

    # Unknown numeric: treat large as seconds, small as minutes
    if n >= 120:
        return max(0, int((n + 59) // 60))
    return max(0, int(n + 0.999))


def extract_option_number(items: Optional[list], option_key: str) -> Optional[float]:
    """Read an exact Home Connect numeric option; companion delta keys are separate."""
    for item in items or []:
        if not isinstance(item, dict) or str(item.get("key") or "") != option_key:
            continue
        try:
            value = float(item.get("value"))
            if math.isfinite(value):
                return value
        except (TypeError, ValueError):
            pass
    return None


def extract_remaining_minutes(
    items: Optional[list] = None,
    status_text: str = "",
) -> Optional[int]:
    """Harvest remaining program time from status/options keys (minutes, rounded up)."""
    priority_keys = (
        "remainingprogramtime",
        "remainingtime",
        "finishin",
        "startinrelative",
    )
    found: List[Tuple[int, int]] = []  # (priority, minutes)

    for item in items or []:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "")
        key_l = key.lower().replace(".", "").replace("_", "")
        val = item.get("value")
        disp = str(item.get("displayvalue") or item.get("displayValue") or "")
        if "autocountingdeltapersecond" in key.lower():
            continue
        if not any(
            x in key.lower()
            for x in ("remaining", "finishin", "duration", "elapsed", "progress")
        ):
            continue
        # Prefer remaining over duration/elapsed
        mins = _value_to_minutes(key, val, disp)
        if mins is None:
            continue
        if "autocountingdeltapersecond" in key.lower() or "elapsed" in key.lower():
            continue  # delta/elapsed are not remaining values
        pri = 0
        for i, pk in enumerate(priority_keys):
            if pk in key_l:
                pri = 10 - i
                break
        if "remaining" in key.lower():
            pri = max(pri, 5)
        found.append((pri, mins))

    if found:
        found.sort(key=lambda x: -x[0])
        return found[0][1]

    blob = status_text or ""
    m = re.search(r"(\d+)\s*h(?:our)?s?\s*(\d+)?\s*m?", blob, re.I)
    if m:
        return int(m.group(1)) * 60 + int(m.group(2) or 0)
    m = re.search(r"(\d+)\s*m(?:in)?", blob, re.I)
    if m:
        return int(m.group(1))
    return None


def extract_remaining_seconds(
    items: Optional[list] = None,
    status_text: str = "",
) -> Optional[int]:
    """Remaining program time in whole seconds (from API or minutes * 60)."""
    priority_keys = (
        "remainingprogramtime",
        "remainingtime",
        "finishin",
    )
    found: List[Tuple[int, int]] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "")
        key_l = key.lower().replace(".", "").replace("_", "")
        if "elapsed" in key.lower():
            continue
        if not any(x in key.lower() for x in ("remaining", "finishin")):
            continue
        val = item.get("value")
        disp = str(item.get("displayvalue") or item.get("displayValue") or "")
        secs: Optional[int] = None
        try:
            n = float(val)
            if "minute" in key.lower() and "second" not in key.lower():
                secs = int(n * 60 + 0.999)
            else:
                # RemainingProgramTime is seconds
                secs = int(n + 0.999)
        except (TypeError, ValueError):
            mins = _value_to_minutes(key, val, disp)
            if mins is not None:
                secs = mins * 60
        if secs is None:
            continue
        pri = 0
        for i, pk in enumerate(priority_keys):
            if pk in key_l:
                pri = 10 - i
                break
        if "remaining" in key.lower():
            pri = max(pri, 5)
        found.append((pri, max(0, secs)))
    if found:
        found.sort(key=lambda x: -x[0])
        return found[0][1]
    mins = extract_remaining_minutes(items, status_text)
    if mins is not None:
        return mins * 60
    return None


def extract_elapsed_seconds(items: Optional[list] = None) -> Optional[int]:
    """Return genuine elapsed programme time from Home Connect status/options, in seconds."""
    priority = ("elapsedprogramtime", "programelapsedtime", "elapsedtime", "elapsed")
    found: List[Tuple[int, int]] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "")
        low = key.lower().replace(".", "").replace("_", "")
        if "elapsed" not in low or "autocountingdeltapersecond" in low:
            continue
        value = item.get("value")
        display = str(item.get("displayvalue") or item.get("displayValue") or "")
        seconds: Optional[int] = None
        try:
            number = float(value)
            if "minute" in low and "second" not in low:
                seconds = int(number * 60 + 0.5)
            elif "hour" in low and "second" not in low and "minute" not in low:
                seconds = int(number * 3600 + 0.5)
            else:
                seconds = int(number + 0.5)
        except (TypeError, ValueError):
            minutes = _value_to_minutes(key, value, display)
            if minutes is not None:
                seconds = minutes * 60
        if seconds is None or seconds < 0:
            continue
        rank = next((len(priority) - i for i, token in enumerate(priority) if token in low), 0)
        found.append((rank, seconds))
    if not found:
        return None
    found.sort(key=lambda pair: pair[0], reverse=True)
    return found[0][1]


def extract_programme_progress(items: Optional[list] = None) -> str:
    """Return active programme progress as a percentage string, when available."""
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("key") or "").lower().endswith("programprogress"):
            try:
                value = float(item.get("value"))
                return str(round(max(0.0, min(100.0, value)), 1)).rstrip("0").rstrip(".")
            except (TypeError, ValueError):
                display = str(item.get("displayvalue") or item.get("displayValue") or "")
                match = re.search(r"\d+(?:\.\d+)?", display)
                if match:
                    return match.group(0)
    return ""


def extract_completion_estimated(items: Optional[list] = None) -> str:
    """Return YES/NO when Home Connect supplies its remaining-time estimate flag."""
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if "remainingprogramtimeisestimated" not in str(item.get("key") or "").lower():
            continue
        value = item.get("value")
        if isinstance(value, bool):
            return "YES" if value else "NO"
        return "YES" if str(value).strip().lower() in ("true", "1", "yes") else "NO"
    return ""


def format_remaining_duration(seconds: Optional[int]) -> str:
    """Format raw seconds as a compact, ready-to-display duration."""
    if seconds is None:
        return ""
    total_minutes = max(0, (int(seconds) + 59) // 60)
    hours, minutes = divmod(total_minutes, 60)
    if hours:
        return f"{hours}h {minutes:02d}m"
    return f"{minutes}m"


def format_completion_time_display(seconds: Optional[int], is_on: bool) -> str:
    """Format estimated finish as local Europe/London clock time."""
    if seconds is None or not is_on:
        return ""
    try:
        from zoneinfo import ZoneInfo
        now = datetime.now(ZoneInfo("Europe/London"))
    except Exception:
        now = datetime.now(timezone.utc)
    return (now + timedelta(seconds=max(0, int(seconds)))).strftime("%H:%M")




def extract_hob_monitoring_fields(items: Optional[list] = None) -> Dict[str, str]:
    """Extract read-only hob monitoring values only when Home Connect supplies them."""
    wanted = {
        "BSH.Common.Setting.PowerState": "power_state",
        "BSH.Common.Status.OperationState": "operation_state",
        "BSH.Common.Status.RemoteControlActive": "remote_control_active",
        "BSH.Common.Status.RemoteControlStartAllowed": "remote_start_allowed",
        "BSH.Common.Status.LocalControlActive": "local_control_active",
        "BSH.Common.Setting.ChildLock": "child_lock",
        "Cooking.Hob.Setting.Ventilation": "ventilation_level",
        "Cooking.Common.Option.Hood.VentingLevel": "ventilation_level",
        "Cooking.Common.Option.Hood.IntensiveLevel": "ventilation_intensive_level",
    }
    result = {v: "" for v in wanted.values()}
    for item in items or []:
        if not isinstance(item, dict):
            continue
        field = wanted.get(str(item.get("key") or ""))
        if not field:
            continue
        value = item.get("displayvalue") or item.get("displayValue")
        if value is None:
            value = item.get("value")
        if value is None:
            continue
        text_value = str(value)
        tail = text_value.rsplit(".", 1)[-1]
        if field == "ventilation_level":
            if tail == "Off": text_value = "OFF"
            elif tail.startswith("Level") and tail[5:].isdigit(): text_value = str(int(tail[5:]))
            elif tail == "AfterRun": text_value = "RUN-ON"
            else: text_value = tail
        elif field == "ventilation_intensive_level":
            text_value = tail.replace("IntensiveStage", "INTENSIVE ").replace("Off", "OFF").strip()
        elif field in ("power_state", "operation_state"):
            text_value = tail.replace("DelayedStart", "DELAYED START").upper()
        elif isinstance(value, bool):
            text_value = "YES" if value else "NO"
        result[field] = text_value[:40]
    return result


def appliance_flat_alias(name: str, appliance_type: str = "") -> str:
    """Stable semantic aliases for common appliances, independent of discovery order."""
    value = f"{name or ''} {appliance_type or ''}".lower()
    if "dishwasher" in value:
        return "dishwasher"
    if "microwave" in value:
        return "microwave_oven"
    if "washing machine" in value or "washer" in value:
        return "washing_machine"
    if "hob" in value or "cooktop" in value or "induction" in value:
        return "induction_hob"
    if "main oven" in value or ("oven" in value and "microwave" not in value):
        return "main_oven"
    return ""


def format_appliance_summary_line(
    code: str,
    is_on: bool,
    remaining_min: Optional[int],
) -> str:
    """e.g. {66}DWASH - 35mins  or  {63}MWOVN - OFF  (Note-friendly).

    1 minute → 'min'; more than 1 minute → 'mins'.
    """
    flap = GREEN if is_on else RED
    if is_on and remaining_min is not None and remaining_min >= 0:
        unit = "min" if remaining_min == 1 else "mins"
        body = f"{code} - {remaining_min}{unit}"
    elif is_on:
        body = f"{code} - ON"
    else:
        body = f"{code} - OFF"
    # 1 colour tile + text; keep total tiles <= 22 for variable use, Note uses 15
    line = f"{flap}{body}"
    # Prefer fitting 15 tiles for Note strip
    while _tile_len(line) > 15 and len(body) > 5:
        body = body[:-1]
        line = f"{flap}{body}"
    return line


def format_focus_note(
    code: str,
    is_on: bool,
    status: str,
    detail: str,
) -> Tuple[str, str, str, str]:
    """Single-appliance Note: L1 flap+type, L2+L3 abridged status (30 chars total)."""
    flap = GREEN if is_on else RED
    r1 = f"{flap}{code}"
    # pad row1 to visual width without exceeding 15 tiles
    while _tile_len(r1) < 15:
        r1 = r1 + " "
    r1 = r1 if _tile_len(r1) <= 15 else f"{flap}{code}"[:20]
    while _tile_len(r1) > 15:
        r1 = r1[:-1]

    combined = abridge_status(f"{status} {detail}".strip(), 30)
    if len(combined) <= 15:
        r2 = _pad(combined.upper())
        r3 = _pad("")
    else:
        # split across two lines at space if possible
        cut = combined[:15]
        if " " in cut:
            left = cut.rsplit(" ", 1)[0]
            rest = combined[len(left):].strip()
        else:
            left = combined[:15]
            rest = combined[15:30]
        r2 = _pad(left.upper())
        r3 = _pad(abridge_status(rest, 15).upper())
    block = f"{r1}\n{r2}\n{r3}"
    return block, r1, r2, r3


_ABBREV = [
    (r"\boperation state\b", "state"),
    (r"\boperating\b", "run"),
    (r"\brun program\b", "prog"),
    (r"\bprogram\b", "prog"),
    (r"\bfinished\b", "done"),
    (r"\bready\b", "ready"),
    (r"\binactive\b", "off"),
    (r"\bactive\b", "on"),
    (r"\bwashing machine\b", "washer"),
    (r"\bdishwasher\b", "dishwasher"),
    (r"\brefrigerator\b", "fridge"),
    (r"\btemperature\b", "temp"),
    (r"\bremaining\b", "left"),
    (r"\bminutes?\b", "m"),
    (r"\bnotification\b", "note"),
    (r"\berror\b", "err"),
]


def _tile_len(s: str) -> int:
    return len(re.sub(r"\{\d{2}\}", "", s)) + len(re.findall(r"\{\d{2}\}", s))


def _pad(s: str, width: int = NOTE_WIDTH) -> str:
    return (s or "")[:width].ljust(width)


def _parse_hhmm(value: str, default: str) -> Tuple[int, int]:
    raw = (value or default).strip().replace(".", ":")
    parts = raw.split(":")
    try:
        h, m = int(parts[0]), int(parts[1]) if len(parts) > 1 else 0
        if not (0 <= h <= 23 and 0 <= m <= 59):
            raise ValueError
        return h, m
    except (ValueError, IndexError):
        dh, dm = default.replace(".", ":").split(":")
        return int(dh), int(dm)


def _in_monitor_window(start: str, end: str, now=None) -> bool:
    try:
        from zoneinfo import ZoneInfo
        now = now or datetime.now(ZoneInfo("Europe/London"))
        if getattr(now, "tzinfo", None) is None:
            now = now.replace(tzinfo=ZoneInfo("Europe/London"))
    except Exception:
        now = now or datetime.now(timezone.utc)
    sh, sm = _parse_hhmm(start, "07:30")
    eh, em = _parse_hhmm(end, "23:45")
    cur = now.hour * 60 + now.minute
    s, e = sh * 60 + sm, eh * 60 + em
    if s <= e:
        return s <= cur <= e
    return cur >= s or cur <= e


def _fernet_key():
    """Return the configured Fernet cipher or fail closed if unavailable."""
    try:
        from cryptography.fernet import Fernet
    except ImportError as e:
        raise RuntimeError(
            "Secure credential storage is unavailable: install the 'cryptography' package. "
            "Home Connect credentials will not be stored without encryption."
        ) from e

    raw = (
        os.environ.get("HOME_CONNECT_FERNET_KEY")
        or os.environ.get("FIESTABOARD_SECRET_KEY")
        or ""
    ).strip()
    if raw:
        try:
            if len(raw) == 44:
                return Fernet(raw.encode("utf-8"))
            digest = hashlib.sha256(raw.encode("utf-8")).digest()
            return Fernet(base64.urlsafe_b64encode(digest))
        except Exception as e:
            raise RuntimeError("Home Connect encryption key is invalid.") from e
    raise RuntimeError(
        "Secure credential storage is not configured: set HOME_CONNECT_FERNET_KEY "
        "or FIESTABOARD_SECRET_KEY. Home Connect credentials will not be stored "
        "or decrypted using a built-in default key."
    )


def encrypt_secret(plain: str) -> str:
    """Encrypt a secret; never downgrade to reversible encoding."""
    if not plain:
        return ""
    if plain.startswith("enc:"):
        return plain
    f = _fernet_key()
    try:
        return "enc:" + f.encrypt(plain.encode("utf-8")).decode("ascii")
    except Exception as e:
        logger.error("Home Connect credential encryption failed; refusing to store secret.")
        raise RuntimeError("Home Connect could not encrypt a credential; nothing was stored.") from e


def decrypt_secret(stored: str) -> str:
    """Decrypt an encrypted secret. Obfuscated or unknown formats fail closed."""
    if not stored:
        return ""
    if stored.startswith("enc:"):
        f = _fernet_key()
        try:
            return f.decrypt(stored[4:].encode("ascii")).decode("utf-8")
        except Exception as e:
            logger.warning("decrypt failed: %s", e)
            return ""
    if stored.startswith("obf:"):
        logger.error(
            "Home Connect found a legacy Base64-obfuscated credential; "
            "it will not be decoded. Re-enter the credential to store it securely."
        )
        return ""
    return stored



def status_indicator(status: str, connected: bool = True) -> Dict[str, str]:
    """Colour + short label for appliance state (Vestaboard tiles).

    Running → green. Not running (including off/done/ready/offline) → red stop flap.
    """
    low = (status or "").lower()
    is_running = connected and any(
        x in low
        for x in ("run", "active", "prog", "operating", "wash", "dry", "cook", "heat")
    ) and not any(x in low for x in ("off", "inactive", "finished", "done", "ready", "idle"))

    if is_running:
        return {
            "indicator": GREEN,
            "indicator_name": "green",
            "indicator_label": "RUNNING",
            "indicator_pair": f"{GREEN}{GREEN}",
        }

    # Stop / not running → red flap
    if not connected or "offline" in low or "disconnect" in low:
        label = "OFFLINE"
    elif any(x in low for x in ("err", "error", "fault", "fail", "alarm")):
        label = "ERROR"
    elif any(x in low for x in ("done", "finished", "complete", "end")):
        label = "DONE"
    elif any(x in low for x in ("ready", "idle")):
        label = "READY"
    elif any(x in low for x in ("off", "inactive", "standby")):
        label = "OFF"
    else:
        label = "STOPPED"

    return {
        "indicator": RED,
        "indicator_name": "red",
        "indicator_label": label,
        "indicator_pair": f"{RED}{RED}",
    }

def abridge_status(text: str, max_len: int = NOTE_WIDTH) -> str:
    if not text:
        return ""
    s = re.sub(r"\s+", " ", str(text)).strip()
    s = re.sub(r"^BSH\.Common\.(Status|Event|Option)\.", "", s, flags=re.I)
    s = s.replace("_", " ").replace(".", " ")
    for pat, rep in _ABBREV:
        s = re.sub(pat, rep, s, flags=re.I)
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) <= max_len:
        return s
    cut = s[: max_len + 1]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut[:max_len].strip()


def abridge_note_block(title: str, status: str, detail: str = "") -> Tuple[str, str, str, str]:
    t = abridge_status(title, 13).upper()
    st = abridge_status(status, 15)
    det = abridge_status(detail, 15) if detail else ""
    low = (status + " " + detail).lower()
    if any(x in low for x in ("err", "error", "fault", "fail")):
        c1, c2 = RED, ORANGE
    elif any(x in low for x in ("run", "active", "on", "prog")):
        c1, c2 = GREEN, GREEN
    elif any(x in low for x in ("done", "finished", "ready")):
        c1, c2 = YELLOW, GREEN
    elif any(x in low for x in ("off", "inactive", "idle", "auth")):
        c1, c2 = BLUE, WHITE
    else:
        c1, c2 = VIOLET, BLUE
    body = (" " + t)[:13].ljust(13)
    r1 = f"{c1}{c2}{body}"
    while _tile_len(r1) > NOTE_WIDTH and body:
        body = body[:-1]
        r1 = f"{c1}{c2}{body.ljust(13)[:13]}"
    return f"{r1}\n{_pad(st.upper() if st else '—')}\n{_pad(det.upper() if det else '')}", r1, _pad(st.upper() if st else "—"), _pad(det.upper() if det else "")



def build_api_usage_dashboard(
    calls: int,
    limit: int,
    remaining: int,
    suspended: bool,
    cache_age: str = "",
    discovery_age: str = "",
) -> Dict[str, str]:
    """Note-friendly API usage dashboard fields."""
    calls = max(0, int(calls))
    limit = max(1, int(limit))
    remaining = max(0, int(remaining))
    pct = min(100, int(round(100.0 * calls / limit)))
    # Colour: green under 70%, yellow 70–89%, red 90%+ or suspended
    if suspended or pct >= 90:
        flap, flap_name = RED, "red"
    elif pct >= 70:
        flap, flap_name = YELLOW, "yellow"
    else:
        flap, flap_name = GREEN, "green"

    # Row1: flap + API + pct
    r1_body = f" API {pct}%"
    r1 = f"{flap}{r1_body}"
    while _tile_len(r1) > 15 and len(r1_body) > 4:
        r1_body = r1_body[:-1]
        r1 = f"{flap}{r1_body}"

    r2 = _pad(f"{calls}/{limit}")
    if suspended:
        r3 = _pad("SUSPENDED")
        status = "SUSPENDED"
    else:
        r3 = _pad(f"{remaining} LEFT")
        status = "OK" if pct < 90 else "HIGH"

    block = f"{r1}\n{r2}\n{r3}"
    return {
        "api_usage_note_row1": r1,
        "api_usage_note_row2": r2,
        "api_usage_note_row3": r3,
        "api_usage_note_block": block,
        "api_usage_percent": str(pct),
        "api_usage_status": status,
        "api_usage_indicator": flap,
        "api_usage_indicator_name": flap_name,
        "api_calls_today": str(calls),
        "api_budget_limit": str(limit),
        "api_budget_remaining": str(remaining),
    }

class HomeConnectPlugin(PluginBase):
    """Home Connect via Authorization Code Grant Flow."""

    @property
    def plugin_id(self) -> str:
        return "home_connect"

    def validate_config(self, config: Dict[str, Any]) -> List[str]:
        errors: List[str] = []
        refresh = config.get("refresh_seconds", 300)
        if not isinstance(refresh, int) or refresh < MIN_POLL_SECONDS:
            errors.append(
                f"refresh_seconds must be an integer >= {MIN_POLL_SECONDS} (5 minutes max frequency)"
            )
        stale = config.get("max_stale_cache_seconds", MAX_STALE_CACHE_SECONDS)
        if stale is not None and (
            not isinstance(stale, int) or stale < 300 or stale > 86400
        ):
            errors.append("max_stale_cache_seconds must be 300–86400 (default 21600 = 6h)")
        for key in (
            "run_refresh_now",
            "monitor_window_enabled",
            "exchange_authorization_code",
            "get_oauth_tokens",
            "clear_stored_tokens",
        ):
            if key in config and not isinstance(config[key], bool):
                errors.append(f"{key} must be a boolean")
        for key, default in (("monitor_start", "07:30"), ("monitor_end", "23:45")):
            val = config.get(key, default)
            if not isinstance(val, str):
                errors.append(f"{key} must be HH:MM")
            else:
                try:
                    _parse_hhmm(val, default)
                except Exception:
                    errors.append(f"{key} must be HH:MM")
        return errors

    def on_config_change(self, old_config: Dict[str, Any], new_config: Dict[str, Any]) -> None:
        try:
            token_fields = (
                "fiestaboard_client_id", "client_id", "fiestaboard_client_secret",
                "client_secret", "refresh_token", "stored_refresh_token",
                "access_token", "stored_access_token", "id_token",
            )
            token_inputs_changed = any(
                (old_config.get(key) or "") != (new_config.get(key) or "")
                for key in token_fields
            )
            clear_requested = bool(new_config.get("clear_stored_tokens", False))
            for key in (
                "fiestaboard_client_secret",
                "client_secret",
                "refresh_token",
                "id_token",
                "access_token",
                "stored_refresh_token",
                "stored_access_token",
            ):
                val = new_config.get(key)
                if isinstance(val, str) and val and not val.startswith(("enc:", "obf:")):
                    new_config[key] = encrypt_secret(val)
            if clear_requested:
                new_config["stored_refresh_token"] = ""
                new_config["stored_access_token"] = ""
                new_config["refresh_token"] = ""
                new_config["id_token"] = ""
                new_config["access_token"] = ""
                new_config["authorization_code"] = ""
                new_config["clear_stored_tokens"] = False
                logger.info("Home Connect: stored tokens cleared")
            self.config = dict(new_config)
            self.clear_cache()
            if token_inputs_changed or clear_requested:
                # The clear-token action and credential changes must invalidate both
                # memory and disk token caches, otherwise a previous account token
                # could be resurrected after a container restart.
                _TOKEN_CACHE["access_token"] = ""
                _TOKEN_CACHE["expires_at"] = 0.0
                if token_inputs_changed:
                    _APPLIANCE_POLL_CACHE.clear()
                    _DISCOVERY_CACHE["appliances"] = None
                    _DISCOVERY_CACHE["fetched_at"] = 0.0
                    _PROGRAM_CACHE.clear()
                    _DATA_CACHE["data"] = None
                    _DATA_CACHE["fetched_at"] = 0.0
                _save_persistent_state()
        except Exception as e:
            logger.warning("on_config_change: %s", e)


    @staticmethod
    def _redact_secret(value: str, keep: int = 6) -> str:
        """Safe preview for debug logs (not full token)."""
        if not value:
            return "(empty)"
        if len(value) <= keep * 2:
            return value[:2] + "…" + value[-2:] if len(value) > 4 else "****"
        return f"{value[:keep]}…{value[-keep:]} (len={len(value)})"

    def _prepare_credentials(self) -> Dict[str, str]:
        """Decrypt all secret settings for this refresh cycle (manual or automatic).

        Values are returned in plaintext for API use only; config stays encrypted at rest.
        Logs never include secret values — only presence, length, and decrypt success.
        """
        secret_keys = (
            "fiestaboard_client_secret",
            "client_secret",
            "refresh_token",
            "id_token",
            "access_token",
            "stored_refresh_token",
            "stored_access_token",
        )
        out: Dict[str, str] = {}
        decrypt_failures: List[str] = []
        for key in secret_keys:
            raw = str(self.config.get(key) or "")
            if not raw:
                out[key] = ""
                logger.debug("Home Connect decrypt %s: (not set)", key)
                continue
            was_encrypted = raw.startswith(("enc:", "obf:"))
            plain = decrypt_secret(raw)
            out[key] = plain if plain is not None else ""
            if was_encrypted and not out[key]:
                decrypt_failures.append(key)
                logger.warning(
                    "Home Connect: failed to decrypt %s (stored_len=%s) — "
                    "check HOME_CONNECT_FERNET_KEY / FIESTABOARD_SECRET_KEY consistency",
                    key,
                    len(raw),
                )
            else:
                logger.debug(
                    "Home Connect decrypt %s: stored=%s present=%s len=%s",
                    key,
                    "encrypted" if was_encrypted else "plaintext",
                    bool(out[key]),
                    len(out[key]),
                )
        if decrypt_failures:
            logger.warning(
                "Home Connect: decryption failed for: %s. "
                "Previously stored tokens may be unreadable after a key change.",
                ", ".join(decrypt_failures),
            )
        logger.info(
            "Home Connect credentials prepared: refresh=%s stored_refresh=%s "
            "access=%s stored_access=%s client_secret=%s decrypt_failures=%s",
            "yes" if out.get("refresh_token") else "no",
            "yes" if out.get("stored_refresh_token") else "no",
            "yes" if out.get("access_token") else "no",
            "yes" if out.get("stored_access_token") else "no",
            "yes"
            if (out.get("fiestaboard_client_secret") or out.get("client_secret"))
            else "no",
            len(decrypt_failures),
        )
        return out

    def _api_roots(self) -> Tuple[str, str, str]:
        if bool(self.config.get("use_simulator", False)):
            return SIM_API_HOST, SIM_AUTH_URL, SIM_TOKEN_URL
        return API_HOST, AUTH_URL, TOKEN_URL

    def _client_ids(self) -> Tuple[str, str, str]:
        api_web = (self.config.get("api_web_client_id") or self.config.get("client_id") or "").strip()
        fb_id = (
            self.config.get("fiestaboard_client_id")
            or self.config.get("client_id")
            or api_web
            or ""
        ).strip()
        creds = getattr(self, "_creds", None) or self._prepare_credentials()
        fb_secret = (
            creds.get("fiestaboard_client_secret")
            or creds.get("client_secret")
            or ""
        )
        return api_web, fb_id, fb_secret

    def _redirect_uri(self) -> str:
        return (self.config.get("redirect_uri") or DEFAULT_REDIRECT).strip() or DEFAULT_REDIRECT

    def _scopes(self) -> str:
        return (self.config.get("oauth_scopes") or DEFAULT_SCOPES).strip() or DEFAULT_SCOPES

    def build_authorize_url(self) -> str:
        """URL the user opens to log in and approve the app."""
        _, auth_url, _ = self._api_roots()
        _, fb_id, _ = self._client_ids()
        if not fb_id:
            return ""
        params = {
            "response_type": "code",
            "client_id": fb_id,
            "redirect_uri": self._redirect_uri(),
            "scope": self._scopes(),
        }
        return auth_url + "?" + urllib.parse.urlencode(params)

    def _token_request(self, body: Dict[str, str]) -> Dict[str, Any]:
        if self._budget_remaining() <= 0:
            self._suspend_for_429(3600, "local daily API budget exhausted (925/day)")
            raise HomeConnectRateLimitError(
                "local daily API budget exhausted before OAuth token exchange",
                retry_after=max(1, int(_RATE_LIMIT["suspended_until"] - time.time())),
            )
        _, _, token_url = self._api_roots()
        grant = (body.get("grant_type") or "").strip() or "unknown"
        # Never log secrets: only presence + length of sensitive fields
        has_refresh = bool(body.get("refresh_token"))
        has_secret = bool(body.get("client_secret"))
        has_code = bool(body.get("code"))
        has_client_id = bool(body.get("client_id"))
        logger.info(
            "Home Connect token request: grant=%s client_id_present=%s "
            "client_secret_present=%s refresh_token_present=%s "
            "refresh_token_len=%s authorization_code_present=%s url=%s",
            grant,
            has_client_id,
            has_secret,
            has_refresh,
            len(body.get("refresh_token") or ""),
            has_code,
            token_url,
        )
        data = urllib.parse.urlencode({k: v for k, v in body.items() if v}).encode("utf-8")
        req = urllib.request.Request(
            token_url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": UA,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                status = getattr(resp, "status", None) or resp.getcode()
                raw = resp.read().decode("utf-8")
                payload = json.loads(raw)
                # Token endpoint counts toward daily Home Connect budget
                try:
                    self._budget_consume(1)
                except Exception:
                    pass
                has_access = bool(payload.get("access_token"))
                has_new_refresh = bool(payload.get("refresh_token"))
                err_key = payload.get("error") or ""
                err_desc = payload.get("error_description") or payload.get("error_uri") or ""
                logger.info(
                    "Home Connect token response: http_status=%s access_token_present=%s "
                    "access_token_len=%s refresh_token_present=%s expires_in=%s "
                    "error_key=%s error_description=%s",
                    status,
                    has_access,
                    len(payload.get("access_token") or ""),
                    has_new_refresh,
                    payload.get("expires_in"),
                    err_key or "(none)",
                    (str(err_desc)[:120] if err_desc else "(none)"),
                )
                if err_key and not has_access:
                    raise RuntimeError(
                        f"Token endpoint error: {err_key}"
                        + (f" — {err_desc}" if err_desc else "")
                    )
                return payload
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")[:400]
            err_key = ""
            err_desc = ""
            try:
                err_json = json.loads(err_body)
                if isinstance(err_json, dict):
                    err_key = str(err_json.get("error") or err_json.get("key") or "")
                    err_desc = str(
                        err_json.get("error_description")
                        or err_json.get("description")
                        or ""
                    )[:120]
            except Exception:
                pass
            logger.warning(
                "Home Connect token request HTTP error: status=%s error_key=%s "
                "error_description=%s body_len=%s",
                e.code,
                err_key or "(none)",
                err_desc or "(none)",
                len(err_body),
            )
            if e.code == 429:
                retry_after = None
                if e.headers and e.headers.get("Retry-After"):
                    try:
                        retry_after = int(e.headers.get("Retry-After"))
                    except ValueError:
                        pass
                self._suspend_for_429(retry_after, err_body)
                effective_retry = max(1, int(_RATE_LIMIT["suspended_until"] - time.time()))
                raise HomeConnectRateLimitError(err_body, retry_after=effective_retry) from e
            detail = err_desc or err_body[:200]
            raise RuntimeError(
                f"Token request failed: HTTP {e.code}"
                + (f" [{err_key}]" if err_key else "")
                + (f" {detail}" if detail else "")
            ) from e
        except urllib.error.URLError as e:
            logger.warning("Home Connect token request network error: %s", e)
            raise RuntimeError(f"Token request network error: {e}") from e

    def _persist_tokens(self, payload: Dict[str, Any]) -> str:
        access = payload.get("access_token") or ""
        refresh = payload.get("refresh_token") or ""
        id_tok = payload.get("id_token") or ""
        expires_in = payload.get("expires_in")
        if access:
            enc = encrypt_secret(access)
            self.config["stored_access_token"] = enc
            self.config["access_token"] = enc
            # Keep process + disk token cache in sync so restarts can reuse access
            _TOKEN_CACHE["access_token"] = access
            try:
                skew = 120  # refresh a little early
                if expires_in is not None:
                    # Store the real expiry; _get_token applies TOKEN_REFRESH_SKEW once.
                    _TOKEN_CACHE["expires_at"] = time.time() + max(60, int(expires_in))
                else:
                    _TOKEN_CACHE["expires_at"] = time.time() + (24 * 3600)
            except (TypeError, ValueError):
                _TOKEN_CACHE["expires_at"] = time.time() + (24 * 3600)
        if refresh:
            enc = encrypt_secret(refresh)
            self.config["stored_refresh_token"] = enc
            self.config["refresh_token"] = enc
        if id_tok:
            self.config["id_token"] = encrypt_secret(id_tok)
        if not access:
            err = (
                payload.get("error_description")
                or payload.get("error")
                or "no access_token in token response"
            )
            logger.warning(
                "Home Connect persist_tokens: no access_token (error=%s)",
                str(err)[:120],
            )
            raise RuntimeError(str(err))
        # Clear one-time code / button flags after success
        self.config["authorization_code"] = ""
        self.config["exchange_authorization_code"] = False
        self.config["get_oauth_tokens"] = False
        try:
            _save_persistent_state()
            logger.info(
                "Home Connect tokens persisted: access_token_len=%s "
                "refresh_token_updated=%s expires_at=%s config_fields=access+stored_access"
                "%s",
                len(access),
                "yes" if refresh else "no",
                int(_TOKEN_CACHE.get("expires_at") or 0),
                "+refresh+stored_refresh" if refresh else "",
            )
        except Exception as e:
            logger.warning("Home Connect: state file save after token persist failed: %s", e)
        return access

    def _exchange_authorization_code(self) -> str:
        """Authorization Code Grant — exchange ?code= for tokens."""
        _, fb_id, fb_secret = self._client_ids()
        code = (self.config.get("authorization_code") or "").strip()
        # Allow pasting full redirect URL
        if "code=" in code:
            qs = urllib.parse.urlparse(code)
            if not qs.query and code.startswith("http"):
                qs = urllib.parse.urlparse(code)
            parsed = urllib.parse.parse_qs(qs.query if qs.query else code.split("?", 1)[-1])
            code = (parsed.get("code") or [code])[0]
        if not fb_id or not code:
            raise RuntimeError(
                "Set Fiestaboard Client ID and paste the authorization code (or full redirect URL)"
            )
        body = {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": fb_id,
            "redirect_uri": self._redirect_uri(),
        }
        if fb_secret:
            body["client_secret"] = fb_secret
        payload = self._token_request(body)
        return self._persist_tokens(payload)

    def _token_from_config(self, *keys: str) -> str:
        """First non-empty decrypted token among setting keys (user field then stored)."""
        creds = getattr(self, "_creds", None)
        for key in keys:
            if creds is not None and creds.get(key):
                return creds[key]
            raw = str(self.config.get(key) or "")
            plain = decrypt_secret(raw) if raw else ""
            if plain and not plain.startswith(("enc:", "obf:")):
                return plain
            if raw and not raw.startswith(("enc:", "obf:")):
                return raw.strip()
        return ""

    def _get_token(self) -> str:
        """Reuse a valid access token and serialize refreshes across plugin calls."""
        self._creds = self._prepare_credentials()
        _, fb_id, fb_secret = self._client_ids()
        refresh = self._token_from_config("refresh_token", "stored_refresh_token")
        stored_access = self._token_from_config("access_token", "stored_access_token")
        id_tok = self._token_from_config("id_token")
        now = time.time()

        # A successful OAuth response is reusable until the expiry safety margin.
        # This check must precede refresh-token handling: the old implementation
        # exchanged the refresh token on every 5-minute plugin invocation.
        cached = str(_TOKEN_CACHE.get("access_token") or "").strip()
        expires_at = float(_TOKEN_CACHE.get("expires_at") or 0)
        if cached and expires_at > now + TOKEN_REFRESH_SKEW:
            logger.debug("Home Connect: reusing access token; expires in %ss",
                         int(expires_at - now))
            return cached

        get_tokens = bool(self.config.get("get_oauth_tokens", False))
        exchange = bool(self.config.get("exchange_authorization_code", False))
        has_code = bool((self.config.get("authorization_code") or "").strip())
        if (get_tokens or exchange or has_code) and has_code:
            logger.info("Home Connect: explicit authorization-code exchange requested")
            return self._exchange_authorization_code()

        if refresh:
            if not fb_id:
                raise RuntimeError(
                    "Home Connect authentication failed: refresh token is stored "
                    "but Fiestaboard Client ID is missing."
                )
            with _TOKEN_LOCK:
                # Another invocation may have refreshed while this one waited.
                cached = str(_TOKEN_CACHE.get("access_token") or "").strip()
                expires_at = float(_TOKEN_CACHE.get("expires_at") or 0)
                now = time.time()
                if cached and expires_at > now + TOKEN_REFRESH_SKEW:
                    return cached
                body = {"grant_type": "refresh_token", "refresh_token": refresh,
                        "client_id": fb_id}
                if fb_secret:
                    body["client_secret"] = fb_secret
                logger.info("Home Connect: access token expired/near expiry; refreshing once")
                try:
                    return self._persist_tokens(self._token_request(body))
                except HomeConnectRateLimitError:
                    raise
                except Exception as e:
                    logger.warning("Home Connect refresh failed: %s", e)
                    raise RuntimeError(
                        f"Home Connect authentication failed: refresh token exchange failed ({e})."
                    ) from e

        # Access-only configurations cannot renew; use their supplied access token.
        if stored_access:
            logger.info("Home Connect: using configured access token (no refresh token)")
            return stored_access
        if id_tok:
            logger.warning("Home Connect id_token is present but is not an API bearer token")
        auth_url = self.build_authorize_url()
        if get_tokens:
            raise RuntimeError(
                "Get tokens via OAuth: open authorize_url, paste the returned code, "
                "then Save again with Get tokens ON. " +
                (auth_url or "Set Fiestaboard Client ID first.")
            )
        raise RuntimeError(
            "Not authorized. Enter a refresh_token or use Get tokens via OAuth. " +
            (auth_url or "(set Client ID first)")
        )

    def _cache_age_seconds(self) -> Optional[float]:
        ts = float(_DATA_CACHE.get("fetched_at") or 0)
        if not ts:
            return None
        return time.time() - ts

    def _cache_is_fresh_enough(self, max_age: Optional[float] = None) -> bool:
        """True if last successful snapshot exists and is under max stale age."""
        age = self._cache_age_seconds()
        if age is None or not _DATA_CACHE.get("data"):
            return False
        limit = float(max_age if max_age is not None else MAX_STALE_CACHE_SECONDS)
        # Allow config override
        try:
            cfg = int(self.config.get("max_stale_cache_seconds") or 0)
            if cfg >= 300:
                limit = float(cfg)
        except (TypeError, ValueError):
            pass
        return age <= limit

    def _rate_limit_active(self) -> bool:
        return time.time() < float(_RATE_LIMIT.get("suspended_until") or 0)

    def _suspend_for_429(self, retry_after: Optional[int], message: str = "") -> None:
        low = (message or "").lower()
        # Our own conservative budget resets at UTC midnight. Provider 429s do
        # not: honour Retry-After, or the provider's explicit remaining-period
        # message when the header is absent.
        if "local daily api budget exhausted" in low:
            now = time.time()
            gm = time.gmtime(now)
            elapsed = gm.tm_hour * 3600 + gm.tm_min * 60 + gm.tm_sec
            wait = max(60, 86400 - elapsed + 60)
        else:
            parsed = re.search(r"remaining period of\s+(\d+)\s+seconds", low)
            provider_wait = int(parsed.group(1)) if parsed else 0
            wait = max(60, int(retry_after or provider_wait or 3600))
        _RATE_LIMIT["suspended_until"] = time.time() + wait
        _RATE_LIMIT["last_429_message"] = (message or "")[:200]
        logger.warning(
            "Home Connect rate limited — suspending API calls for %ss until %s",
            wait,
            time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(_RATE_LIMIT["suspended_until"])),
        )
        _save_persistent_state()

    def _budget_day_key(self) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime())

    def _budget_remaining(self) -> int:
        key = self._budget_day_key()
        if _API_BUDGET.get("day_key") != key:
            _API_BUDGET["day_key"] = key
            _API_BUDGET["count"] = 0
        return max(0, DAILY_API_BUDGET - int(_API_BUDGET.get("count") or 0))

    def _budget_consume(self, n: int = 1) -> None:
        key = self._budget_day_key()
        if _API_BUDGET.get("day_key") != key:
            _API_BUDGET["day_key"] = key
            _API_BUDGET["count"] = 0
        _API_BUDGET["count"] = int(_API_BUDGET.get("count") or 0) + n
        logger.debug(
            "Home Connect API budget: %s/%s used (UTC day %s)",
            _API_BUDGET["count"],
            DAILY_API_BUDGET,
            key,
        )
        _save_persistent_state()

    def _api_get(self, path: str, token: str, accept_language: str = "") -> Dict[str, Any]:
        if self._rate_limit_active():
            raise HomeConnectRateLimitError(
                _RATE_LIMIT.get("last_429_message") or "rate limit suspension active",
                retry_after=max(1, int(_RATE_LIMIT["suspended_until"] - time.time())),
            )
        if self._budget_remaining() <= 0:
            # Suspend until next UTC midnight
            self._suspend_for_429(3600, "local daily API budget exhausted (925/day)")
            raise HomeConnectRateLimitError(
                "local daily API budget exhausted",
                retry_after=max(1, int(_RATE_LIMIT["suspended_until"] - time.time())),
            )
        host, _, _ = self._api_roots()
        req = urllib.request.Request(
            host.rstrip("/") + path,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.bsh.sdk.v1+json",
                "User-Agent": UA,
                **({"Accept-Language": accept_language} if accept_language else {}),
            },
        )
        last_err: Optional[Exception] = None
        for attempt in range(1, HTTP_RETRY_MAX + 1):
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    self._budget_consume(1)
                    return body
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", errors="replace")[:500]
                if e.code == 429:
                    retry_after = None
                    if e.headers and e.headers.get("Retry-After"):
                        try:
                            retry_after = int(e.headers.get("Retry-After"))
                        except ValueError:
                            pass
                    self._suspend_for_429(retry_after, body)
                    effective_retry = max(1, int(_RATE_LIMIT["suspended_until"] - time.time()))
                    raise HomeConnectRateLimitError(
                        body or "HTTP 429", retry_after=effective_retry
                    ) from e
                if e.code in HTTP_RETRY_STATUS and attempt < HTTP_RETRY_MAX:
                    delay = HTTP_RETRY_BACKOFF_SEC * attempt
                    logger.warning(
                        "Home Connect HTTP %s on %s (attempt %s/%s) — retry in %ss",
                        e.code,
                        path,
                        attempt,
                        HTTP_RETRY_MAX,
                        delay,
                    )
                    time.sleep(delay)
                    last_err = RuntimeError(f"API {path} HTTP {e.code}: {body}")
                    continue
                raise RuntimeError(f"API {path} HTTP {e.code}: {body}") from e
            except urllib.error.URLError as e:
                if attempt < HTTP_RETRY_MAX:
                    delay = HTTP_RETRY_BACKOFF_SEC * attempt
                    logger.warning(
                        "Home Connect network error on %s (attempt %s/%s): %s",
                        path,
                        attempt,
                        HTTP_RETRY_MAX,
                        e,
                    )
                    time.sleep(delay)
                    last_err = e
                    continue
                raise RuntimeError(f"API {path} network error: {e}") from e
        if last_err:
            raise last_err
        raise RuntimeError(f"API {path} failed after retries")

    def _list_appliances(self, token: str, force: bool = False) -> List[Dict[str, Any]]:
        """Return appliances; cache discovery for DISCOVERY_TTL_SECONDS (default 6h)."""
        age = time.time() - float(_DISCOVERY_CACHE.get("fetched_at") or 0)
        cached = _DISCOVERY_CACHE.get("appliances")
        if (
            not force
            and cached is not None
            and age < DISCOVERY_TTL_SECONDS
        ):
            logger.debug(
                "Home Connect: discovery cache hit (%s appliances, age %ss)",
                len(cached),
                int(age),
            )
            return list(cached)
        data = self._api_get("/api/homeappliances", token)
        apps = list((data.get("data") or {}).get("homeappliances") or [])
        _DISCOVERY_CACHE["appliances"] = apps
        _DISCOVERY_CACHE["fetched_at"] = time.time()
        _save_persistent_state()
        return list(apps)

    def _appliance_status(self, token: str, ha_id: str) -> List[Dict[str, Any]]:
        try:
            data = self._api_get(f"/api/homeappliances/{ha_id}/status", token)
            return list((data.get("data") or {}).get("status") or [])
        except Exception as e:
            logger.warning("status %s: %s", ha_id, e)
            return []

    def _appliance_settings(self, token: str, ha_id: str) -> List[Dict[str, Any]]:
        """Read settings for supported cooktops (power, child lock, ventilation)."""
        try:
            data = self._api_get(f"/api/homeappliances/{ha_id}/settings", token)
            return list((data.get("data") or {}).get("settings") or [])
        except Exception as e:
            logger.debug("settings %s: %s", ha_id, e)
            return []

    def _operation_looks_active(self, status_items: List[Dict[str, Any]]) -> bool:
        for it in status_items or []:
            key = str(it.get("key") or "")
            val = str(it.get("displayvalue") or it.get("value") or "").lower()
            val = val.replace(" ", "").replace("_", "").replace(".", "")
            if "OperationState" in key or "operationstate" in key.lower():
                # Exact-ish state tokens (avoid "action" matching inside "Inactive")
                active_tokens = (
                    "run",
                    "running",
                    "active",
                    "delayedstart",
                    "pause",
                    "paused",
                    "actionrequired",
                    "hold",
                )
                inactive_tokens = (
                    "ready",
                    "inactive",
                    "idle",
                    "finished",
                    "finalize",
                    "off",
                )
                if any(t == val or val.endswith(t) or t in val for t in inactive_tokens):
                    if not any(t == val or val.endswith("." + t) for t in active_tokens):
                        # e.g. BSH.Common.EnumType.OperationState.Inactive
                        if "inactive" in val or "ready" in val or "finished" in val:
                            return False
                if any(
                    t in val
                    for t in (
                        "operationstate.run",
                        "operationstate.running",
                        "operationstate.active",
                        "operationstate.delayedstart",
                        "operationstate.pause",
                        "operationstate.actionrequired",
                        ".run",
                        ".running",
                        ".active",
                        ".delayedstart",
                        ".pause",
                        ".actionrequired",
                    )
                ):
                    return True
                if val in active_tokens or any(val.endswith(t) for t in active_tokens):
                    return True
                return False
        return False

    def _status_already_has_remaining(self, status_items: List[Dict[str, Any]]) -> bool:
        for it in status_items or []:
            key = str(it.get("key") or "").lower()
            if "remaining" in key:
                return True
        return False

    def _appliance_time_items(
        self,
        token: str,
        ha_id: str,
        status_items: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """Attach active-program data only when needed.

        The friendly programme name/key is cached once per run and persisted across
        plugin restarts. Active-program options are fetched on the per-appliance
        polling cadence even if status already includes remaining time, because
        elapsed time, estimate flags and auto-counting deltas may exist only here.
        """
        items: List[Dict[str, Any]] = []
        if status_items is None:
            status_items = self._appliance_status(token, ha_id)
        items.extend(status_items)
        if not self._operation_looks_active(status_items):
            has_operation_state = any(
                "operationstate" in str(it.get("key") or "").lower()
                for it in status_items
            )
            if has_operation_state and _PROGRAM_CACHE.pop(ha_id, None) is not None:
                _save_persistent_state()
            return items
        needs_name = not bool((_PROGRAM_CACHE.get(ha_id) or {}).get("key"))
        # Always retrieve active-program options when this poll is due. Status can
        # contain RemainingProgramTime while omitting ElapsedProgramTime, its
        # auto-counting delta, and the estimate flag.
        if self._budget_remaining() < 1:
            return items
        try:
            data = self._api_get(
                f"/api/homeappliances/{ha_id}/programs/active", token,
                accept_language="en" if needs_name else "",
            )
            prog = (data.get("data") or {}) if isinstance(data, dict) else {}
            key = str(prog.get("key") or "")
            opts = prog.get("options") or []
            if isinstance(opts, list):
                items.extend(opts)

            # Temporary diagnostic: record only timing/progress option fields.
            # Never log tokens, appliance IDs, or the complete API response.
            diagnostic_terms = (
                "elapsedprogramtime",
                "remainingprogramtime",
                "remainingprogramtimeisestimated",
                "estimatedtotalprogramtime",
                "programprogress",
                "autocountingdeltapersecond",
            )
            diagnostic_options = []
            if isinstance(opts, list):
                for option in opts:
                    if not isinstance(option, dict):
                        continue
                    option_key = str(option.get("key") or "")
                    if any(term in option_key.lower() for term in diagnostic_terms):
                        diagnostic_options.append({
                            "key": option_key,
                            "value": option.get("value"),
                            "displayvalue": option.get("displayvalue") or option.get("displayValue"),
                        })
            logger.info(
                "Home Connect active-programme diagnostic: response=success "
                "options_type=%s option_count=%d programme_key_present=%s timing_options=%s",
                type(opts).__name__,
                len(opts) if isinstance(opts, list) else 0,
                bool(key),
                json.dumps(diagnostic_options, ensure_ascii=True, default=str)[:1600],
            )

            if needs_name and key:
                name = str(prog.get("name") or "")
                if not name and isinstance(opts, list):
                    for option in opts:
                        if isinstance(option, dict) and str(option.get("key") or "").endswith("ProgramName"):
                            name = str(option.get("displayvalue") or option.get("displayValue") or option.get("value") or "")
                            if name:
                                break
                _PROGRAM_CACHE[ha_id] = {"key": key, "name": name or key.rsplit(".", 1)[-1]}
                _save_persistent_state()
        except Exception as e:
            logger.warning(
                "Home Connect active-programme diagnostic: response=error exception_type=%s",
                type(e).__name__,
            )
        return items

    def _idle_poll_interval(self, name: str, type_raw: str, active: bool) -> int:
        """Usage-weighted idle intervals; active appliances are checked each 300s cycle."""
        if active:
            return MIN_POLL_SECONDS
        code = appliance_type_code(name, type_raw)
        local_now = datetime.now(ZoneInfo("Europe/London"))
        weekend = local_now.weekday() >= 5
        if code == "DWASH":
            return 15 * 60
        if code == "WASHM":
            return 15 * 60 if weekend else 30 * 60
        if code == "MWOVN":
            return 10 * 60
        if code == "MOVEN":
            return 4 * 60 * 60
        if code == "INHOB":
            # Peak weighting only; hob monitoring remains enabled all day.
            return 20 * 60 if 16 <= local_now.hour < 20 else 60 * 60
        return 30 * 60

    def _cooktop_settings_interval(self) -> int:
        local_now = datetime.now(ZoneInfo("Europe/London"))
        return 20 * 60 if 16 <= local_now.hour < 20 else 60 * 60

    def _pick_status_summary(self, items: List[Dict[str, Any]]) -> Tuple[str, str]:
        by_key = {str(i.get("key") or ""): i for i in items}
        primary = detail = ""
        for key in (
            "BSH.Common.Status.OperationState",
            "BSH.Common.Status.DoorState",
            "BSH.Common.Status.RemoteControlActive",
        ):
            if key in by_key:
                val = by_key[key].get("displayvalue") or by_key[key].get("value") or ""
                name = key.split(".")[-1]
                if not primary:
                    primary = f"{name} {val}"
                else:
                    detail = f"{name} {val}"
                    break
        if not primary and items:
            it = items[0]
            primary = f"{it.get('key', '')} {it.get('displayvalue') or it.get('value') or ''}"
        if not detail and len(items) > 1:
            it = items[1]
            detail = str(it.get("displayvalue") or it.get("value") or "")
        return str(primary), str(detail)

    def _auth_meta(self) -> Dict[str, str]:
        _, fb_id, fb_secret = self._client_ids()
        has_refresh = bool(
            self._token_from_config("refresh_token", "stored_refresh_token")
        )
        has_id = bool(self._token_from_config("id_token"))
        has_access = bool(
            self._token_from_config("access_token", "stored_access_token")
        )
        if has_refresh:
            status = "AUTHORIZED"
        elif has_id:
            status = "ID_TOKEN"
        elif has_access:
            status = "ACCESS_ONLY"
        elif fb_id and fb_secret:
            status = "NEEDS_CODE"
        elif fb_id:
            status = "NEEDS_SECRET_OR_CODE"
        else:
            status = "NEEDS_CLIENT_ID"
        auth_url = self.build_authorize_url()
        if status in ("NEEDS_CODE", "NEEDS_SECRET_OR_CODE", "NEEDS_CLIENT_ID"):
            hint = "Open authorize_url, then paste code and use Get tokens via OAuth"
        elif status == "AUTHORIZED":
            hint = "Tokens stored — refresh_token active"
        else:
            hint = "Using token priority refresh > id > access"
        return {
            "plugin_version": "2.8.3",
            "release_date": "31-Dec-2026",
            "oauth_flow": "authorization_code",
            "auth_status": status,
            "authorize_url": (auth_url or "")[:500],
            "redirect_uri": self._redirect_uri()[:120],
            "has_refresh_token": "YES" if has_refresh else "NO",
            "has_id_token": "YES" if has_id else "NO",
            "has_access_token": "YES" if has_access else "NO",
            "oauth_hint": hint[:80],
            "fiestaboard_client_id": (fb_id or "")[:40],
        }

    def fetch_data(self) -> PluginResult:
        try:
            # Decrypt secrets before manual refresh (run_refresh_now) or automated poll
            _load_persistent_state()
            self._creds = self._prepare_credentials()

            force = bool(self.config.get("run_refresh_now", False))
            start = str(self.config.get("monitor_start", "07:30") or "07:30")
            end = str(self.config.get("monitor_end", "23:45") or "23:45")
            window_enabled = bool(self.config.get("monitor_window_enabled", True))
            in_window = (not window_enabled) or _in_monitor_window(start, end)
            refresh_seconds = int(self.config.get("refresh_seconds", 300) or 300)
            # Enforce maximum poll frequency: once per 5 minutes (unless forced)
            min_poll = max(MIN_POLL_SECONDS, refresh_seconds)
            refresh_seconds = max(refresh_seconds, MIN_POLL_SECONDS)

            meta = {
                **self._auth_meta(),
                "monitor_window_active": "YES" if in_window else "NO",
                "monitor_start": start,
                "monitor_end": end,
                "run_refresh_now": "YES" if force else "NO",
                "refresh_seconds": str(refresh_seconds),
                "suggested_refresh_seconds": str(refresh_seconds),
                "min_poll_seconds": str(MIN_POLL_SECONDS),
                "adaptive_polling": "YES",
                "polling_timezone": "Europe/London",
                "priority_order": "DISHWASHER,WASHER,MICROWAVE,OVEN,HOB",
                "rate_limit_suspended": "YES" if self._rate_limit_active() else "NO",
                "discovery_cache_age": str(
                    int(time.time() - float(_DISCOVERY_CACHE.get("fetched_at") or 0))
                    if _DISCOVERY_CACHE.get("fetched_at")
                    else ""
                ),
                "cache_age_seconds": str(
                    int(time.time() - float(_DATA_CACHE.get("fetched_at") or 0))
                    if _DATA_CACHE.get("fetched_at")
                    else ""
                ),
            }
            meta.update(
                build_api_usage_dashboard(
                    calls=int(_API_BUDGET.get("count") or 0),
                    limit=DAILY_API_BUDGET,
                    remaining=self._budget_remaining(),
                    suspended=self._rate_limit_active(),
                )
            )
            meta["state_file"] = _get_state_path()[:120]
            meta["max_stale_cache_seconds"] = str(
                int(self.config.get("max_stale_cache_seconds") or MAX_STALE_CACHE_SECONDS)
            )
            meta["token_expires_at"] = (
                time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(_TOKEN_CACHE.get("expires_at") or 0)))
                if _TOKEN_CACHE.get("expires_at")
                else ""
            )

            def _with_cache_flags(data: Dict[str, Any], *, from_cache: bool, stale: bool = False) -> Dict[str, Any]:
                data = dict(data)
                data.update(meta)
                data["data_from_cache"] = "YES" if from_cache else "NO"
                data["data_stale"] = "YES" if stale else "NO"
                if _DATA_CACHE.get("fetched_at"):
                    data["cache_fetched_at"] = time.strftime(
                        "%Y-%m-%d %H:%M:%S UTC",
                        time.gmtime(float(_DATA_CACHE["fetched_at"])),
                    )
                return data

            def _serve_cache(stale: bool = False, error: str = "") -> Optional[PluginResult]:
                cached = _DATA_CACHE.get("data")
                if not cached:
                    return None
                # Refuse extremely old snapshots (beyond max sensible age)
                if not self._cache_is_fresh_enough():
                    age = self._cache_age_seconds()
                    logger.info(
                        "Home Connect: cache too old to serve (age %ss > max %ss)",
                        int(age or 0),
                        int(self.config.get("max_stale_cache_seconds") or MAX_STALE_CACHE_SECONDS),
                    )
                    return None
                data = _with_cache_flags(cached, from_cache=True, stale=stale)
                if error:
                    data["api_warning"] = error[:120]
                age = self._cache_age_seconds()
                if age is not None:
                    data["cache_age_seconds"] = str(int(age))
                data["max_stale_cache_seconds"] = str(
                    int(self.config.get("max_stale_cache_seconds") or MAX_STALE_CACHE_SECONDS)
                )
                return PluginResult(available=True, data=data)

            # Rate-limit suspension: never hit the API; show last good values
            if self._rate_limit_active() and not bool(self.config.get("get_oauth_tokens")):
                remaining = int(_RATE_LIMIT["suspended_until"] - time.time())
                msg = f"rate limited; retry in {remaining}s"
                cached = _serve_cache(stale=True, error=msg)
                if cached:
                    return cached
                block, r1, r2, r3 = abridge_note_block("Home", "rate limit", f"{remaining}s")
                return PluginResult(
                    available=True,
                    data={
                        **meta,
                        "name": "Home",
                        "status": "rate limit",
                        "detail": f"{remaining}s",
                        "note_row1": r1,
                        "note_row2": r2,
                        "note_row3": r3,
                        "note_block": block,
                        "data_from_cache": "NO",
                        "data_stale": "YES",
                        "api_warning": msg,
                    },
                )

            # Fresh cache within min_poll (skip network) unless Run refresh now / OAuth
            cache_age = time.time() - float(_DATA_CACHE.get("fetched_at") or 0)
            oauth_force = bool(
                self.config.get("get_oauth_tokens")
                or self.config.get("exchange_authorization_code")
            )
            if (
                not force
                and not oauth_force
                and _DATA_CACHE.get("data")
                and cache_age < min_poll
            ):
                logger.debug(
                    "Home Connect: serving cache (age %ss < min_poll %ss)",
                    int(cache_age),
                    min_poll,
                )
                return _serve_cache(stale=False)

            if not in_window and not force:
                block, r1, r2, r3 = abridge_note_block("Home", "outside hours", f"{start}-{end}")
                data = self._empty_appliances(
                    {
                        **meta,
                        "appliance_count": "0",
                        "name": "Home",
                        "status": "outside hours",
                        "detail": f"{start}-{end}",
                        "refresh_mode": "OUTSIDE",
                        "note_row1": r1,
                        "note_row2": r2,
                        "note_row3": r3,
                        "note_block": block,
                        "last_updated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                    }
                )
                return PluginResult(available=True, data=data)

            if bool(self.config.get("demo_mode", False)):
                data = self._demo_data()
                data.update(meta)
                data["refresh_mode"] = "FORCED" if force else "ACTIVE"
                return PluginResult(available=True, data=data)

            token = self._get_token()
            appliances = self._list_appliances(token, force=force)
            filt = (self.config.get("appliance_filter") or "").strip().lower()
            if filt:
                parts = [p.strip() for p in filt.split(",") if p.strip()]
                appliances = [
                    a
                    for a in appliances
                    if any(
                        p in (a.get("name") or "").lower() or p in (a.get("type") or "").lower()
                        for p in parts
                    )
                ]
            appliances = appliances[:MAX_APPLIANCES]

            rows: List[Dict[str, str]] = []
            online = 0
            # Spend the limited request budget on the user's appliance priority order.
            priority_order = {"DWASH": 0, "WASHM": 1, "MWOVN": 2, "MOVEN": 3, "INHOB": 4}
            indexed_apps = list(enumerate(appliances))
            indexed_apps.sort(key=lambda pair: priority_order.get(
                appliance_type_code(str(pair[1].get("name") or ""),
                                    str(pair[1].get("type") or "")), 5))
            for idx, app in indexed_apps:
                ha_id = str(app.get("haId") or app.get("id") or "")
                name = str(app.get("name") or app.get("type") or f"App{idx+1}")
                type_raw = str(app.get("type") or "")
                connected = bool(app.get("connected", True))
                if connected:
                    online += 1
                is_cooktop = "cooktop" in type_raw.lower() or "hob" in type_raw.lower() or "induction" in name.lower()
                now = time.time()
                poll_state = _APPLIANCE_POLL_CACHE.setdefault(ha_id, {
                    "status_items": [], "settings_items": [], "time_items": [],
                    "last_status_poll": 0, "last_settings_poll": 0,
                    "last_program_poll": 0, "active": False,
                }) if ha_id else {}
                was_active = bool(poll_state.get("active"))
                status_interval = self._idle_poll_interval(name, type_raw, was_active)
                status_due = bool(ha_id) and (
                    force or not poll_state.get("last_status_poll")
                    or now - float(poll_state.get("last_status_poll") or 0) >= status_interval
                )
                if status_due and self._budget_remaining() > 0:
                    calls_before = int(_API_BUDGET.get("count") or 0)
                    fresh_status = self._appliance_status(token, ha_id)
                    request_succeeded = int(_API_BUDGET.get("count") or 0) > calls_before
                    if request_succeeded:
                        poll_state["last_status_poll"] = now
                        if fresh_status:
                            poll_state["status_items"] = fresh_status
                            detected_active = self._operation_looks_active(fresh_status)
                            if is_cooktop:
                                hob_power = (
                                    extract_hob_monitoring_fields(fresh_status).get("power_state")
                                    or extract_hob_monitoring_fields(
                                        poll_state.get("settings_items") or []
                                    ).get("power_state")
                                )
                                if hob_power == "ON":
                                    detected_active = True
                                elif hob_power == "OFF":
                                    detected_active = False
                            poll_state["active"] = detected_active
                            if poll_state["active"]:
                                poll_state["last_active_seen"] = now
                            else:
                                has_operation_state = any(
                                    "operationstate" in str(item.get("key") or "").lower()
                                    for item in fresh_status
                                )
                                if has_operation_state:
                                    if _PROGRAM_CACHE.pop(ha_id, None) is not None:
                                        _save_persistent_state()
                                    poll_state["time_items"] = fresh_status
                                    poll_state["last_program_poll"] = 0
                        logger.info("Home Connect poll: %s status request completed (active=%s, items=%s)",
                                    name, poll_state.get("active"), len(fresh_status))
                    else:
                        logger.debug("Home Connect poll: status request failed; retaining last status for %s", name)
                status_items = list(poll_state.get("status_items") or [])
                active = bool(poll_state.get("active"))
                settings_items = list(poll_state.get("settings_items") or [])
                if ha_id and is_cooktop:
                    settings_due = force or not poll_state.get("last_settings_poll") or (
                        now - float(poll_state.get("last_settings_poll") or 0)
                        >= self._cooktop_settings_interval()
                    )
                    if settings_due and self._budget_remaining() > 0:
                        calls_before = int(_API_BUDGET.get("count") or 0)
                        fresh_settings = self._appliance_settings(token, ha_id)
                        if int(_API_BUDGET.get("count") or 0) > calls_before:
                            poll_state["last_settings_poll"] = now
                            if fresh_settings:
                                settings_items = fresh_settings
                                poll_state["settings_items"] = fresh_settings
                            hob_power = extract_hob_monitoring_fields(settings_items).get("power_state")
                            if hob_power == "ON":
                                poll_state["active"] = True
                                poll_state["last_active_seen"] = now
                            elif hob_power == "OFF" and not self._operation_looks_active(status_items):
                                poll_state["active"] = False
                active = bool(poll_state.get("active"))
                # Always prefer the latest status snapshot; merge only cached
                # programme/options fields that are absent from that status response.
                status_keys = {str(item.get("key") or "") for item in status_items}
                cached_options = [
                    item for item in (poll_state.get("time_items") or [])
                    if str(item.get("key") or "") not in status_keys
                ]
                time_items = list(status_items) + cached_options
                if active and ha_id:
                    # Active-program options contain elapsed/remaining time and
                    # AutoCountingDeltaPerSecond companions. Refresh at the same
                    # appliance cadence (capped at 15 minutes), even when status
                    # already contains a remaining-time field.
                    needs_program_data = (
                        not time_items
                        or not self._status_already_has_remaining(status_items)
                        or not (_PROGRAM_CACHE.get(ha_id) or {}).get("key")
                    )
                    program_due = force or (
                        needs_program_data
                        and now - float(poll_state.get("last_program_poll") or 0) >= 15 * 60
                    )
                    if program_due and self._budget_remaining() > 0:
                        before_calls = int(_API_BUDGET.get("count") or 0)
                        fresh_time = self._appliance_time_items(token, ha_id, status_items)
                        if int(_API_BUDGET.get("count") or 0) > before_calls:
                            poll_state["time_items"] = fresh_time
                            poll_state["last_program_poll"] = now
                            time_items = fresh_time
                else:
                    time_items = list(status_items)
                hob_fields = extract_hob_monitoring_fields(status_items + time_items + settings_items)
                programme = _PROGRAM_CACHE.get(ha_id) or {}
                programme_key = str(programme.get("key") or "")
                active_programme = str(programme.get("name") or "")
                programme_progress = extract_programme_progress(time_items) or extract_programme_progress(status_items)
                completion_estimated = extract_completion_estimated(time_items) or extract_completion_estimated(status_items)
                primary, detail = self._pick_status_summary(status_items)
                if not connected:
                    primary = "offline"
                # Prefer Home Connect type enum for coding (Microwave, Oven, …)
                code = appliance_type_code(name, type_raw)
                short_name = abridge_status(name, 13)
                short_status = abridge_status(primary, 15)
                short_detail = abridge_status(detail, 15)
                ind = status_indicator(short_status + " " + primary, connected)
                is_on = ind["indicator_label"] == "RUNNING" or (
                    connected
                    and ind["indicator"] == GREEN
                )
                # Treat RUNNING green as on; also active operation keywords
                low_st = (primary + " " + short_status).lower()
                is_on = connected and any(
                    x in low_st
                    for x in ("run", "active", "prog", "operating", "wash", "dry", "cook", "heat", "on")
                ) and not any(
                    x in low_st for x in ("off", "inactive", "ready", "idle", "finished", "done")
                )
                if hob_fields.get("power_state") == "ON":
                    is_on = connected

                blob = f"{primary} {detail} {short_status} {short_detail}"
                remaining = extract_remaining_minutes(time_items, blob)
                if remaining is None:
                    remaining = extract_remaining_minutes(status_items, blob)
                remaining_secs = extract_remaining_seconds(time_items, blob)
                if remaining_secs is None:
                    remaining_secs = extract_remaining_seconds(status_items, blob)
                if remaining_secs is None and remaining is not None:
                    remaining_secs = remaining * 60
                elapsed_secs = extract_elapsed_seconds(time_items)
                if elapsed_secs is None:
                    elapsed_secs = extract_elapsed_seconds(status_items)
                elapsed_duration_display = format_remaining_duration(elapsed_secs) if elapsed_secs is not None else ""
                elapsed_delta = extract_option_number(time_items, "BSH.Common.Option.ElapsedProgramTime.AutoCountingDeltaPerSecond")
                remaining_delta = extract_option_number(time_items, "BSH.Common.Option.RemainingProgramTime.AutoCountingDeltaPerSecond")
                progress_delta = extract_option_number(time_items, "BSH.Common.Option.ProgramProgress.AutoCountingDeltaPerSecond")
                program_data_timestamp = float(poll_state.get("last_program_poll") or now)

                completion_time = (datetime.now(timezone.utc) + timedelta(seconds=remaining_secs)).isoformat(timespec="seconds") if remaining_secs is not None and is_on else ""
                remaining_duration_display = format_remaining_duration(remaining_secs) if is_on else ""
                completion_time_display = format_completion_time_display(remaining_secs, is_on)
                programme_progress_display = f"{programme_progress}%" if programme_progress else ""
                completion_estimate_label = (
                    "ESTIMATED" if completion_estimated == "YES"
                    else "NOT ESTIMATED" if completion_estimated == "NO"
                    else ""
                )
                summary_line = format_appliance_summary_line(code, is_on, remaining)
                focus_block, fr1, fr2, fr3 = format_focus_note(
                    code, is_on, short_status, short_detail
                )

                # Default note_block = focus (single appliance layout)
                r1, r2, r3, block = fr1, fr2, fr3, focus_block

                rows.append(
                    {
                        "index": str(idx + 1),
                        "name": short_name[:20],
                        "name_full": name[:40],
                        "code": code,
                        "ha_id": ha_id[:40],
                        "type": abridge_status(type_raw, 15),
                        "connected": "YES" if connected else "NO",
                        "is_on": "YES" if is_on else "NO",
                        "remaining_minutes": str(remaining) if remaining is not None else "",
                        "remaining_seconds": str(remaining_secs) if remaining_secs is not None else "",
                        "remaining_duration_display": remaining_duration_display,
                        "elapsed_seconds": str(elapsed_secs) if elapsed_secs is not None else "",
                        "elapsed_duration_display": elapsed_duration_display,
                        "elapsed_delta_per_second": str(elapsed_delta) if elapsed_delta is not None else "",
                        "remaining_delta_per_second": str(remaining_delta) if remaining_delta is not None else "",
                        "progress_delta_per_second": str(progress_delta) if progress_delta is not None else "",
                        "programme_data_timestamp": str(int(program_data_timestamp)),
                        "active_programme": active_programme,
                        "programme_key": programme_key,
                        "programme_progress": programme_progress,
                        "programme_progress_display": programme_progress_display,
                        "completion_time": completion_time,
                        "completion_time_display": completion_time_display,
                        "completion_estimated": completion_estimated,
                        "completion_estimate_label": completion_estimate_label,
                        **hob_fields,
                        "status": short_status[:15],
                        "status_full": primary[:80],
                        "detail": short_detail[:15],
                        "status_indicator": GREEN if is_on else RED,
                        "status_indicator_name": "green" if is_on else "red",
                        "status_indicator_label": "ON" if is_on else "OFF",
                        "status_indicator_pair": f"{GREEN}{GREEN}" if is_on else f"{RED}{RED}",
                        "summary_line": summary_line,
                        "note_row1": r1,
                        "note_row2": r2,
                        "note_row3": r3,
                        "note_block": block,
                        "focus_note_block": focus_block,
                        "focus_note_row1": fr1,
                        "focus_note_row2": fr2,
                        "focus_note_row3": fr3,
                    }
                )

            _save_persistent_state()
            if rows:
                # API calls were priority-ordered; retain the original display order.
                rows.sort(key=lambda row: int(row.get("index") or 0))
                p0 = rows[0]
                # Multi-appliance summary strip (one line per device, joined)
                summaries = [r.get("summary_line") or "" for r in rows]
                board_summary = " | ".join(s for s in summaries if s)
                data = {
                    **meta,
                    "appliance_count": str(len(rows)),
                    "online_count": str(online),
                    "name": p0["name"],
                    "code": p0.get("code", ""),
                    "status": p0["status"],
                    "detail": p0["detail"],
                    "is_on": p0.get("is_on", ""),
                    "remaining_minutes": p0.get("remaining_minutes", ""),
                    "remaining_seconds": p0.get("remaining_seconds", ""),
                    "remaining_duration_display": p0.get("remaining_duration_display", ""),
                    "active_programme": p0.get("active_programme", ""),
                    "programme_key": p0.get("programme_key", ""),
                    "programme_progress": p0.get("programme_progress", ""),
                    "programme_progress_display": p0.get("programme_progress_display", ""),
                    "completion_time": p0.get("completion_time", ""),
                    "completion_time_display": p0.get("completion_time_display", ""),
                    "completion_estimated": p0.get("completion_estimated", ""),
                    "completion_estimate_label": p0.get("completion_estimate_label", ""),
                    "summary_line": p0.get("summary_line", ""),
                    "board_summary": board_summary[:200],
                    "status_indicator": p0.get("status_indicator", ""),
                    "status_indicator_name": p0.get("status_indicator_name", ""),
                    "status_indicator_label": p0.get("status_indicator_label", ""),
                    "status_indicator_pair": p0.get("status_indicator_pair", ""),
                    "note_row1": p0["note_row1"],
                    "note_row2": p0["note_row2"],
                    "note_row3": p0["note_row3"],
                    "note_block": p0["note_block"],
                    "focus_note_block": p0.get("focus_note_block", p0["note_block"]),
                    "focus_note_row1": p0.get("focus_note_row1", p0["note_row1"]),
                    "focus_note_row2": p0.get("focus_note_row2", p0["note_row2"]),
                    "focus_note_row3": p0.get("focus_note_row3", p0["note_row3"]),
                    "appliances": rows,
                    "refresh_mode": "FORCED" if force else "ACTIVE",
                    "last_updated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                }
            else:
                block, r1, r2, r3 = abridge_note_block("Home", "no devices", "check account")
                data = {
                    **meta,
                    "appliance_count": "0",
                    "online_count": "0",
                    "name": "Home",
                    "status": "no devices",
                    "detail": "check account",
                    "note_row1": r1,
                    "note_row2": r2,
                    "note_row3": r3,
                    "note_block": block,
                    "appliances": [],
                    "refresh_mode": "FORCED" if force else "ACTIVE",
                    "last_updated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                }

            for row in rows:
                alias = appliance_flat_alias(row.get("name_full", ""), row.get("type", ""))
                if alias:
                    for field in (
                        "active_programme", "programme_key", "programme_progress",
                        "programme_progress_display", "remaining_minutes", "remaining_seconds",
                        "remaining_duration_display", "elapsed_seconds", "elapsed_duration_display",
                        "elapsed_delta_per_second", "remaining_delta_per_second", "progress_delta_per_second",
                        "programme_data_timestamp", "completion_time", "completion_time_display",
                        "completion_estimated", "completion_estimate_label", "status", "is_on",
                        "power_state", "operation_state", "remote_control_active",
                        "remote_start_allowed", "local_control_active", "child_lock",
                        "ventilation_level", "ventilation_intensive_level",
                    ):
                        data[f"{alias}_{field}"] = row.get(field, "")

            data = self._empty_appliances(data, rows)
            data = _with_cache_flags(data, from_cache=False, stale=False)
            _DATA_CACHE["data"] = dict(data)
            _DATA_CACHE["fetched_at"] = time.time()
            _save_persistent_state()
            return PluginResult(available=True, data=data)

        except HomeConnectRateLimitError as e:
            logger.warning("Home Connect rate limit: %s", e)
            if self._cache_is_fresh_enough() and _DATA_CACHE.get("data"):
                data = dict(_DATA_CACHE["data"])
                data["data_from_cache"] = "YES"
                data["data_stale"] = "YES"
                data["api_warning"] = str(e)[:120]
                data["rate_limit_suspended"] = "YES"
                data["max_stale_cache_seconds"] = str(
                    int(self.config.get("max_stale_cache_seconds") or MAX_STALE_CACHE_SECONDS)
                )
                return PluginResult(available=True, data=data)
            block, r1, r2, r3 = abridge_note_block("Home", "rate limit", abridge_status(str(e), 15))
            return PluginResult(
                available=True,
                error=str(e)[:160],
                data={
                    "note_row1": r1,
                    "note_row2": r2,
                    "note_row3": r3,
                    "note_block": block,
                    "status": "rate limit",
                    "data_stale": "YES",
                },
            )
        except Exception as e:
            logger.exception("home_connect error")
            # Prefer last good appliance snapshot over hard failure
            if (
                self._cache_is_fresh_enough()
                and _DATA_CACHE.get("data")
                and "Not authorized" not in str(e)
            ):
                data = dict(_DATA_CACHE["data"])
                data["data_from_cache"] = "YES"
                data["data_stale"] = "YES"
                data["api_warning"] = str(e)[:120]
                data["max_stale_cache_seconds"] = str(
                    int(self.config.get("max_stale_cache_seconds") or MAX_STALE_CACHE_SECONDS)
                )
                return PluginResult(available=True, data=data)
            msg = str(e)
            block, r1, r2, r3 = abridge_note_block("Home", "auth needed" if "Not authorized" in msg else "error", abridge_status(msg, 15))
            data = {
                **self._auth_meta(),
                "note_row1": r1,
                "note_row2": r2,
                "note_row3": r3,
                "note_block": block,
                "status": "error",
                "detail": abridge_status(msg, 40),
            }
            return PluginResult(available=False, error=msg[:200], data=data)

    def _empty_appliances(self, data: Dict[str, Any], rows: Optional[List[Dict]] = None) -> Dict[str, Any]:
        rows = rows or []
        for i in range(MAX_APPLIANCES):
            if i < len(rows):
                a = rows[i]
                data[f"appliance_{i+1}_name"] = a["name"]
                data[f"appliance_{i+1}_code"] = a.get("code", "")
                data[f"appliance_{i+1}_status"] = a["status"]
                data[f"appliance_{i+1}_detail"] = a["detail"]
                data[f"appliance_{i+1}_is_on"] = a.get("is_on", "")
                data[f"appliance_{i+1}_remaining_minutes"] = a.get("remaining_minutes", "")
                data[f"appliance_{i+1}_remaining_seconds"] = a.get("remaining_seconds", "")
                data[f"appliance_{i+1}_remaining_duration_display"] = a.get("remaining_duration_display", "")
                data[f"appliance_{i+1}_elapsed_seconds"] = a.get("elapsed_seconds", "")
                data[f"appliance_{i+1}_elapsed_duration_display"] = a.get("elapsed_duration_display", "")
                data[f"appliance_{i+1}_elapsed_delta_per_second"] = a.get("elapsed_delta_per_second", "")
                data[f"appliance_{i+1}_remaining_delta_per_second"] = a.get("remaining_delta_per_second", "")
                data[f"appliance_{i+1}_progress_delta_per_second"] = a.get("progress_delta_per_second", "")
                data[f"appliance_{i+1}_programme_data_timestamp"] = a.get("programme_data_timestamp", "")
                data[f"appliance_{i+1}_active_programme"] = a.get("active_programme", "")
                data[f"appliance_{i+1}_programme_key"] = a.get("programme_key", "")
                data[f"appliance_{i+1}_programme_progress"] = a.get("programme_progress", "")
                data[f"appliance_{i+1}_programme_progress_display"] = a.get("programme_progress_display", "")
                data[f"appliance_{i+1}_completion_time"] = a.get("completion_time", "")
                data[f"appliance_{i+1}_completion_time_display"] = a.get("completion_time_display", "")
                data[f"appliance_{i+1}_completion_estimated"] = a.get("completion_estimated", "")
                data[f"appliance_{i+1}_completion_estimate_label"] = a.get("completion_estimate_label", "")
                data[f"appliance_{i+1}_summary_line"] = a.get("summary_line", "")
                data[f"appliance_{i+1}_note_block"] = a["note_block"]
                data[f"appliance_{i+1}_note_row1"] = a["note_row1"]
                data[f"appliance_{i+1}_note_row2"] = a["note_row2"]
                data[f"appliance_{i+1}_note_row3"] = a["note_row3"]
                data[f"appliance_{i+1}_focus_note_block"] = a.get("focus_note_block", a["note_block"])
                data[f"appliance_{i+1}_connected"] = a.get("connected", "")
                data[f"appliance_{i+1}_status_indicator"] = a.get("status_indicator", "")
                data[f"appliance_{i+1}_status_indicator_name"] = a.get("status_indicator_name", "")
                data[f"appliance_{i+1}_status_indicator_label"] = a.get("status_indicator_label", "")
                data[f"appliance_{i+1}_status_indicator_pair"] = a.get("status_indicator_pair", "")
            else:
                for suf in (
                    "name", "code", "status", "detail", "is_on", "remaining_minutes", "remaining_seconds",
                    "active_programme", "programme_key", "programme_progress", "programme_progress_display",
                    "remaining_duration_display", "elapsed_seconds", "elapsed_duration_display",
                    "elapsed_delta_per_second", "remaining_delta_per_second", "progress_delta_per_second",
                    "programme_data_timestamp", "completion_time", "completion_time_display",
                    "completion_estimated", "completion_estimate_label", "summary_line", "note_block", "note_row1", "note_row2", "note_row3",
                    "focus_note_block", "connected",
                    "status_indicator", "status_indicator_name",
                    "status_indicator_label", "status_indicator_pair",
                ):
                    data[f"appliance_{i+1}_{suf}"] = ""
        return data

    def _demo_data(self) -> Dict[str, Any]:
        samples = [
            ("Washing Machine", "Washer", "prog run", "42m left", True, 42),
            ("Dishwasher", "Dishwasher", "done", "door shut", False, None),
            ("Oven", "Oven", "off", "", False, None),
            ("Microwave Oven", "Microwave", "ready", "", False, None),
            ("Coffee Machine", "CoffeeMaker", "run", "3m left", True, 3),
        ]
        rows = []
        for i, (name, typ, st, det, is_on, mins) in enumerate(samples):
            code = appliance_type_code(name, typ)
            summary_line = format_appliance_summary_line(code, is_on, mins)
            focus_block, fr1, fr2, fr3 = format_focus_note(code, is_on, st, det)
            rows.append(
                {
                    "index": str(i + 1),
                    "name": abridge_status(name, 13),
                    "name_full": name,
                    "code": code,
                    "ha_id": f"demo-{i}",
                    "type": typ,
                    "connected": "YES",
                    "is_on": "YES" if is_on else "NO",
                    "remaining_minutes": str(mins) if mins is not None else "",
                    "remaining_seconds": str(mins * 60) if mins is not None else "",
                    "remaining_duration_display": format_remaining_duration(mins * 60) if mins is not None else "",
                    "elapsed_seconds": "",
                    "elapsed_duration_display": "",
                    "elapsed_delta_per_second": "",
                    "remaining_delta_per_second": "",
                    "progress_delta_per_second": "",
                    "programme_data_timestamp": "",
                    "active_programme": "",
                    "programme_key": "",
                    "programme_progress": "",
                    "programme_progress_display": "",
                    "completion_time": "",
                    "completion_time_display": "",
                    "completion_estimated": "",
                    "completion_estimate_label": "",
                    "status": st,
                    "status_full": st,
                    "detail": det,
                    "status_indicator": GREEN if is_on else RED,
                    "status_indicator_name": "green" if is_on else "red",
                    "status_indicator_label": "ON" if is_on else "OFF",
                    "status_indicator_pair": f"{GREEN}{GREEN}" if is_on else f"{RED}{RED}",
                    "summary_line": summary_line,
                    "note_row1": fr1,
                    "note_row2": fr2,
                    "note_row3": fr3,
                    "note_block": focus_block,
                    "focus_note_block": focus_block,
                    "focus_note_row1": fr1,
                    "focus_note_row2": fr2,
                    "focus_note_row3": fr3,
                }
            )
        summaries = [r.get("summary_line") or "" for r in rows]
        data: Dict[str, Any] = {
            "appliance_count": "5",
            "online_count": "5",
            "name": rows[0]["name"],
            "code": rows[0].get("code", ""),
            "status": rows[0]["status"],
            "detail": rows[0]["detail"],
            "is_on": rows[0].get("is_on", ""),
            "remaining_minutes": rows[0].get("remaining_minutes", ""),
            "remaining_seconds": rows[0].get("remaining_seconds", ""),
            "remaining_duration_display": rows[0].get("remaining_duration_display", ""),
            "active_programme": rows[0].get("active_programme", ""),
            "programme_key": rows[0].get("programme_key", ""),
            "programme_progress": rows[0].get("programme_progress", ""),
            "programme_progress_display": rows[0].get("programme_progress_display", ""),
            "completion_time": rows[0].get("completion_time", ""),
            "completion_time_display": rows[0].get("completion_time_display", ""),
            "completion_estimated": rows[0].get("completion_estimated", ""),
            "completion_estimate_label": rows[0].get("completion_estimate_label", ""),
            "summary_line": rows[0].get("summary_line", ""),
            "board_summary": " | ".join(summaries)[:200],
            "status_indicator": rows[0].get("status_indicator", ""),
            "status_indicator_name": rows[0].get("status_indicator_name", ""),
            "status_indicator_label": rows[0].get("status_indicator_label", ""),
            "status_indicator_pair": rows[0].get("status_indicator_pair", ""),
            "note_row1": rows[0]["note_row1"],
            "note_row2": rows[0]["note_row2"],
            "note_row3": rows[0]["note_row3"],
            "note_block": rows[0]["note_block"],
            "focus_note_block": rows[0].get("focus_note_block", ""),
            "focus_note_row1": rows[0].get("focus_note_row1", ""),
            "focus_note_row2": rows[0].get("focus_note_row2", ""),
            "focus_note_row3": rows[0].get("focus_note_row3", ""),
            "appliances": rows,
            "last_updated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        }
        return self._empty_appliances(data, rows)
