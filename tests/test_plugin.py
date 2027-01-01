import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from datetime import datetime
from zoneinfo import ZoneInfo

fake = ModuleType("src.plugins.base")


class PluginBase:
    def __init__(self, manifest=None):
        self.manifest = manifest or {}
        self.config = {}

    def clear_cache(self):
        pass


class PluginResult:
    def __init__(self, available=True, data=None, error=None):
        self.available = available
        self.data = data or {}
        self.error = error


fake.PluginBase = PluginBase
fake.PluginResult = PluginResult
sys.modules.setdefault("src", ModuleType("src"))
sys.modules.setdefault("src.plugins", ModuleType("src.plugins"))
sys.modules["src.plugins.base"] = fake

spec = importlib.util.spec_from_file_location(
    "home_connect", Path(__file__).resolve().parent.parent / "__init__.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_id():
    assert mod.HomeConnectPlugin({}).plugin_id == "home_connect"


def test_encrypt(monkeypatch):
    from cryptography.fernet import Fernet
    monkeypatch.setenv("HOME_CONNECT_FERNET_KEY", Fernet.generate_key().decode("ascii"))
    assert mod.decrypt_secret(mod.encrypt_secret("x")) == "x"


def test_authorize_url():
    p = mod.HomeConnectPlugin({})
    p.config = {
        "fiestaboard_client_id": "ABC",
        "redirect_uri": "http://localhost",
    }
    url = p.build_authorize_url()
    assert "response_type=code" in url
    assert "client_id=ABC" in url
    assert "redirect_uri=" in url


def test_demo():
    p = mod.HomeConnectPlugin({})
    p.config = {"demo_mode": True}
    r = p.fetch_data()
    assert r.available and r.data["appliance_count"] == "5"
    assert r.data["oauth_flow"] == "authorization_code"


def test_window():
    tz = ZoneInfo("Europe/London")
    assert mod._in_monitor_window("07:30", "23:45", datetime(2026, 10, 29, 12, 0, tzinfo=tz))


def test_active_programme_progress():
    assert mod.extract_programme_progress(
        [{"key": "BSH.Common.Option.ProgramProgress", "value": 37}]
    ) == "37"
    assert mod.extract_programme_progress(
        [{"key": "BSH.Common.Option.ProgramProgress", "value": 12.5}]
    ) == "12.5"


def test_completion_estimated_flag():
    assert mod.extract_completion_estimated(
        [{"key": "BSH.Common.Option.RemainingProgramTimeIsEstimated", "value": True}]
    ) == "YES"
    assert mod.extract_completion_estimated(
        [{"key": "BSH.Common.Option.RemainingProgramTimeIsEstimated", "value": False}]
    ) == "NO"


def test_demo_exposes_new_read_only_attributes():
    p = mod.HomeConnectPlugin({})
    p.config = {"demo_mode": True}
    result = p.fetch_data()
    assert result.data["plugin_version"] == "2.8.4"
    assert result.data["release_date"] == "01-Jan-2027"
    assert result.data["adaptive_polling"] == "YES"
    assert result.data["polling_timezone"] == "Europe/London"
    assert "active_programme" in result.data
    assert "appliance_1_completion_time" in result.data
    assert "appliance_1_remaining_duration_display" in result.data
    assert "appliance_1_completion_time_display" in result.data


def test_format_remaining_duration_display():
    assert mod.format_remaining_duration(65) == "2m"
    assert mod.format_remaining_duration(3600) == "1h 00m"
    assert mod.format_remaining_duration(5100) == "1h 25m"
    assert mod.format_remaining_duration(None) == ""


def test_appliance_flat_aliases():
    assert mod.appliance_flat_alias("NEFF Main Oven", "Oven") == "main_oven"
    assert mod.appliance_flat_alias("NEFF Microwave & Oven", "Oven") == "microwave_oven"
    assert mod.appliance_flat_alias("Siemens Washing Machine", "Washer") == "washing_machine"


def test_induction_hob_alias_and_monitoring_fields():
    assert mod.appliance_flat_alias("NEFF Induction Hob", "Cooktop") == "induction_hob"
    fields = mod.extract_hob_monitoring_fields([
        {"key": "BSH.Common.Setting.PowerState", "value": "BSH.Common.EnumType.PowerState.On"},
        {"key": "BSH.Common.Status.OperationState", "value": "BSH.Common.EnumType.OperationState.Run"},
        {"key": "Cooking.Hob.Setting.Ventilation", "value": "Cooking.Hob.EnumType.Ventilation.Level05"},
        {"key": "Cooking.Common.Option.Hood.IntensiveLevel", "value": "Cooking.Hood.EnumType.IntensiveStage.IntensiveStage1"},
        {"key": "BSH.Common.Status.RemoteControlActive", "value": True},
    ])
    assert fields["power_state"] == "ON"
    assert fields["operation_state"] == "RUN"
    assert fields["ventilation_level"] == "5"
    assert fields["ventilation_intensive_level"] == "INTENSIVE 1"
    assert fields["remote_control_active"] == "YES"
    assert fields["child_lock"] == ""


def test_adaptive_poll_intervals_preserve_appliance_priority():
    p = mod.HomeConnectPlugin({})
    p.config = {}
    assert p._idle_poll_interval("Dishwasher", "Dishwasher", False) == 15 * 60
    assert p._idle_poll_interval("Washing Machine", "Washer", False) in (15 * 60, 30 * 60)
    assert p._idle_poll_interval("Microwave Oven", "Microwave", False) == 10 * 60
    assert p._idle_poll_interval("Main Oven", "Oven", False) == 4 * 60 * 60
    assert p._idle_poll_interval("Induction Hob", "Cooktop", False) in (20 * 60, 60 * 60)
    assert p._idle_poll_interval("Dishwasher", "Dishwasher", True) == 300


def test_monitoring_window_and_refresh_floor_are_unchanged():
    p = mod.HomeConnectPlugin({})
    assert p.validate_config({"refresh_seconds": 300, "monitor_start": "07:30",
                              "monitor_end": "23:45"}) == []
    assert any("refresh_seconds" in error for error in
               p.validate_config({"refresh_seconds": 60}))


def test_valid_access_token_is_reused_without_refresh_exchange(monkeypatch):
    p = mod.HomeConnectPlugin({})
    p.config = {"fiestaboard_client_id": "test-client"}
    p._prepare_credentials = lambda: {
        "refresh_token": "refresh-token",
        "stored_refresh_token": "",
        "access_token": "",
        "stored_access_token": "",
        "fiestaboard_client_secret": "",
        "client_secret": "",
        "id_token": "",
    }
    mod._TOKEN_CACHE["access_token"] = "still-valid-access-token"
    mod._TOKEN_CACHE["expires_at"] = mod.time.time() + 3600
    monkeypatch.setattr(p, "_token_request",
                        lambda body: (_ for _ in ()).throw(AssertionError("unexpected token exchange")))
    assert p._get_token() == "still-valid-access-token"


def test_ordinary_save_keeps_valid_access_token(monkeypatch):
    p = mod.HomeConnectPlugin({})
    mod._TOKEN_CACHE["access_token"] = "cached-access"
    mod._TOKEN_CACHE["expires_at"] = mod.time.time() + 3600
    monkeypatch.setattr(mod, "_save_persistent_state", lambda: None)
    config = {"fiestaboard_client_id": "same-client"}
    p.on_config_change(dict(config), dict(config))
    assert mod._TOKEN_CACHE["access_token"] == "cached-access"


def test_credential_change_invalidates_token_and_appliance_cache(monkeypatch):
    p = mod.HomeConnectPlugin({})
    mod._TOKEN_CACHE["access_token"] = "old-account-access"
    mod._TOKEN_CACHE["expires_at"] = mod.time.time() + 3600
    mod._APPLIANCE_POLL_CACHE["old-appliance"] = {"status_items": [{"key": "old"}]}
    monkeypatch.setattr(mod, "_save_persistent_state", lambda: None)
    p.on_config_change(
        {"fiestaboard_client_id": "old-client"},
        {"fiestaboard_client_id": "new-client"},
    )
    assert mod._TOKEN_CACHE["access_token"] == ""
    assert mod._TOKEN_CACHE["expires_at"] == 0
    assert "old-appliance" not in mod._APPLIANCE_POLL_CACHE


def test_daily_api_budget_is_925():
    assert mod.DAILY_API_BUDGET == 925


def test_oauth_refresh_is_blocked_when_local_daily_budget_is_exhausted(monkeypatch):
    p = mod.HomeConnectPlugin({})
    monkeypatch.setattr(p, "_budget_remaining", lambda: 0)
    monkeypatch.setattr(p, "_suspend_for_429", lambda retry_after, message="": None)
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("network must not be called")),
    )
    try:
        p._token_request({"grant_type": "refresh_token", "refresh_token": "test"})
        assert False, "expected local budget guard"
    except mod.HomeConnectRateLimitError as exc:
        assert "daily API budget exhausted" in str(exc)


def test_provider_rate_limit_uses_explicit_remaining_period(monkeypatch):
    p = mod.HomeConnectPlugin({})
    now = 1_798_800_000.0
    monkeypatch.setattr(mod.time, "time", lambda: now)
    monkeypatch.setattr(mod, "_save_persistent_state", lambda: None)
    p._suspend_for_429(None, '{"description":"Requests are blocked during the remaining period of 9987 seconds.","key":"429"}')
    assert mod._RATE_LIMIT["suspended_until"] == now + 9987

def test_provider_retry_after_takes_precedence(monkeypatch):
    p = mod.HomeConnectPlugin({})
    now = 1_798_800_000.0
    monkeypatch.setattr(mod.time, "time", lambda: now)
    monkeypatch.setattr(mod, "_save_persistent_state", lambda: None)
    p._suspend_for_429(120, '{"description":"remaining period of 9987 seconds"}')
    assert mod._RATE_LIMIT["suspended_until"] == now + 120

def test_local_budget_still_suspends_to_utc_midnight(monkeypatch):
    p = mod.HomeConnectPlugin({})
    now = 1_798_800_000.0
    monkeypatch.setattr(mod.time, "time", lambda: now)
    monkeypatch.setattr(mod, "_save_persistent_state", lambda: None)
    p._suspend_for_429(3600, "local daily API budget exhausted (925/day)")
    assert mod._RATE_LIMIT["suspended_until"] > now + 3600

