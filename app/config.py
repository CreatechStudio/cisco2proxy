"""Settings storage. Kept in /data/config.json (a volume) and written as soon as they are saved in the web UI."""
import json
import os
import threading

DATA_DIR = os.environ.get("DATA_DIR", "/data")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")

# Shown masked in the web UI; if the mask comes back unchanged, the stored value is kept.
SECRET_FIELDS = ("password", "totp_secret", "proxy_pass", "bark_url")
MASK = "\u2022" * 8

DEFAULTS = {
    "server": "",              # vpn.example.com or https://vpn.example.com/group-path
    "auth_mode": "password",   # password: username + password (+ TOTP); sso: web login
    "group": "",               # authgroup, optional
    "username": "",
    "password": "",
    "totp_secret": "",         # base32 secret or otpauth:// URI
    "extra_args": "",          # extra openconnect arguments, e.g. --servercert pin-sha256:...
    "auto_connect": False,     # connect when the container starts
    "max_retries": 5,          # consecutive failures before giving up and sending a push
    "retry_interval": 15,      # seconds between retries
    "sso_login_timeout": 300,  # seconds to wait for a web login
    "bark_url": "",            # e.g. https://api.day.app/yourkey
    "proxy_auth": False,
    "proxy_user": "",
    "proxy_pass": "",
    "fallback_direct": False,  # VPN down: True = proxy connects directly, False = proxy refuses connections
    "wg_enabled": False,       # run the WireGuard server (wg0)
    "wg_endpoint": "",         # host:port clients connect to; empty = the admin page's host and port 51820
}

INT_FIELDS = ("max_retries", "retry_interval", "sso_login_timeout")
BOOL_FIELDS = ("auto_connect", "proxy_auth", "fallback_direct", "wg_enabled")

_lock = threading.Lock()
_config = dict(DEFAULTS)


def load():
    global _config
    cfg = dict(DEFAULTS)
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, encoding="utf-8") as f:
            cfg.update({k: v for k, v in json.load(f).items() if k in DEFAULTS})
    _config = cfg
    return cfg


def get():
    return dict(_config)


def public():
    """The copy sent to the web UI, with secrets masked."""
    cfg = get()
    for k in SECRET_FIELDS:
        if cfg[k]:
            cfg[k] = MASK
    return cfg


def update(data):
    global _config
    with _lock:
        cfg = get()
        for k in DEFAULTS:
            if k not in data:
                continue
            v = data[k]
            if k in SECRET_FIELDS and v == MASK:
                continue
            if k in INT_FIELDS:
                v = max(0, int(v))
            elif k in BOOL_FIELDS:
                v = bool(v)
            else:
                v = str(v).strip()
            cfg[k] = v
        if cfg["auth_mode"] not in ("password", "sso"):
            raise ValueError("auth_mode must be 'password' or 'sso'")
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_PATH)
        _config = cfg
        return cfg
