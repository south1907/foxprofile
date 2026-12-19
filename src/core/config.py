import os

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass


def _env(key: str, default: str) -> str:
    """Read the FOXPROFILE_<key> environment variable."""
    return os.getenv(f"FOXPROFILE_{key}", default)


PROFILES_FILE = _env("PROFILES_FILE", "profiles.json")
DATA_DIR = _env("DATA_DIR", "camoufox_data")
LOG_DIR = _env("LOG_DIR", "logs")
LOG_LEVEL = _env("LOG_LEVEL", "INFO")
PROXY_CHECK_TIMEOUT = int(_env("PROXY_TIMEOUT", "10"))
LANGUAGE = _env("LANG", "en")

API_HOST = _env("API_HOST", "127.0.0.1")
API_PORT = int(_env("API_PORT", "8000"))

# Seconds the API waits for a launched browser to report ready or failed.
LAUNCH_WAIT_TIMEOUT = int(_env("LAUNCH_TIMEOUT", "90"))

FINGERPRINT_FILE = "fingerprint.json"


def _headless(value: str) -> bool | str:
    """'true'/'false', or 'virtual' (Linux: hidden Xvfb display, more stealthy)."""
    value = value.strip().lower()
    if value == "virtual":
        return "virtual"
    return value in ("1", "true", "yes")


# Browsers open hidden when true; server mode turns this on by default.
HEADLESS = _headless(_env("HEADLESS", "false"))

# Reopen the tabs a profile had open when it was last stopped.
RESTORE_TABS = _env("RESTORE_TABS", "true").strip().lower() in ("1", "true", "yes")

# Shared secret for the REST API, the web panel and the MCP server. Required
# whenever the API listens on anything other than the loopback interface.
API_TOKEN = _env("API_TOKEN", "")

# Expose Swagger / ReDoc / OpenAPI even when API_TOKEN is configured (off by default when tokenized).
ENABLE_DOCS = _env("ENABLE_DOCS", "false").strip().lower() in ("1", "true", "yes")

# Maximum HTTP request body size accepted by the REST API (default 16 MiB).
MAX_BODY_BYTES = int(_env("MAX_BODY_BYTES", str(16 * 1024 * 1024)))

# Opt-in SSRF guard: reject loopback/private/link-local proxy targets in /proxy/check & /geo-check.
BLOCK_PRIVATE_PROXY = _env("BLOCK_PRIVATE_PROXY", "false").strip().lower() in ("1", "true", "yes")

# Maximum concurrently running browsers (0 = unlimited).
MAX_CONCURRENT_BROWSERS = int(_env("MAX_CONCURRENT_BROWSERS", "0"))

# Fail closed if the Chrome loopback ProxyBridge cannot verify PeerGuard on startup.
STRICT_PROXY_BRIDGE = _env("STRICT_PROXY_BRIDGE", "false").strip().lower() in ("1", "true", "yes")

# Camoufox antidetect tuning: keep browser cache enabled (more realistic than default disabled),
# optionally pin CPU cores to stored fingerprint, force IPv4-only even behind dual-stack proxies,
# or select a real-device fingerprint preset.
CAMOUFOX_ENABLE_CACHE = _env("ENABLE_CACHE", "true").strip().lower() in ("1", "true", "yes")
CAMOUFOX_PIN_CPU_CORES = _env("PIN_CPU_CORES", "false").strip().lower() in ("1", "true", "yes")
FORCE_IPV4 = _env("FORCE_IPV4", "false").strip().lower() in ("1", "true", "yes")
FINGERPRINT_PRESET = _env("FINGERPRINT_PRESET", "").strip() or None
