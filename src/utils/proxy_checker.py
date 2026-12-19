import asyncio

try:
    import aiohttp

    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False

from ..core.strings import get_string
from .proxy_parser import parse_proxy
from .security import scrub_proxy_credentials


def _check_socks_proxy_sync(proxy_url: str, timeout: int) -> tuple[bool, str]:
    """Check SOCKS4/SOCKS5 proxies via requests + PySocks (resolving DNS through the proxy)."""
    import requests

    remote_url = proxy_url
    if remote_url.startswith("socks5://"):
        remote_url = "socks5h://" + remote_url.removeprefix("socks5://")
    elif remote_url.startswith("socks4://"):
        remote_url = "socks4a://" + remote_url.removeprefix("socks4://")
    try:
        resp = requests.get(
            "https://httpbin.org/ip",
            proxies={"http": remote_url, "https": remote_url},
            timeout=timeout,
        )
        if resp.status_code == 200:
            data = resp.json()
            return True, get_string("proxy_check_success", ip=data.get("origin", "unknown"))
        return False, f"Proxy returned status {resp.status_code}"
    except requests.Timeout:
        return False, "Proxy connection timed out"
    except requests.RequestException as e:
        return False, f"Proxy error: {scrub_proxy_credentials(str(e))}"
    except Exception as e:
        return False, f"Unexpected error: {scrub_proxy_credentials(str(e))}"


async def check_proxy(proxy_str: str, timeout: int = 10) -> tuple[bool, str]:
    proxy_config = parse_proxy(proxy_str)
    if not proxy_config:
        return False, "Invalid proxy format"

    proxy_url = proxy_config["server"]
    if "username" in proxy_config:
        scheme, rest = proxy_url.split("://", 1)
        password = proxy_config.get("password", "")
        proxy_url = f"{scheme}://{proxy_config['username']}:{password}@{rest}"

    if proxy_url.lower().startswith(("socks4://", "socks5://", "socks4a://", "socks5h://")):
        return await asyncio.to_thread(_check_socks_proxy_sync, proxy_url, timeout)

    if not AIOHTTP_AVAILABLE:
        return True, get_string("proxy_check_skipped")

    try:
        timeout_obj = aiohttp.ClientTimeout(total=timeout)
        async with (
            aiohttp.ClientSession(timeout=timeout_obj) as session,
            session.get(
                "https://httpbin.org/ip",
                proxy=proxy_url,
            ) as response,
        ):
            if response.status == 200:
                data = await response.json()
                return True, get_string("proxy_check_success", ip=data.get("origin", "unknown"))
            return False, f"Proxy returned status {response.status}"
    except asyncio.TimeoutError:
        return False, "Proxy connection timed out"
    except aiohttp.ClientProxyConnectionError:
        return False, "Failed to connect to proxy"
    except aiohttp.ClientError as e:
        return False, f"Proxy error: {scrub_proxy_credentials(str(e))}"
    except Exception as e:
        return False, f"Unexpected error: {scrub_proxy_credentials(str(e))}"


def check_proxy_sync(proxy_str: str, timeout: int = 10) -> tuple[bool, str]:
    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            return loop.run_until_complete(check_proxy(proxy_str, timeout))
        finally:
            asyncio.set_event_loop(None)
            loop.close()
    except Exception as e:
        return False, f"Error checking proxy: {scrub_proxy_credentials(str(e))}"
