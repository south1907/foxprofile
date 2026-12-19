from __future__ import annotations

from typing import TYPE_CHECKING
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException

from ...core import config as app_config
from ...services.proxy.geo_check import check_geo
from ...utils.proxy_parser import normalize_proxy
from ...utils.security import is_private_or_loopback_host
from ...utils.validation import validate_locale, validate_proxy_format, validate_timezone
from ..dependencies import get_proxy_service
from ..schemas.proxy import GeoCheckRequest, GeoCheckResponse, ProxyCheckRequest, ProxyCheckResponse

if TYPE_CHECKING:
    from ...interfaces import IProxyService

router = APIRouter(prefix="/proxy", tags=["proxy"])


def _check_proxy_ssrf(proxy_str: str | None) -> None:
    if not proxy_str or not app_config.BLOCK_PRIVATE_PROXY:
        return
    normalized = normalize_proxy(proxy_str)
    if "://" not in normalized:
        normalized = "http://" + normalized
    host = urlparse(normalized).hostname or ""
    if is_private_or_loopback_host(host):
        raise HTTPException(
            status_code=400,
            detail="Private or loopback proxy targets are blocked by FOXPROFILE_BLOCK_PRIVATE_PROXY",
        )


@router.post("/check", response_model=ProxyCheckResponse)
def check_proxy(
    body: ProxyCheckRequest,
    ps: IProxyService = Depends(get_proxy_service),
) -> ProxyCheckResponse:
    valid, msg = validate_proxy_format(body.proxy or "")
    if not valid:
        raise HTTPException(status_code=400, detail=msg)
    _check_proxy_ssrf(body.proxy)
    ok, message = ps.check_proxy_sync(body.proxy, body.timeout or 10)
    return ProxyCheckResponse(success=ok, message=message)


@router.post("/geo-check", response_model=GeoCheckResponse)
def geo_check(body: GeoCheckRequest) -> GeoCheckResponse:
    """Check an unsaved proxy / timezone / locale combination (see GET /profiles/{name}/ip-check)."""
    for validate, value in (
        (validate_proxy_format, body.proxy),
        (validate_timezone, body.timezone),
        (validate_locale, body.locale),
    ):
        valid, msg = validate(value or "")
        if not valid:
            raise HTTPException(status_code=400, detail=msg)
    _check_proxy_ssrf(body.proxy)
    return GeoCheckResponse.from_result(
        check_geo(body.proxy or None, body.timezone or None, body.locale or None)
    )
