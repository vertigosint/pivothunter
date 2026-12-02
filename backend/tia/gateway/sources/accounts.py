"""Free account checks for the Settings UI (T1.27): is the key accepted, and what is left?

Each check is one request that spends no credit or quota unit. Nothing here returns a key, a
URL holding a key, or provider text: only a status, a fixed message and typed numbers.

- Shodan `GET /api-info?key=` returns `query_credits`, `scan_credits`, `plan` and spends nothing
  (https://developer.shodan.io/api, "API Plan Information"; checked live 2026-11-01 when the
  client's credit costs were measured).
- urlscan `GET /api/v1/quotas` with the `API-Key` header (https://docs.urlscan.io/pages/api-rate-limits,
  2026-11-10; live 2026-11-10: `limits.search.day.{limit,used,remaining,reset}`).
- Modat `GET /search/quotas/v1` with the key in `Authorization` (management bucket, spends no
  search; https://api.magnify.modat.io/openapi.json, live 2026-11-21:
  `search_quota, remaining_search_quota, search_results_quota, remaining_results_quota`).
- Netlas `GET /api/users/profile_data/` (Bearer; live 2026-11-21: `requests_left {remained,
  limit}` and `coins {left}`, the counter did not move).
- ZoomEye `POST /v2/userinfo` with the `API-KEY` header (https://www.zoomeye.ai/help, "API
  Usage"; live 2026-11-28: `data.subscription {plan, points, zoomeye_points}`, the points did not
  move). The answer also holds the account's username, e-mail and phone: never read out.
- VirusTotal: the source client's `quota_status()` (`GET /users/{key}/overall_quotas`, free).
- Mistral `GET /v1/models` (Bearer) and Anthropic `models.list` (official SDK): listing models
  is free on both (https://docs.mistral.ai/api/ , https://docs.claude.com/en/api/models-list).
- Censys and ip-db: no free check verified. Censys documents an organization credit balance
  (`GET /v3/accounts/organizations/{organization_id}/credits`,
  https://docs.censys.com/reference/v3-accountmanagement-org-credits) but a Free account has no
  organization id: TODO(verify) with the analyst's account before calling it.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

import anthropic
import httpx

MAX_BYTES = 256 * 1024
TIMEOUT_S = 10.0

Status = Literal["ok", "rejected", "error", "unchecked"]


@dataclass(frozen=True)
class AccountCheck:
    status: Status
    message: str
    quota: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


async def _get_json(
    http: httpx.AsyncClient,
    url: str,
    *,
    params: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    method: str = "GET",
) -> tuple[int, Any]:
    """GET (or a body-less POST) with a byte cap. Errors never carry the URL (Shodan's holds
    the key)."""
    try:
        async with http.stream(method, url, params=params, headers=headers) as response:
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                raw += chunk
                if len(raw) > MAX_BYTES:
                    return response.status_code, None
            status = response.status_code
    except httpx.HTTPError as exc:
        raise ConnectionError(type(exc).__name__) from None
    try:
        return status, json.loads(bytes(raw))
    except ValueError:
        return status, None


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _by_status(name: str, status: int) -> AccountCheck | None:
    if status in (401, 403):
        return AccountCheck("rejected", f"{name} refused the key (HTTP {status}).")
    if status == 429:
        return AccountCheck("error", f"{name} rate limit reached; try again in a minute.")
    if status >= 400:
        return AccountCheck("error", f"{name} answered HTTP {status}.")
    return None


async def check_shodan(http: httpx.AsyncClient, key: str) -> AccountCheck:
    status, body = await _get_json(http, "https://api.shodan.io/api-info", params={"key": key})
    if (failed := _by_status("Shodan", status)) is not None:
        return failed
    if not isinstance(body, dict):
        return AccountCheck("error", "Shodan sent an unreadable answer.")
    credits = _int(body.get("query_credits"))
    plan = body.get("plan") if isinstance(body.get("plan"), str) else None
    quota = {"remaining": credits, "unit": "query credits", "window": "month"}
    if plan and len(plan) <= 40 and plan.replace("-", "").replace("_", "").isalnum():
        quota["plan"] = plan
    return AccountCheck("ok", "Key accepted.", quota)


async def check_urlscan(http: httpx.AsyncClient, key: str) -> AccountCheck:
    status, body = await _get_json(
        http, "https://urlscan.io/api/v1/quotas", headers={"API-Key": key}
    )
    if (failed := _by_status("urlscan", status)) is not None:
        return failed
    day = (
        (((body or {}).get("limits") or {}).get("search") or {}).get("day")
        if isinstance(body, dict)
        else None
    )
    if not isinstance(day, dict):
        return AccountCheck("ok", "Key accepted; no search quota in the answer.")
    return AccountCheck(
        "ok",
        "Key accepted.",
        {
            "remaining": _int(day.get("remaining")),
            "used": _int(day.get("used")),
            "limit": _int(day.get("limit")),
            "unit": "searches",
            "window": "day",
        },
    )


async def check_modat(http: httpx.AsyncClient, key: str) -> AccountCheck:
    status, body = await _get_json(
        http, "https://api.magnify.modat.io/search/quotas/v1", headers={"Authorization": key}
    )
    if (failed := _by_status("Modat", status)) is not None:
        return failed
    if not isinstance(body, dict):
        return AccountCheck("error", "Modat sent an unreadable answer.")
    allowed, left = _int(body.get("search_quota")), _int(body.get("remaining_search_quota"))
    results = _int(body.get("remaining_results_quota"))
    message = "Key accepted." if results is None else f"Key accepted; {results} results left."
    return AccountCheck(
        "ok",
        message,
        {
            "remaining": left,
            "used": allowed - left if allowed is not None and left is not None else None,
            "limit": allowed,
            "unit": "searches",
            "window": "month",
        },
    )


async def check_netlas(http: httpx.AsyncClient, key: str) -> AccountCheck:
    status, body = await _get_json(
        http,
        "https://app.netlas.io/api/users/profile_data/",
        headers={"Authorization": f"Bearer {key}"},
    )
    if (failed := _by_status("Netlas", status)) is not None:
        return failed
    left = body.get("requests_left") if isinstance(body, dict) else None
    coins = body.get("coins") if isinstance(body, dict) else None
    if not isinstance(left, dict):
        return AccountCheck("error", "Netlas sent an unreadable answer.")
    remained, limit = _int(left.get("remained")), _int(left.get("limit"))
    coins_left = _int(coins.get("left")) if isinstance(coins, dict) else None
    message = "Key accepted." if coins_left is None else f"Key accepted; {coins_left} coins left."
    return AccountCheck(
        "ok",
        message,
        {
            "remaining": remained,
            "used": limit - remained if limit is not None and remained is not None else None,
            "limit": limit,
            "unit": "requests",
            "window": "day",
        },
    )


async def check_zoomeye(http: httpx.AsyncClient, key: str) -> AccountCheck:
    status, body = await _get_json(
        http, "https://api.zoomeye.ai/v2/userinfo", headers={"API-KEY": key}, method="POST"
    )
    if (failed := _by_status("ZoomEye", status)) is not None:
        return failed
    data = body.get("data") if isinstance(body, dict) else None
    sub = data.get("subscription") if isinstance(data, dict) else None
    if not isinstance(body, dict) or body.get("code") != 60000 or not isinstance(sub, dict):
        return AccountCheck("error", "ZoomEye sent an unreadable answer.")
    points, extra = _int(sub.get("points")), _int(sub.get("zoomeye_points"))
    if points is None and extra is None:
        return AccountCheck("error", "ZoomEye sent an unreadable answer.")
    remaining = (points or 0) + (extra or 0)
    quota: dict[str, Any] = {"remaining": remaining, "unit": "points", "window": "month"}
    plan = sub.get("plan") if isinstance(sub.get("plan"), str) else None
    if plan and len(plan) <= 40 and plan.replace(" ", "").replace("-", "").isalnum():
        quota["plan"] = plan
    return AccountCheck("ok", f"Key accepted; {remaining} points left.", quota)


async def check_mistral(http: httpx.AsyncClient, key: str) -> AccountCheck:
    status, body = await _get_json(
        http, "https://api.mistral.ai/v1/models", headers={"Authorization": f"Bearer {key}"}
    )
    if (failed := _by_status("Mistral", status)) is not None:
        return failed
    count = len(body.get("data") or []) if isinstance(body, dict) else 0
    return AccountCheck("ok", f"Key accepted ({count} models listed).")


async def check_anthropic(key: str) -> AccountCheck:
    client = anthropic.AsyncAnthropic(api_key=key, timeout=TIMEOUT_S, max_retries=0)
    try:
        page = await client.models.list(limit=5)
    except anthropic.AuthenticationError:
        return AccountCheck("rejected", "Anthropic refused the key (HTTP 401).")
    except anthropic.PermissionDeniedError:
        return AccountCheck("rejected", "Anthropic refused the key (HTTP 403).")
    except anthropic.APIStatusError as exc:
        return AccountCheck("error", f"Anthropic answered HTTP {exc.status_code}.")
    except anthropic.APIError as exc:
        return AccountCheck("error", f"Anthropic could not be reached ({type(exc).__name__}).")
    finally:
        await client.close()
    return AccountCheck("ok", f"Key accepted ({len(page.data)} models listed).")
