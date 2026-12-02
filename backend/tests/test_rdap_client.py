import json
from pathlib import Path

import httpx
import pytest

from tia.contracts.sources import SourceQuery
from tia.gateway.sources.rdap.bootstrap import (
    BootstrapError,
    allowed_hosts,
    load_dns_bootstrap,
    rdap_base_for_tld,
    rdap_domain_url,
)
from tia.gateway.sources.rdap.client import RDAPError, RDAPSourceClient
from tia.gateway.sources.rdap.normalise import normalise_rdap_domain

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_rdap_base_for_tld() -> None:
    bootstrap = {
        "services": [[["com"], ["https://rdap.example-registrar.example/"]]],
    }
    assert rdap_base_for_tld(bootstrap, "com") == "https://rdap.example-registrar.example/"


def test_normalise_domain_fixture() -> None:
    payload = json.loads((FIXTURES / "rdap_domain_example.json").read_text(encoding="utf-8"))
    entities, rels = normalise_rdap_domain(payload, "example.com")
    types = {e["type"] for e in entities}
    assert "domain" in types
    assert types == {"domain", "nameserver", "registrar"}
    assert {(r["type"], r["dst"]) for r in rels if r["type"] == "uses_nameserver"} == {
        ("uses_nameserver", "ns1.example.com"),
        ("uses_nameserver", "ns2.example.com"),
    }
    assert any(r["type"] == "registered_with" for r in rels)


@pytest.mark.asyncio
async def test_rdap_client_uses_bootstrap_and_stores_blob(tmp_path) -> None:
    bootstrap = {"services": [[["com"], ["https://rdap.test/"]]]}
    rdap_body = (FIXTURES / "rdap_domain_example.json").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.test":
            return httpx.Response(
                200,
                content=rdap_body,
                headers={"Content-Type": "application/rdap+json"},
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    http = httpx.AsyncClient(transport=transport)
    from tia.gateway.sources.blob_store import RawBlobStore

    client = RDAPSourceClient(
        http=http,
        bootstrap=bootstrap,
        blob_store=RawBlobStore(tmp_path / "blobs"),
        min_interval_seconds=0.0,
    )
    query = SourceQuery(
        source="rdap",
        normalised_key="domain:example.com",
        params={"domain": "example.com"},
    )
    result = await client.fetch(query)
    assert result.raw_blob_ref is not None
    assert result.raw_blob_ref.startswith("sha256:")
    assert any(e["value"] == "example.com" for e in result.entities)
    url = await rdap_domain_url(http, "example.com", bootstrap=bootstrap)
    assert url == "https://rdap.test/domain/example.com"
    await client.aclose()


# --- code review F-013: redirects, https only, bootstrap hardening ---------------------------

RDAP_BODY = (FIXTURES / "rdap_domain_example.json").read_bytes()
IANA = "data.iana.org"


def _query(domain: str = "example.com") -> SourceQuery:
    return SourceQuery(source="rdap", normalised_key=f"domain:{domain}", params={"domain": domain})


def _client(handler, **kwargs) -> RDAPSourceClient:  # type: ignore[no-untyped-def]
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return RDAPSourceClient(http=http, min_interval_seconds=0.0, retry_base_delay=0.0, **kwargs)


TWO_REGISTRIES = {
    "services": [
        [["com"], ["https://rdap.test/"]],
        [["net"], ["https://rdap.other.test/"]],
    ]
}


async def test_a_redirect_outside_the_bootstrap_is_refused() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.host == "rdap.test":
            return httpx.Response(302, headers={"Location": "https://evil.example/collect"})
        return httpx.Response(200, content=RDAP_BODY)

    client = _client(handler, bootstrap=TWO_REGISTRIES)
    with pytest.raises(RDAPError, match="outside the IANA bootstrap") as err:
        await client.fetch(_query())
    assert "evil" not in str(err.value)
    assert all("evil.example" not in url for url in seen), "the redirect was never followed"


async def test_a_redirect_to_http_is_refused_even_on_a_listed_host() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            return httpx.Response(301, headers={"Location": "http://rdap.test/domain/example.com"})
        return httpx.Response(200, content=RDAP_BODY)

    with pytest.raises(RDAPError, match="refused"):
        await _client(handler, bootstrap=TWO_REGISTRIES).fetch(_query())


async def test_a_redirect_to_another_bootstrap_host_is_followed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.test":
            return httpx.Response(
                307, headers={"Location": "https://rdap.other.test/domain/example.com"}
            )
        return httpx.Response(200, content=RDAP_BODY)

    result = await _client(handler, bootstrap=TWO_REGISTRIES).fetch(_query())
    assert any(e["value"] == "example.com" for e in result.entities)


async def test_redirect_loops_stop() -> None:
    hops: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hops.append(str(request.url))
        return httpx.Response(302, headers={"Location": "/domain/example.com"})

    with pytest.raises(RDAPError, match="redirects"):
        await _client(handler, bootstrap=TWO_REGISTRIES, attempts=1).fetch(_query())
    assert len(hops) == 4  # the first request and MAX_REDIRECTS (3) hops


def test_https_is_preferred_and_http_never_used() -> None:
    both = {"services": [[["mixed"], ["http://rdap.a.test/", "https://rdap.b.test/"]]]}
    assert rdap_base_for_tld(both, "mixed") == "https://rdap.b.test/"
    http_only = {"services": [[["kg"], ["http://rdap.cctld.kg/"]]]}
    with pytest.raises(LookupError, match="https"):
        rdap_base_for_tld(http_only, "kg")
    assert allowed_hosts(both) == {"rdap.b.test"}


async def test_the_bootstrap_is_fetched_once_and_capped() -> None:
    boot_calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == IANA:
            boot_calls.append(1)
            return httpx.Response(200, content=json.dumps(TWO_REGISTRIES).encode())
        return httpx.Response(200, content=RDAP_BODY)

    client = _client(handler)
    await client.fetch(_query("example.com"))
    await client.fetch(_query("example.net"))
    assert len(boot_calls) == 1

    def huge(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b'{"services": [' + b" " * 2048 + b"]}")

    http = httpx.AsyncClient(transport=httpx.MockTransport(huge))
    with pytest.raises(BootstrapError, match="exceeds"):
        await load_dns_bootstrap(http, max_bytes=1024)

    def moved(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.example/dns.json"})

    http = httpx.AsyncClient(transport=httpx.MockTransport(moved))
    with pytest.raises((BootstrapError, httpx.HTTPStatusError)):
        await load_dns_bootstrap(http)
