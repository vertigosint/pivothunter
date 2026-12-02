"""Build the configured source clients (keys from the secret store; no key = disabled)."""

from __future__ import annotations

from pathlib import Path

from tia.config.settings import Settings
from tia.contracts.sources import SourceClient
from tia.gateway.sources.base import BaseSourceClient
from tia.gateway.sources.blob_store import RawBlobStore
from tia.gateway.sources.censys.client import CensysSourceClient
from tia.gateway.sources.crtsh.client import CrtShSourceClient
from tia.gateway.sources.dns.client import DnsSourceClient
from tia.gateway.sources.ipdb.client import IpdbSourceClient
from tia.gateway.sources.modat.client import ModatSourceClient
from tia.gateway.sources.netlas.client import NetlasSourceClient
from tia.gateway.sources.quota import CreditStore
from tia.gateway.sources.rdap.client import RDAPSourceClient
from tia.gateway.sources.ripestat.client import RIPEstatSourceClient
from tia.gateway.sources.shodan.client import ShodanSourceClient
from tia.gateway.sources.urlscan.client import UrlscanSourceClient
from tia.gateway.sources.virustotal.client import VirusTotalSourceClient
from tia.gateway.sources.zoomeye.client import ZoomEyeSourceClient
from tia.secrets.store import SecretStore


def build_source_clients(
    settings: Settings,
    secrets: SecretStore,
    *,
    credits: CreditStore | None = None,
    shodan_credit_budget: int | None = None,
    censys_credit_budget: int | None = None,
) -> dict[str, SourceClient]:
    """One client per MVP source. Paid sources stay registered but disabled without a key, so
    the planner and UI can say why a transform is unavailable.

    The monthly credit caps default to the settings, so every caller (worker, API, CLI) is capped
    (code review F-008: the Shodan cap was never wired). `credits` is where those caps are
    counted: the engine and the CLI pass a `DbCreditStore` (F-009); without one each client
    counts in its own memory (unit tests, `tia transform list`).

    Every client keeps its raw responses in one `RawBlobStore` at `settings.blob_root` (code
    review F-003): the worker, the API and the CLI share it (the compose `blobs` volume)."""
    if shodan_credit_budget is None:
        shodan_credit_budget = settings.shodan_monthly_credit_budget
    if censys_credit_budget is None:
        censys_credit_budget = settings.censys_monthly_credit_budget
    clients: dict[str, SourceClient] = {
        "rdap": RDAPSourceClient(),
        "crtsh": CrtShSourceClient(),
        "ripestat": RIPEstatSourceClient(sourceapp=settings.ripestat_sourceapp),
        "dns": DnsSourceClient(doh_url=settings.dns_doh_url),
        "virustotal": VirusTotalSourceClient(secrets.get_secret("virustotal")),
        "shodan": ShodanSourceClient(
            secrets.get_secret("shodan"),
            credits=credits,
            monthly_credit_budget=shodan_credit_budget,
        ),
        "censys": CensysSourceClient(
            secrets.get_secret("censys"),
            credits=credits,
            monthly_credit_budget=censys_credit_budget,
        ),
        "urlscan": UrlscanSourceClient(secrets.get_secret("urlscan")),
        "ipdb": IpdbSourceClient(secrets.get_secret("ipdb")),
        "modat": ModatSourceClient(secrets.get_secret("modat")),
        "netlas": NetlasSourceClient(secrets.get_secret("netlas")),
        "zoomeye": ZoomEyeSourceClient(secrets.get_secret("zoomeye")),
    }
    blobs = RawBlobStore(Path(settings.blob_root))
    for client in clients.values():
        if isinstance(client, BaseSourceClient):
            client.use_blob_store(blobs)
    return clients


async def close_source_clients(clients: dict[str, SourceClient]) -> None:
    for client in clients.values():
        close = getattr(client, "aclose", None)
        if close is not None:
            await close()
