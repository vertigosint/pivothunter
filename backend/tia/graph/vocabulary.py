"""Single source of truth for graph entity and relationship type names (spec §6.1).

Normalisers, transforms (T1.12) and the UI must use these values, never ad-hoc strings.
``tests/test_vocabulary.py`` fails if a normaliser emits a name that is not listed here.
Adding a name means updating spec §6.1 alongside (and an ADR if it changes semantics).
"""

from __future__ import annotations

from enum import StrEnum


class EntityType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    ASN = "asn"
    NETBLOCK = "netblock"
    X509_CERTIFICATE = "x509_certificate"
    CERT_SERIAL = "cert_serial"
    JARM = "jarm"
    JA4 = "ja4"
    JA4S = "ja4s"
    JA4X = "ja4x"
    FAVICON_MMH3 = "favicon_mmh3"
    HTTP_BODY_HASH = "http_body_hash"
    HTML_TITLE = "html_title"
    HTTP_HEADERS_FP = "http_headers_fp"
    SSH_HOST_KEY_FP = "ssh_host_key_fp"
    # ADR-0006: pivot tokens chosen by the scanned server, screened by tia.trust.tokens.
    CERT_CN = "cert_cn"  # certificate subject or issuer CN that is not a domain
    CERT_ORG = "cert_org"  # certificate subject or issuer O
    # ADR-0008: certificate subject or issuer OU (mkcert writes `user@machine` there).
    CERT_OU = "cert_ou"
    BANNER_HASH = "banner_hash"  # Shodan banner `hash` of a non-HTTP service (SSH, FTP, …)
    HTTP_HEADER = "http_header"  # one header line, `Name: value` (Server today)
    EMAIL = "email"
    REGISTRANT_ORG = "registrant_org"
    REGISTRAR = "registrar"
    NAMESERVER = "nameserver"
    MX = "mx"
    FILE_HASH = "file_hash"
    URLSCAN_SCAN = "urlscan_scan"
    OPENCTI_OBJECT = "opencti_object"
    CLUSTER = "cluster"


class RelationshipType(StrEnum):
    RESOLVES_TO = "resolves_to"
    HISTORICAL_RESOLVES_TO = "historical_resolves_to"
    HOSTED_IN_ASN = "hosted_in_asn"
    IN_NETBLOCK = "in_netblock"
    PRESENTS_CERTIFICATE = "presents_certificate"
    CERT_SAN_CONTAINS = "cert_san_contains"
    # ADR-0008: a domain -> its nearest parent domain in the case (label hierarchy, derived).
    SUBDOMAIN_OF = "subdomain_of"
    REGISTERED_WITH = "registered_with"
    REGISTRANT_OF = "registrant_of"
    USES_NAMESERVER = "uses_nameserver"
    OBSERVED_IN_SCAN = "observed_in_scan"
    COMMUNICATES_WITH = "communicates_with"
    DOWNLOADED_FROM = "downloaded_from"
    # ADR-0015: file -> domain/IP its content names (VT referrer_files); file -> file, edge `kind`
    # dropped | executed | bundled.
    REFERENCES = "references"
    FILE_RELATED = "file_related"
    RELATED_IN_OPENCTI = "related_in_opencti"
    MEMBER_OF_CLUSTER = "member_of_cluster"
    # Spec §6.1 `shares_<fingerprint>` family, one per fingerprint entity type.
    SHARES_JARM = "shares_jarm"
    SHARES_JA4X = "shares_ja4x"
    SHARES_FAVICON_MMH3 = "shares_favicon_mmh3"
    SHARES_HTTP_BODY_HASH = "shares_http_body_hash"
    SHARES_HTML_TITLE = "shares_html_title"
    SHARES_HTTP_HEADERS_FP = "shares_http_headers_fp"
    SHARES_SSH_HOST_KEY_FP = "shares_ssh_host_key_fp"
    # ADR-0006 pivot tokens: certificate -> cert_cn / cert_org / cert_ou (edge `role`: subject |
    # issuer), IP -> banner_hash / http_header (edge `ports`).
    SHARES_CERT_CN = "shares_cert_cn"
    SHARES_CERT_ORG = "shares_cert_org"
    SHARES_CERT_OU = "shares_cert_ou"
    SHARES_BANNER_HASH = "shares_banner_hash"
    SHARES_HTTP_HEADER = "shares_http_header"


ENTITY_TYPES = frozenset(t.value for t in EntityType)
RELATIONSHIP_TYPES = frozenset(t.value for t in RelationshipType)
