---
title: Athar fields and how each engine renders them
---

# Fields and engines

Generated from TIA's converter (`tia/athar/convert.py`, `ENGINE_FIELDS`): the only engine field map TIA has. Each cell: the engine's field, then the fidelity of a whole value (no modifier) and of `|contains`. `-`: the engine has no field for it, so a condition on it is dropped there (`superset`).

| Athar field | type | shodan | zoomeye | censys | modat | netlas | fofa |
|---|---|---|---|---|---|---|---|
| `service.port` | int | `port` (whole: exact; contains: -) | `port` (whole: exact; contains: -) | `host.services.port` (whole: exact; contains: -) | `port` (whole: exact; contains: -) | `port` (whole: exact; contains: -) | `port` (whole: exact; contains: -) |
| `service.transport` | enum | - | - | - | - | - | - |
| `service.protocol` | string | - | - | - | - | - | - |
| `service.banner` | bytes | `text` (whole: approximate; contains: approximate) | - | `text` (whole: approximate; contains: approximate) | `banner` (whole: approximate; contains: approximate) | - | `banner` (whole: approximate; contains: approximate) |
| `http.status_code` | int | `http.status` (whole: exact; contains: -) | - | - | `http.status_code` (whole: exact; contains: -) | - | - |
| `http.title` | string | `http.title` (whole: approximate; contains: approximate) | `title` (whole: approximate; contains: exact) | `host.services.endpoints.http.html_title` (whole: approximate; contains: approximate) | `http.title` (whole: exact; contains: exact) | `http.title` (whole: approximate; contains: approximate) | `title` (whole: approximate; contains: exact) |
| `http.body` | string | `http.html` (whole: approximate; contains: approximate) | `http.body` (whole: approximate; contains: exact) | `host.services.endpoints.http.body` (whole: approximate; contains: approximate) | `http.body` (whole: approximate; contains: approximate) | `http.body` (whole: approximate; contains: approximate) | `body` (whole: approximate; contains: exact) |
| `http.body.mmh3` | int | `http.html_hash` (whole: exact; contains: -) | - | - | `http.body_mmh3` (whole: exact; contains: -) | - | - |
| `http.body.sha256` | hex | - | - | `host.services.endpoints.http.body_hash_sha256` (whole: exact; contains: -) | `http.body_sha256` (whole: exact; contains: -) | `http.body_sha256` (whole: exact; contains: -) | - |
| `http.headers_raw` | string | `text` (whole: approximate; contains: approximate) | `http.header` (whole: approximate; contains: approximate) | `text` (whole: approximate; contains: approximate) | `banner` (whole: approximate; contains: approximate) | - | `header` (whole: approximate; contains: approximate) |
| `http.favicon.mmh3` | int | `http.favicon.hash` (whole: exact; contains: -) | `iconhash` (whole: exact; contains: -) | - | `http.favicon.mmh3` (whole: exact; contains: -) | - | `icon_hash` (whole: exact; contains: -) |
| `http.favicon.md5` | hex | - | `iconhash` (whole: exact; contains: -) | `host.services.endpoints.http.favicons.hash_md5` (whole: exact; contains: -) | - | - | - |
| `http.favicon.sha256` | hex | - | - | `host.services.endpoints.http.favicons.hash_sha256` (whole: exact; contains: -) | `http.favicon.sha256` (whole: exact; contains: -) | `http.favicon.hash_sha256` (whole: exact; contains: -) | - |
| `tls.version` | string | - | - | - | - | - | - |
| `tls.cipher` | string | - | - | - | - | - | - |
| `tls.alpn` | string | `ssl.alpn` (whole: exact; contains: -) | - | - | - | - | - |
| `tls.jarm` | string | `ssl.jarm` (whole: exact; contains: -) | `ssl.jarm` (whole: exact; contains: -) | `host.services.jarm.fingerprint` (whole: exact; contains: -) | `tls.jarm` (whole: exact; contains: -) | `jarm` (whole: exact; contains: -) | `jarm` (whole: exact; contains: -) |
| `tls.ja3s` | string | `ssl.ja3s` (whole: exact; contains: -) | - | `host.services.tls.ja3s` (whole: exact; contains: -) | - | - | - |
| `tls.ja4s` | string | - | - | - | - | - | - |
| `tls.cert.subject.cn` | string | `ssl.cert.subject.cn` (whole: approximate; contains: approximate) | `ssl.cert.subject.cn` (whole: approximate; contains: exact) | `text` (whole: approximate; contains: approximate) | `tls.subject.common_name` (whole: exact; contains: exact) | - | `cert` (whole: approximate; contains: approximate) |
| `tls.cert.subject.o` | string | `ssl` (whole: approximate; contains: approximate) | `ssl` (whole: approximate; contains: approximate) | `host.services.cert.parsed.subject.organization` (whole: approximate; contains: approximate) | `tls.subject.organization` (whole: exact; contains: exact) | - | `cert` (whole: approximate; contains: approximate) |
| `tls.cert.subject.dn` | string | `ssl` (whole: approximate; contains: approximate) | `ssl` (whole: approximate; contains: approximate) | `text` (whole: approximate; contains: approximate) | `tls.raw_subject` (whole: approximate; contains: approximate) | - | `cert` (whole: approximate; contains: approximate) |
| `tls.cert.issuer.cn` | string | `ssl.cert.issuer.cn` (whole: approximate; contains: approximate) | `ssl.cert.issuer.cn` (whole: approximate; contains: exact) | `text` (whole: approximate; contains: approximate) | `tls.issuer.common_name` (whole: exact; contains: exact) | - | `cert.issuer.cn` (whole: approximate; contains: exact) |
| `tls.cert.issuer.o` | string | `ssl` (whole: approximate; contains: approximate) | `ssl` (whole: approximate; contains: approximate) | `host.services.cert.parsed.issuer.organization` (whole: approximate; contains: approximate) | `tls.issuer.organization` (whole: exact; contains: exact) | - | `cert` (whole: approximate; contains: approximate) |
| `tls.cert.issuer.dn` | string | `ssl` (whole: approximate; contains: approximate) | `ssl` (whole: approximate; contains: approximate) | `text` (whole: approximate; contains: approximate) | `tls.raw_issuer` (whole: approximate; contains: approximate) | - | `cert` (whole: approximate; contains: approximate) |
| `tls.cert.serial` | string | - | - | - | - | - | - |
| `tls.cert.sha256` | hex | - | - | `host.services.cert.fingerprint_sha256` (whole: exact; contains: -) | `tls.fingerprint_sha256` (whole: exact; contains: -) | - | - |
| `tls.cert.sha1` | hex | `ssl.cert.fingerprint` (whole: exact; contains: -) | `ssl.cert.fingerprint` (whole: exact; contains: -) | `host.services.cert.fingerprint_sha1` (whole: exact; contains: -) | `tls.fingerprint_sha1` (whole: exact; contains: -) | - | - |
| `tls.cert.san` | list | - | `ssl` (whole: approximate; contains: approximate) | `text` (whole: approximate; contains: approximate) | `tls.extensions.subject_alt_name.dns` (whole: exact; contains: exact) | - | `cert` (whole: approximate; contains: approximate) |
| `tls.cert.self_signed` | bool | - | - | - | - | - | - |
| `tls.cert.ja4x` | string | - | - | - | - | - | - |
| `ssh.banner` | string | `text` (whole: approximate; contains: approximate) | - | - | `ssh.server_id` (whole: exact; contains: exact) | - | - |
| `ssh.hostkey.sha256` | hex | - | - | - | - | - | - |
| `ssh.kex_algorithms` | list | - | - | - | - | - | - |
| `http.headers.<name>` | string | `text` | `http.header` | `text` | `http.headers` | - | `header` |

Engine-specific fields are written `x-<engine>.<field>` (for example `x-shodan.hash`, Shodan's banner hash): they render on that engine only.

Runnable from TIA: censys, modat, netlas, shodan, zoomeye. FOFA is render-only (copy the query).
