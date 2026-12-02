---
title: Example rules (built by code, demo values)
---

# Examples

Built by TIA's code from **demo values**, not real indicators; each one passes `verify`. Below each rule, its render per engine.

## Example Panel - family (2 alternatives)

```yaml
title: 'Example Panel - family (2 alternatives)'
id: '587b70b1-6ca0-4e42-855b-7e5568a34398'
status: 'experimental'
description: 'Demo: one alternative per surface (the console, the listener).'
author: 'autohunter'
date: '2026-11-30'
tags:
- 'tlp.clear'
target:
  protocol: 'http'
  tls: 'auto'
detection:
  sel_1:
    http.title|contains: 'Example Panel'
    service.port: 8443
  sel_2:
    http.headers.server|contains: 'ExampleHTTP'
  condition: '1 of sel_*'
identifies:
  family: 'example-panel'
  category: 'offensive-tool'
confidence: 'medium'
tests:
- name: 'sel_1: values'
  expect: 'match'
  response:
    http.title: 'Welcome - Example Panel -'
    service.port: 8443
- name: 'sel_2: values'
  expect: 'match'
  response:
    http.headers.server: 'ExampleHTTP/1.0'
- name: 'near miss'
  expect: 'no_match'
  response:
    http.title: 'Welcome - Sample Board -'
    service.port: 8443
```

| Engine | Fidelity | Query |
|---|---|---|
| shodan | approximate | `http.title:"Example Panel" port:8443`<br>`"Server: ExampleHTTP"` |
| zoomeye | exact | `(title="Example Panel" && port=8443) || (http.header.server="ExampleHTTP")` |
| censys | approximate | `(host.services: (endpoints.http.html_title: "Example Panel" and port: 8443)) or ("Server: ExampleHTTP")` |
| modat | exact | `(same_service(http.title~"Example Panel" and port=8443)) or (http.headers: (key = "Server" and value ~ "ExampleHTTP"))` |
| netlas | approximate | `(http.title:"Example Panel" AND port:8443) OR (http.headers.server:"ExampleHTTP")` |
| fofa | approximate | `(title="Example Panel" && port="8443") || (header="ExampleHTTP")` |

## Example CA - one service

```yaml
title: 'Example CA - one service'
id: 'da5ea929-39e1-462f-912e-1c12c644a24f'
status: 'experimental'
description: 'Demo: a private CA''s issuer, without the default localhost certificate.'
author: 'autohunter'
date: '2026-11-30'
tags:
- 'tlp.clear'
target:
  protocol: 'http'
  tls: 'required'
detection:
  selection:
    tls.cert.issuer.cn: 'example-ca'
    tls.cert.subject.o: 'Example'
  filter:
    tls.cert.subject.cn: 'localhost'
  condition: 'selection and not filter'
identifies:
  family: 'example-ca'
  category: 'c2'
confidence: 'medium'
tests:
- name: 'values'
  expect: 'match'
  response:
    tls.cert.issuer.cn: 'example-ca'
    tls.cert.subject.o: 'Example'
    tls.cert.subject.cn: 'panel'
- name: 'excluded'
  expect: 'no_match'
  response:
    tls.cert.issuer.cn: 'example-ca'
    tls.cert.subject.o: 'Example'
    tls.cert.subject.cn: 'localhost'
```

| Engine | Fidelity | Query |
|---|---|---|
| shodan | superset | `ssl.cert.issuer.cn:"example-ca" ssl:"Example"` |
| zoomeye | superset | `ssl.cert.issuer.cn="example-ca" && ssl="Example"` |
| censys | superset | `"example-ca" and host.services.cert.parsed.subject.organization: "Example"` |
| modat | superset | `same_service(tls.issuer.common_name="example-ca" and tls.subject.organization="Example")` |
| netlas | unsupported | - |
| fofa | superset | `cert.issuer.cn="example-ca" && cert="Example"` |

