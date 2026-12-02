---
title: Athar rule syntax (TIA profile)
---

# Athar rule syntax, release v0.5.0

Pinned spec: [https://github.com/Athar-HQ/Athar/blob/v0.5.0/spec/athar-spec.md](https://github.com/Athar-HQ/Athar/blob/v0.5.0/spec/athar-spec.md) (commit `87055a803cee`). This page is TIA's summary of what its parser accepts; the spec is the reference.

## One rule

An Athar rule is a YAML document that describes **one service** of a product (one port, one response). A product with several surfaces (an operator UI, a listener) gets one alternative per surface, or one rule each.

- Required keys: `title`, `id`, `status`, `target`, `detection`, `identifies`, `confidence`.
- Optional keys: `related`, `description`, `references`, `author`, `date`, `modified`, `tags`, `probes`, `extract`, `falsepositives`, `tests`, `native`.
- `status`: deprecated, experimental, stable, test, unsupported. `confidence`: low, medium, high, certain.
- `identifies.category`: ai-infrastructure, c2, cms, database, ics, iot, malware-panel, network-appliance, offensive-tool, phishing-kit, remote-access, web-server.
- `related[].type`: derived, merged, obsolete, renamed, similar, variant-of.
- `target`: protocol, transport, tls, ports; `tls` is auto, none, required.

## Detection

`detection` holds named **selections** and one `condition`.

- A selection that is a map ANDs its fields: `{http.title|contains: Panel, service.port: 8443}` holds when both hold.
- A selection that is a list of maps ORs them.
- A list of values ORs them (`service.port: [8443, 9443]`), unless the key ends in `|all`.
- A field without a modifier is an exact match of the whole value; matching ignores case unless `|cased`.
- `condition` combines selection names with `and`, `or`, `not` and parentheses; `1 of sel_*` / `all of sel_*` match names by prefix; `them` means every selection.
- A header is `http.headers.<name>` with the name in lower case.

### Modifiers (one operator per key)

| Modifier | Meaning |
|---|---|
| `|cidr` | an address inside the network |
| `|contains` | the value appears anywhere in the field |
| `|endswith` | the field ends with the value |
| `|exists` | `true`: the field is present; `false`: it is absent |
| `|gt` | number greater than the value |
| `|gte` | number greater than or equal to the value |
| `|lt` | number lower than the value |
| `|lte` | number lower than or equal to the value |
| `|re` | RE2 regular expression (linear time; no backreferences or lookaround) |
| `|startswith` | the field starts with the value |

### Flags (combine with an operator)

| Flag | Meaning |
|---|---|
| `|all` | every value of the list must match (without it, any one is enough) |
| `|cased` | match the case exactly (matching ignores case by default) |
| `|hex` | the value is written in hexadecimal bytes |

## TIA's resource caps (against hostile input, not language limits)

| Cap | Value |
|---|---|
| rule size | 64 KiB |
| selections | 64 |
| values per field | 100 |
| tests | 50 |
| regex pattern | 1024 bytes |
| condition depth | 16 |
| Shodan queries per rule | 8 (above: the analyst picks) |

Probes are kept in a rule but **never sent**: TIA does not scan.
