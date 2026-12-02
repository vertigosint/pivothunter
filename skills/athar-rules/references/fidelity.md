---
title: Fidelity of a conversion
---

# Fidelity

Every engine render of a rule says how faithful it is:

| Fidelity | Meaning |
|---|---|
| `exact` | the engine returns the same hosts as the rule on its data |
| `approximate` | same intent, looser operator (tokenised text, a prefix searched as a substring): it may return a few more hosts |
| `superset` | a condition the engine cannot express was dropped: it can only return more hosts |
| `partial` | an alternative of the rule is not covered on this engine (named in the notes): the query misses what only that alternative finds |
| `unsupported` | nothing of the rule converts to this engine |

## TIA's rules

- **Superset rule:** a render may find more hosts than the rule, never fewer. A condition an engine cannot express is dropped and named, never guessed.
- **Shodan** cannot OR across filters: a rule becomes one Shodan query per alternative, each counted for free.
- **ZoomEye** `==` is case-sensitive and Athar ignores case, so a whole value is searched with `=` (`approximate`).
- **Censys / Modat** index hosts: conditions of one service render inside `host.services: ( ... )` / `same_service( ... )`.
- **The hunt agent never runs a `superset` or `partial` render**: code picks the engine where the signature converts whole (`hunt_agent@v3`).
- An engine rule takes only the conditions it can take whole; the next trait fills the slot of one it cannot express.
