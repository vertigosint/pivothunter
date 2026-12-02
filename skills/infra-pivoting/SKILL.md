---
name: infra-pivoting
description: How to pivot on adversary infrastructure - which artifacts make a link and which only filter, how to read counts, when to stop, and the false-positive traps to avoid. Consult before planning every wave.
review_status: approved
hr: HR-10
data_class: public_osint  # published with the open-source release (2026-12-01): its text is public, so any provider may read it (F-010)
sources: ["skills/pivot-atlas", "skills/analyst-notes", "CODING_AGENT_PROMPT.md §6.3-6.5"]
verified_on: 2026-11-23
---

# Infrastructure pivoting

TIA hunts **passively**: never contact attacker infrastructure, only query data sources.
`pivot-atlas` lists the pivots per artifact; `analyst-notes` holds the analyst's cases. This pack
says **what makes a link** and **what is worth the budget**. Code supplies the facts (counts, tags,
noise); you judge them.

## Evidence model

Each feature has a **tier** (table below):

- **identity**: one object reused (cert hash, CA key, SSH host key, real registrant, tracking ID).
  One match can link two hosts.
- **setup**: a choice the operator made (custom page or icon, DN template, custom header, paths).
  Two matches from different families make a link.
- **environment**: a choice the provider made (ASN, hoster, registrar, ports, JARM). A filter or a
  ranking, never a link.

**Families**: features drawn from one object (one certificate, one page, one software stack, one
zone) are **one** piece of evidence, however many match. Count before tier: an identity feature on
hundreds of hosts is a default or a shared object.

## Core rules

1. **Profile first.** Rank the seed's features by tier and count; start with the rarest identity
   or setup feature. A feature the operator's tool needs (a private CA the implant trusts, a C2
   protocol default) outlives a habit (hoster, naming).
2. **Read the count.** A handful of hosts: candidates. Tens: keep those sharing a second family
   with the seed. Hundreds: refine with one composite query (add environment filters), never
   expand. Several weak features can be rare together.
3. **Back-pivot.** A host found through one family joins only if it shares another family with the
   seed or a confirmed member. Never accept a host on environment features alone.
4. **Time.** Link only overlapping activity windows; prefer source dates (cert validity, passive
   DNS first/last seen, registration) to scan dates. IPs are reassigned, cloud IPs recycle within
   days, public certificates often last 90 days.
5. **Tool is not operator.** A framework or tool default is shared by every user: red teams,
   researchers, honeypots. Require an operator-specific feature on top.
6. **Hunt OPSEC slips.** The decisive pivot is often a mistake: an origin server answering
   directly behind a CDN (same cert or favicon on a raw IP, DNS history before the CDN), a staging
   host, `localhost` or a private IP in a SAN, a CA named after `user@host`.
7. **Test the benign explanation.** Could it be a CDN, shared hosting, parking, a sinkhole, a
   scanner, a honeypot or a SaaS tenant? If results converge on a legitimate organisation, the
   hypothesis is wrong: say so and close the branch.
8. **One hypothesis per wave.** Say what the pivot should reveal and why; afterwards say whether it
   was strong, noisy or empty, and update the hypothesis.
9. **Stop with a reason**: noisy or empty pivot, no new host sharing a second family, results
   outside the window, budget. Never stop only because the features left are weak: pivot on the
   most specific combination and filter by a second family.

## Reading the digest

- `shodan_hosts=N`: hosts sharing the trait on Shodan; `case_hosts=N`: case hosts sharing it.
  Few of the first and two or more of the second is the strongest signal.
- `issuer=private` + `role=issuer`: query the issuer filter, never the subject. `ca_key_id` is the
  CA key itself: the strongest link; it survives a renamed CA. `recommended:private-ca-issuer`:
  weigh this pivot first. `recommended:spoofed-public-ca`: a public CA name on a key the CA list
  lacks: treat it as a private CA.
- `issuer=public_ca`: in CT logs; the cert links names, rarely hosts.
- An option's `[cr,prior]` is the catalog default; the table below adjusts it in context.
- `noise:*`, `excluded-by-analyst`, withheld values: code decided; never plan around them.

## Pivot strength (ANALYST TUNING)

The main place to tune the agent's judgement. Edit it, then `uv run tia skills approve
infra-pivoting`.

| Feature | Tier | Family | Strong when | Noise when |
|---|---|---|---|---|
| TLS cert hash | identity | cert | self-signed or private CA, few hosts | served by hundreds (default, CDN, shared) |
| CA key (`ca_key_id`) | identity | cert | private CA: links every leaf it signed | a public CA |
| Cert subject / issuer DN, JA4X | setup | cert | creator-specific (`user@host`, fake org, typos) | tool defaults (`localhost`, `Internet Widgits`, `mkcert development CA`) |
| Cert SANs | setup | cert | rare name sets, operator domains | CDN or hosting certs listing customers |
| Cert validity pattern | environment | cert | odd duration, leaves issued the same minute | alone |
| SSH host key | identity | ssh | same key on unrelated IPs | vendor or image default keys |
| HASSH, SSH banner | environment | ssh | rare version string | stock OpenSSH |
| Tracking or site-verification ID | identity | site | shared by few domains | kit or template IDs |
| Favicon hash | setup | site | custom icon | framework or CMS default |
| HTML body hash | setup | page | custom page, kit landing page | default, parked, error, stock login pages |
| Open-directory file names, URL paths, C2 profile replies | setup | page | operator's files, kit paths, exact error body | framework defaults |
| HTML title | environment | page | unique string, typo, kit marker | generic (`Index of /`, nginx, empty) |
| Header set / order, `Server` | environment | stack | custom header or C2 value (then setup) | stock servers |
| JARM / JA4S, open ports | environment | stack | with a cert or page feature | alone |
| Registrant e-mail / org | identity | registration | real and reused | redacted, privacy service: ignore |
| Registrar + creation window | environment | registration | with naming and NS | alone |
| Naming pattern | setup | naming | campaign scheme (brand + suffix, typosquats) | generic words |
| NS, SOA contact, MX, SPF include | setup | zone | self-hosted or rare, few domains | big DNS or mail providers, parking |
| Passive DNS | setup | resolution | dedicated IP, few domains; domains moving together | shared hosting, CDN |
| ASN, netblock | environment | network | small or bulletproof-style, few similar hosts | large cloud or ISP |
| Hoster rDNS, auto host names | environment | network | never: only an IP encoded in the name | always |
