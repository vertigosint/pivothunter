# Shodan fixtures (recorded 2026-10-30 with the analyst's key)

- `host_8.8.8.8.json`: verbatim `GET /shodan/host/8.8.8.8` (public Google DNS), trimmed to 3 services,
  with banner text clipped to 200 chars.
- `count_cert_facets.json`: verbatim `GET /shodan/host/count?query=ssl.cert.fingerprint:<sha1>&facets=org:5,port:5`.
- `search_synthetic.json`: `host/search` shape (`total`, `matches`, `facets`) assembled from the real
  banners above, so no credit was spent (search matches use the same banner format).
- `host_85.137.56.245_mkcert.json`: verbatim `GET /shodan/host/85.137.56.245` (TraderTraitor ROOFDECK
  C2, public IOC; recorded 2026-11-12, free lookup), trimmed to the TLS service, banner and HTML
  clipped to 200 chars, `_shodan`/`opts` dropped. Carries `ssl.cert.extensions` (SAN, AKI) and the
  mkcert subject OU / issuer CN.
