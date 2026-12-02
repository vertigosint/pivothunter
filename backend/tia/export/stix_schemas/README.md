# STIX 2.1 JSON schemas (vendored)

Official OASIS STIX 2.1 JSON schemas, vendored so that `stix2-validator` runs **hermetically**
(no network at export time — a security tool must not fetch schemas at runtime).

- Source: https://github.com/oasis-open/cti-stix2-json-schemas , branch `stix2.1`
  (the submodule of https://github.com/oasis-open/cti-stix-validator used by the official
  validator `stix2-validator`).
- Downloaded: 2026-11-01 (`stix2.1` branch archive), 57 JSON files, unmodified.
- License: OASIS open (see the source repo); these files are redistributed as-is for validation.

`tia/export/stix_export.py` passes this directory as `schema_dir` to
`stix2validator.ValidationOptions(version="2.1", schema_dir=...)`. The wheel of
`stix2-validator` does not ship the schemas, hence this vendored copy (the image bakes
`backend/tia/` in, see docker/Dockerfile.api).

## TLP 2.0 extension schema (T1.41, code review F-004)

`extensions/extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d.json` is the official
JSON schema of the OASIS TLP 2.0 marking-definition extension. The validator finds an extension's
schema by its id; without it, it checks the TLP 2.0 marking definitions against `core.json` and
rejects them (`modified` is required there).

- Source: https://raw.githubusercontent.com/oasis-open/cti-stix-common-objects/main/extension-definition-specifications/tlp-2.0/extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d.json
- Downloaded: 2026-11-22, sha256 of the upstream file
  `ac609443c9960af9254b5f8e36f5701bafb9f9ef448b89cb504b5ae69574c641` (9,831 bytes).
- **One change**, so validation stays offline: the five absolute `$ref` URLs to
  `http://raw.githubusercontent.com/oasis-open/cti-stix2-json-schemas/stix2.1/schemas/common/…`
  now point to the same vendored files (`../common/…`). Nothing else was edited.
- `tests/test_export.py` checks that the five marking definitions in `tia/export/mapping.py`
  pass this schema with the network blocked, and that a mislabelled one fails it.
