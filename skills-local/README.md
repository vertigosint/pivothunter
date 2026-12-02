# skills-local: your imported material (never committed)

Packs imported with `tia skills import` live here (T2.11.a). Everything in this folder except
this README is git-ignored, because it may be employer or internal material (analyst decision
2026-11-04). The Docker stack mounts it read-only at `/app/skills-local`.

```
cd backend
uv run tia skills import ../my-queries.md --pack internal-queries   # staged, not active
uv run tia skills list                                              # shows STAGED items
# read the report and the staged file under skills-local/.staging/, edit it if needed
uv run tia skills activate internal-queries --description "Internal hunting queries"
uv run tia skills approve internal-queries
docker compose up -d --force-recreate api worker                    # the stack reloads packs
```

- Only `.md`, `.markdown`, `.txt`, `.yaml` and `.yml` files up to 1 MB are imported. Convert
  PDF or HTML to text first.
- The front matter of an imported file is dropped: an import is always a draft.
- Every section is scanned for prompt-injection phrases, invisible or bidirectional Unicode,
  HTML comments and tags, and remote images. `activate` refuses flagged files unless you pass
  `--accept-flags` after reading them.
- `activate` and `approve` are analyst-only: coding agents never run them.
- A pack name that already exists in the repo's `skills/` cannot be shadowed here. To add your
  own public notes to a repo pack (for example `analyst-notes`), use `activate --repo`.
