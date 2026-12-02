# TIA frontend

React + TypeScript + Vite, Tailwind, shadcn/ui. The API is reached same-origin under `/api`
(Vite dev proxy → `127.0.0.1:8000`; nginx in Docker).

```bash
corepack enable            # or prefix commands with `corepack pnpm`
pnpm install
pnpm dev                   # http://127.0.0.1:5173
pnpm format:check && pnpm lint && pnpm build
```

- pnpm is pinned (version + sha512) by `packageManager` in `package.json`.
- ESLint uses type-aware `typescript-eslint` rules and bans `dangerouslySetInnerHTML` / `innerHTML`
  (spec §9.4: untrusted strings are rendered as text).
- TypeScript stays on 6.0.x until `typescript-eslint` supports TypeScript 7.
