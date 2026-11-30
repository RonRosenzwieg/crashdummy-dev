# Crash Dummy fix plan: http://127.0.0.1:4101

> Scan `7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b` · 2026-11-16 · Safety Rating ★★★★★ 5/5 · 0 findings

> Automated point-in-time checks only — not a security audit or guarantee.

## For the coding agent

The crash test found nothing to fix. Re-crash after your next change:

```sh
npx --package @crashdummy-dev/cli@alpha crashdummy-dev recrash 7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b
```

MCP: call `recrash` with `{"scanId":"7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"}`.
