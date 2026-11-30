# Crash Dummy fix plan: http://127.0.0.1:4101

> Scan `7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b` · 2026-11-16 · Safety Rating ★☆☆☆☆ 1/5 · 2 findings (1 Totaled, 1 Scratch)

> Automated point-in-time checks only — not a security audit or guarantee.

## For the coding agent

You are fixing 2 issues that a Crash Dummy crash test found in this app. Rules:

1. Work through the items in order. Each item is independent; finish and verify one before starting the next.
2. Change only what an item asks for. Do not disable security features, delete data, or weaken access rules elsewhere to make a finding go away.
3. If a secret leaked, rotate it in the provider's dashboard first, then remove it from the code. Never paste secret values into chat, commits or logs.
4. Do not remove the crashdummy-verify meta tag or /.well-known/crashdummy.txt; the re-crash needs them.
5. An item is fixed only when a re-crash lists it under fixed, with its proof. "Not re-verified" means the re-crash couldn't test it again: that is not proof it is fixed. If a re-crash still reports it, read the evidence again before trying another change.
6. Findings marked 'likely' need a human decision: confirm the data is not meant to be public before changing it.

When every item is done, re-run the whole crash test:

```sh
npx --package @crashdummy-dev/cli@alpha crashdummy-dev recrash 7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b
```

MCP: call `recrash` with `{"scanId":"7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"}`.

## Plan

| # | Severity | Finding | Change |
|---|---|---|---|
| 1 | Totaled | Anyone on the internet can read every task | `public.tasks`, `tasks: owner can read` |
| 2 | Scratch | Missing security headers | `Content-Security-Policy`, `X-Content-Type-Options` |

## 1. [TOTALED] Anyone on the internet can read every task

- **Finding:** `supabase.anon-readable-tables:510221b63e22` · confirmed
- **Why it matters:** The tasks table has no row-level security, so a stranger with your public key can read all 3 tasks, including who owns them.
- **What to change:** Enable row-level security on public.tasks and add a policy so each user can only read their own rows (auth.uid() = user_id).
  - table `public.tasks` — enable row level security
  - policy `tasks: owner can read` — using (auth.uid() = user_id)

**Repair prompt** (paste into Lovable or your coding agent):

```text
Enable Row Level Security on the tasks table. Add a SELECT policy so signed-in users only see tasks where user_id equals their own id. Don't change any other table.
```

<details><summary>Prompt for Cursor</summary>

```text
Write a Supabase migration: `alter table public.tasks enable row level security;` plus an owner-only select policy using auth.uid() = user_id.
```

</details>

**Verify:**

1. As an anonymous visitor, HEAD /rest/v1/tasks with Prefer: count=exact reports 0 rows.
2. Run `npx --package @crashdummy-dev/cli@alpha crashdummy-dev recrash 7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b --only supabase.anon-readable-tables` and confirm finding supabase.anon-readable-tables:510221b63e22 is gone.

**Crash Replay:**

```text
T+00.000s  Anonymous  loads the app  ✓
T+00.212s  Anonymous  HEAD /rest/v1/tasks?select=*  → 200 · 3 rows
T+00.212s  ███ IMPACT ███  Anonymous can read every task  TOTALED
```

## 2. [SCRATCH] Missing security headers

- **Finding:** `hygiene.security-headers:c5a8fa3aea2c` · confirmed
- **Why it matters:** The app doesn't send Content-Security-Policy or X-Content-Type-Options.
- **What to change:** Send Content-Security-Policy and X-Content-Type-Options: nosniff from your host.
  - header `Content-Security-Policy`
  - header `X-Content-Type-Options` — nosniff

**Repair prompt** (paste into Lovable or your coding agent):

```text
Send Content-Security-Policy and X-Content-Type-Options: nosniff from your host.
```

**Verify:**

1. Run `npx --package @crashdummy-dev/cli@alpha crashdummy-dev recrash 7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b --only hygiene.security-headers` and confirm finding hygiene.security-headers:c5a8fa3aea2c is gone.

**Crash Replay:**

```text
T+01.030s  Anonymous  GET /  → 200 · missing: content-security-policy, x-content-type-options
T+01.030s  ███ IMPACT ███  Anonymous gets the home page without security headers  SCRATCH
```
