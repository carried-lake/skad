# Revisión de ingeniería: panel de watchlist y CVEs

- **Fecha:** 2026-12-01
- **Fuente:** `DESIGN.md` (Track A, panel local)
- **Estado:** histórico. Lo vinculante vive en [`../../DESIGN.md`](../../DESIGN.md).

Este documento conserva el decision ledger, el scope challenge, las secciones de
arquitectura, calidad, tests y performance, y el reporte final de gstack. No se
actualiza con el código; las referencias de línea son las del momento de la
revisión.

## Decision ledger

### R1: Migration runner and CI surface are unverified

Finding: SC1 — [INFORMATIONAL] (confidence: 9/10) `TODO.md:173` names `sqlx migrate run` as the acceptance step and `TODO.md:127` plans `.gitlab-ci.yml`, but the repo contains no sqlx config, no Makefile, no Dockerfile and no CI file. Receipt: `ls -a` at repo root lists only `.engram .env.example .gitignore .gstack go.mod go.sum main.go config DESIGN.md ROADMAP.md TODO.md docs handlers hackernews lib migrations models nvd supabase`.
Plan baseline: acceptance text only — no tooling task, no verified runner.
Runtime evidence: instrument absent from the repo; migrations exist as `migrations/000001..000003` in sqlx naming, never verified against a runner.

Comparison grid:

| Choice | Current | A | B | C |
|---|---|---|---|---|
| Runner/CI pinned | no | yes, task added | no | undecided until checked |

Question D2:
D2 — Do we pin the migration runner and the pipeline before the panel?
Project/branch/task: main — eng review of DESIGN.md.
ELI10: Two things the plan treats as settled have never existed in this repo: the command that applies migrations, and the pipeline that would prove the build is green. The plan's exit criteria lean on both. Either we write them down now as work, or the panel gets built on top of two unverified steps.
Stakes if we pick wrong: the first migration that fails on a real Supabase instance fails during panel development, when it is hardest to tell whether the schema or the code is wrong.
Recommendation: A because a 15-line CI file and one documented migrate command cost minutes and convert two assumptions into checks.
Completeness: A=9/10, B=4/10, C=6/10
Pros / cons:
A) Pin both as explicit tasks (recommended)
  ✅ Turns two assumptions into a pipeline job and a documented command that can fail loudly.
  ✅ Makes the migration reversible claim checkable with an actual `migrate revert` run in CI.
  ❌ Adds work ahead of the panel, so the first visible panel commit lands later.
B) Leave the acceptance text as written
  ✅ No new tasks; the plan keeps its current sequence.
  ❌ Two unverified steps stay unverified exactly where the exit criteria depend on them.
C) Investigate the runner before choosing
  ✅ Bounds the question: find out what actually created `000001..000003` before committing.
  ❌ Costs a round trip and leaves the pipeline undecided.
Net: A spends minutes to make the plan's own exit criteria real; B leaves them as prose.

State: approved
Actual answer: A (user, D2)
Accepted scope: add the GitLab CI pipeline and the documented migration command as explicit tasks; `sqlx migrate run` is confirmed or replaced at implementation, never assumed.
History: none

### R2: The performance criterion has no fixture

Finding: SC2 — [INFORMATIONAL] (confidence: 8/10) `DESIGN.md:299` states "El panel carga en menos de 1 segundo con 1.000 CVEs y 20 etiquetas". No fixture exists to produce 1.000 CVEs or 20 labels, no measurement was taken, and the matching query has never been planned.
Plan baseline: the one-second criterion, accepted in the design review as a success criterion.
Runtime evidence: unknown — no seed script, no benchmark, no `EXPLAIN` output in the repo.

Comparison grid:

| Choice | Current | A | B | C |
|---|---|---|---|---|
| Performance proof | prose criterion | seeded benchmark task | manual timing only | criterion removed |

Question D3:
D3 — How do we prove the one-second criterion?
Project/branch/task: main — eng review of DESIGN.md.
ELI10: The plan promises the panel loads in under a second with a thousand CVEs and twenty labels. Nothing in the repo can create that data, so the promise cannot be checked by anyone, today or in six months when the query changes.
Stakes if we pick wrong: the matching query joins three tables and aggregates twice per group; if it degrades, nothing in the project will notice until the panel feels slow.
Recommendation: A because the fixture is the same data the query plan needs, so one task buys both the measurement and the index check.
Completeness: A=9/10, B=5/10, C=3/10
Pros / cons:
A) Keep the criterion and add a seeded fixture plus a benchmark (recommended)
  ✅ Converts the number into something reproducible on demand and on every future query change.
  ✅ Produces the rows needed for `EXPLAIN (ANALYZE, BUFFERS)` on the matching join.
  ❌ Adds a seed script and a benchmark test that must be kept in sync with the schema.
B) Keep the criterion as a manual check
  ✅ No new artifacts; one human times the page once against whatever data exists.
  ❌ No regression protection at all, and "whatever data exists" is usually ten rows.
C) Remove the number from the success criteria
  ✅ Deletes a claim nobody can verify instead of leaving it as decoration.
  ❌ The plan loses its only performance signal, and the join ships unexamined.
Net: A spends a seed script to make the plan's performance promise real in both directions.

State: approved
Actual answer: A (user, D3)
Accepted scope: keep the one-second criterion; add a seed script producing 1.000 CVEs and 20 labels, plus a benchmark and an `EXPLAIN (ANALYZE, BUFFERS)` check on the matching query.
History: none

### R3: The panel sync button blocks the page for the length of an NVD sync

Finding: A1 — [CRITICAL] (confidence: 9/10) `DESIGN.md:362` specifies the in-flight state as "la página espera la respuesta y corta en el `WriteTimeout` del servidor", while `DESIGN.md:282` mounts `POST /panel/sync` on a handler that calls the full NVD sync. `handlers/cves_sync.go` fetches `CVE_SYNC_DAYS` (default 7, `config/config.go:37`) worth of CVEs in 500-row batches with NVD rate limiting, which is minutes, not seconds. Server timeouts do not exist yet (`TODO.md:149`).
Plan baseline: synchronous POST with a disabled button and "Sincronizando…".
Runtime evidence: `main.go:112` already runs the same `cveSyncHandler.Run` on a scheduler ticker; `TODO.md:61-70` records that concurrent syncs are unprotected P0 work.

Comparison grid:

| Choice | Current | A | B | C |
|---|---|---|---|---|
| Sync UX | page blocks, expects WriteTimeout | fire-and-forget + immediate 303 | keep blocking, short timeout | no button in panel |
| Approved D8 guarantee ("working CTA") | met | met | partially met | not met |
| `sync_runs` freshness (D7) | unchanged | unchanged | unchanged | unchanged |

Question D4:
D4 — What does clicking "Sincronizar ahora" do to the page?
Project/branch/task: main — eng review of DESIGN.md.
ELI10: The design review gave the empty state a real sync button, which was right. But it specified that the page waits for the sync to finish, and an NVD sync takes minutes while the browser has no JavaScript to update anything. The user would stare at a hanging tab and then get a timeout, while the sync actually completed in the background.
Stakes if we pick wrong: the one control that fixes the first-run dead end becomes the control that looks broken, and it becomes broken precisely on the empty state a new user sees first.
Recommendation: A because the freshness line already tells the truth about when a sync finished, so the button does not need to wait for it.
Completeness: A=9/10, B=5/10, C=4/10
Pros / cons:
A) Start the sync in the background and redirect immediately with "Sincronización iniciada" (recommended)
  ✅ The page answers in milliseconds and the `#verdict` freshness line reports the real outcome when it lands.
  ✅ Matches what the scheduler already does, so one code path runs syncs instead of two behaviors.
  ❌ Needs a guard against overlapping runs (the open P0) or the background goroutine can collide with the ticker.
B) Keep it synchronous with a short server timeout and an explicit "tardó demasiado" message
  ✅ No concurrency at all: one request, one sync, no overlap risk.
  ✅ The user gets a definite answer within a bounded time.
  ❌ On a real sync the answer is always "tardó demasiado", so the control fails on its main job.
C) Remove the button; document the existing authenticated endpoint instead
  ✅ Zero new surface, no concurrency, no timeout question.
  ❌ Reopens the design-review defect: the empty state's only call to action becomes a terminal command.
Net: A makes the button honest at the cost of the overlap guard the project already owes.

State: approved
Actual answer: A (user, D4)
Accepted scope: `POST /panel/sync` starts the sync in the background, redirects immediately with "Sincronización iniciada", and `#verdict` reports the outcome when it lands. The overlap guard from TODO.md P0 is a prerequisite for this route.
History: none

### R4: Rewriting the CVE sync puts existing behavior at risk with no coverage

Finding: T1 — [CRITICAL] (confidence: 8/10) The plan rewrites `handlers/cves_sync.go:59-99`. Today `persist` queues an `INSERT ... ON CONFLICT (cve_id) DO UPDATE SET descripcion, severidad, producto, fecha_publicacion` per row and counts a row only when `results.Exec()` returns no error. The rewrite adds transactions, `cve_products` replacement, the new columns and a `sync_runs` write. Existing behavior at risk: upsert idempotency for the four legacy columns, and the count semantics. No test covers `persist`: the repo's five test files are `handlers/auth_test.go`, `handlers/cves_test.go`, `handlers/pagination_test.go`, `handlers/sync_test.go` (HN) and `nvd/types_test.go`, and `TODO.md:47-48` still asks for the failing-batch test, which is the proof none exists.
Plan baseline: T4 in DESIGN.md's task list, no regression statement.
Runtime evidence: current `persist` read at `handlers/cves_sync.go:59-99`; no `_test.go` references `CVESyncHandler`.

Comparison grid:

| Choice | Current | A | B | C |
|---|---|---|---|---|
| Legacy upsert contract | untested | pinned by regression test first | untested | untested |
| Count semantics | untested | pinned | untested | untested |
| New behaviors tested | none | yes | yes | yes only |

Question D5:
D5 — What must stay true when the sync is rewritten?
Project/branch/task: main — eng review of DESIGN.md.
ELI10: The plan rewrites the code that writes every CVE into the database, and nothing tests that code today. The rewrite is the right change; the risk is that re-syncing a CVE stops updating its description, severity, product or date, and nobody notices until the panel shows stale rows.
Stakes if we pick wrong: the upsert is the only path that keeps the table current, so a silent regression there degrades every screen in the product at once.
Recommendation: A because the rewrite touches the one path every panel feature reads from, and a pinned contract is cheaper to write before the change than to reconstruct after the data drifts.
Completeness: A=9/10, B=4/10, C=6/10
Pros / cons:
A) Pin the legacy upsert and count contract as a regression test before rewriting (recommended)
  ✅ Names exactly what must not change: a second sync of the same CVE still refreshes its four legacy columns and does not duplicate the row.
  ✅ Gives the new transactional path a reference to match, so the migration and the rewrite land together.
  ❌ Needs a database seam (the optional `TEST_DATABASE_URL` path) or an interface the handler does not otherwise need.
B) Rewrite first and add tests afterwards
  ✅ Ships the new path fastest, with no test scaffolding before the refactor.
  ❌ Any drift in the four legacy columns is invisible until someone notices stale panel data.
C) Test only the new behaviors
  ✅ Covers the genuinely new logic: products replacement, transaction rollback, `sync_runs` rows.
  ❌ Leaves the contract that `/api/cves` and the panel both depend on exactly as unverified as it is today.
Net: A spends one test seam to protect the only write path in the system.

State: approved
Actual answer: A (user, D5)
Accepted scope: the legacy upsert contract (a re-sync refreshes `descripcion`, `severidad`, `producto`, `fecha_publicacion`; no duplicate rows) and the count semantics are pinned by a regression test before the transactional rewrite lands.
History: none

### Scope Challenge — scope record

Target: `DESIGN.md` — "Design: panel local de watchlist y CVEs" (plan target, fixed for this review).
Report file: this file.

- feature answers: none proposed (no feature cut or deferral was put to the user; the 22 design decisions are approved commitments and no cut saved more than CC minutes)
- structure: B — Smaller arrangement, no new `watchlist/` package (answer D1)
- accepted scope: the plan as written, with the watchlist store and matching folded into the existing `handlers` package (`handlers/panel.go`, `handlers/panel_store.go`, `handlers/panel_match.go`) instead of a new package. 14 files / 3 units.
- pending remedies: none (all Scope Challenge findings resolved by D2 and D3; SC3 carried by D2)

REALITY rows emitted at Scope Challenge A: premise-table pass, already-done pass,
surface-check finding, binding-decisions pass, numbers finding, deferred-asks pass,
pr-count finding. Unverified premises: 0.

### R5: Sync runs can overlap once the panel can trigger one

Finding: A2 — [INFORMATIONAL] (confidence: 9/10) `main.go:112` runs `cveSyncHandler.Run` on a ticker, `main.go:86` exposes it over `POST /api/cves/sync`, and D4 adds a third trigger from the panel. `handlers/cves_sync.go` has no single-flight guard, and `TODO.md:61-70` records that gap as open P0 work.
Plan baseline: D4 approved background execution; the guard was named as its prerequisite.
Runtime evidence: no mutex or `singleflight` in `handlers/cves_sync.go`; `golang.org/x/sync` is already a dependency (`go.mod:7`), so `singleflight` is available without a new module.

Comparison grid:

| Choice | Current | A |
|---|---|---|
| Overlap guard | none | one guard on `Run`, shared by all three triggers |
| New dependency | none | none (`x/sync` already required) |

Decision (carried, no new question): D4's approved scope names the guard as a prerequisite, and `TODO.md:61-70` already specifies it as P0 with a 409 response. This is ordering, not a new behavior choice — implementing a guard the plan already owes approves nothing new.

State: approved
Actual answer: carried from D4 (user) + TODO.md P0
Accepted scope: implement single-flight over `CVESyncHandler.Run` before the panel sync route ships; concurrent callers get 409 or the in-flight result, per the existing P0 acceptance text.
History: none

## Section 1: Architecture — findings

`[CRITICAL] (confidence: 9/10) handlers/cves_sync.go:59-99 + DESIGN.md:362` — **A1: the panel sync blocks the page for the length of an NVD sync.** Resolved by D4 (background execution + immediate 303).
`[INFORMATIONAL] (confidence: 9/10) main.go:112, main.go:86, handlers/cves_sync.go` — **A2: three triggers, no overlap guard.** Resolved by carried decision (R5).
`[INFORMATIONAL] (confidence: 7/10) DESIGN.md:273-285` — **A3: six separate `HandleFunc` registrations under a boolean.** A single `http.Handler` mounted once would make the `PANEL_ENABLED=false` guarantee structural rather than a repeated `if`. Disposition: accepted as mechanism — it preserves every approved behavior (same routes, same responses) and strengthens a success criterion, so it needs no design decision. Recorded here and implemented with T1 below.

**Design it twice (new boundary: the panel route set).** Shape 1 — six `mux.HandleFunc` calls guarded by `if cfg.PanelEnabled`, in `main.go`. Shape 2 — one `panelHandler` value implementing `http.Handler`, constructed once, mounted with a single `mux.Handle("/", panel)` only when enabled. Shape 2 hides more behind a smaller surface: the enable check exists once, the templates and store travel with the handler, and `main.go` stays a wiring file. Pick: shape 2. It also removes red flag 7 (importable internals) risk, since no panel internals need to be exported to `main`.

**Red-flag screen:** no shallow module (D1 removed the one-consumer package), no information leakage (CPE parsing stays in `nvd`, matching in `handlers`), no temporal decomposition (store + match + render live on one handler), no pass-through method, no split ownership (`sync_runs` written only by the sync), no two ways to trigger a sync (all three call one guarded `Run`), no importable internals, no hand-synced list (the route set is defined once).

## Section 2: Code Quality — findings

`[INFORMATIONAL] (confidence: 8/10) handlers/cves_sync.go:96` — **C1: `if _, err := results.Exec(); err == nil { sincronizados++ }` discards the error and counts only successes**, so a batch of 500 failures reports "0 synced" with no log line. Already covered by T4 and now contractually by D5.
Shared-code evaluation: **no extraction proposed.** The rubric requires two verified first-party callers; the panel's matching and counting have one consumer each, and D1 already folded them into `handlers`. The one genuine duplication candidate — four date layouts in `handlers/cves.go:174-193` and `handlers/pagination.go:75-93` — is already `TODO.md:85-92` P0 work, so it is not re-proposed here.

## Section 3: Test review

Framework detected: Go (`go.mod`), 5 existing test files, no `CLAUDE.md` testing section. No new framework proposed.

```
CODE PATHS                                        USER FLOWS
[+] handlers/cves_sync.go (rewritten)             [+] First run, empty database
  ├── persist()                                     ├── [GAP] visit panel, no watchlist
  │   ├── [GAP] batch transaction commit            ├── [GAP] add PHP, no CVEs yet
  │   ├── [GAP] batch error → rollback + log        └── [GAP] click Sincronizar ahora
  │   ├── [GAP] cve_products replace (no dupes)
  │   └── [GAP] sync_runs ok / error row           [+] Add a label
[+] handlers/panel.go                                ├── [GAP] valid exact match
  ├── index()                                        ├── [GAP] duplicate label → field error
  │   ├── [GAP] window default 30d                   ├── [GAP] exact without vendor → field error
  │   ├── [GAP] total > 100 → "Mostrando 100 de N"   └── [GAP] success line with match count
  │   ├── [GAP] three empty branches               [+] Delete a label
  │   └── [GAP] severity filter + date range          ├── [GAP] confirm page shows CVE count
  ├── create()                                        └── [GAP] POST removes matches, keeps filters
  │   ├── [GAP] derive match_mode                   [+] CVE detail
  │   ├── [GAP] alias normalise + collision            ├── [GAP] lowercase lookup (200)
  │   └── [GAP] 303 to validated return_to             ├── [GAP] uppercase URL resolves
  ├── deleteConfirm() / delete()                       └── [GAP] zero-match variant
  └── detail() [GAP] second query per match
[+] handlers (disabled)  [GAP] / returns 404 page, /watchlist 404

COVERAGE: 0/24 paths tested (0%)  |  Code paths: 0/16 (0%)  |  User flows: 0/8 (0%)
QUALITY: none  |  GAPS: 24
```

Every path is a gap because the panel does not exist yet — that is the honest baseline, not a regression. The plan's own test bullets (`DESIGN.md:483-491`) name themes ("normalización, match modes, ranking, parseo"), not assertions, so they are not coverage.

**Value cards for the three paths that matter most:**
- Sync regression — `Value: protects=a re-sync refreshes the four legacy columns and never duplicates a CVE; fails_when=the ON CONFLICT target or SET list drifts; why_new=no test references CVESyncHandler; seam=none (uses the optional TEST_DATABASE_URL path); no_claim=real NVD payloads (fixtures only)`
- Empty-state branching — `Value: protects=each empty table names its real cause; fails_when=the three branches collapse into one sentence; why_new=no panel handler exists; seam=none; no_claim=none beyond protects`
- return_to validation — `Value: protects=POST returns 303 only to a same-origin relative path; fails_when=an absolute URL is accepted; why_new=new route; seam=none; no_claim=browser behavior (unit only)`

**Tests made obsolete:** none.

## Section 4: Performance — findings

`[INFORMATIONAL] (confidence: 8/10) DESIGN.md:324-326` — **P1: per-item CVE counts are an N+1.** The left column shows "12 CVEs" for each watchlist item; the naive implementation issues one `COUNT(*)` per item, so 20 labels cost 20 round trips before the table query runs. Remedy (mechanical, same visible output): one `GROUP BY w.id` aggregate joined into the label list, so the page runs two queries total. Disposition: accepted as mechanism; no user-visible behavior changes.
`[INFORMATIONAL] (confidence: 6/10) DESIGN.md:249-252` — **P2: the detail page runs a second query per view.** Single CVE, one extra round trip, bounded by a 10-product cap. No action.
`[INFORMATIONAL] (confidence: 7/10) DESIGN.md:217-233` — **P3: the matching query's `count(*) OVER()` plus two `array_agg`s run over the joined set before `LIMIT 100`.** With the 30-day window and the `(vendor, product)` index this is bounded, but the plan has no plan-check until D3's benchmark lands. Covered by D3.

## Failure modes

| New path | Realistic failure | Handling | Silent? |
|---|---|---|---|
| Panel sync (background) | two runs overlap on a ticker tick | 409/single-flight per R5 | no |
| Sync batch write | one bad row aborts the batch | transaction + logged error (T4) | no |
| Panel index query | DB down | curated banner + `<details>` (D11) | no |
| Panel render | template execute fails mid-write | **none specified** | **yes** — a failed `ExecuteTemplate` after headers are sent yields a half page with no message. **Critical gap.** |
| Add label | duplicate label | field error (D6) | no |
| Delete confirm | id no longer exists | 404 (state table) | no |

**Failure modes: 1 critical gap** — a template execution error after `WriteHeader` is silent. Remedy is mechanical (render to a buffer first, then write once), so it is added to T3 below rather than raised as a decision.

## Worktree parallelization strategy

Sequential implementation, no parallelization opportunity — after D1 the panel is three files in one package that share a store, a renderer and a route set, and every task except T5 touches the same two files.

## Implementation Tasks (eng review)

Synthesized from this review's findings. The design review's T1–T12 remain the feature list; these are the engineering prerequisites and hardening that came out of this pass.

- [ ] **T1 (P1, human: ~2h / CC: ~15min)** — main/config — mount the panel as one `http.Handler` and gate it once
  - Surfaced by: Section 1 — A3 (six registrations under a boolean) + design D10
  - Files: `main.go`, `handlers/panel.go`
  - Verify: `PANEL_ENABLED=false` → `/` renders the Spanish 404 page, `/watchlist` and `/cves/x` 404; `true` + non-loopback bind fails at startup
- [ ] **T2 (P1, human: ~2h / CC: ~15min)** — ci — add `.gitlab-ci.yml` with test, vet, gofmt and build, plus the documented migration command
  - Surfaced by: Scope Challenge SC1/D2
  - Files: `.gitlab-ci.yml`, `README.md`
  - Verify: pipeline green on a branch; a deliberate `gofmt` break fails it
- [ ] **T3 (P1, human: ~4h / CC: ~30min)** — templates/render — render to a buffer before writing, so a template error cannot emit a half page
  - Surfaced by: Section 1 failure modes — 1 critical gap (silent half-render)
  - Files: `handlers/panel.go`
  - Verify: a template with a bad field reference returns a 500 with the error banner, never a partial body
- [ ] **T4 (P1, human: ~3h / CC: ~20min)** — handlers/cves_sync — single-flight guard shared by scheduler, API and panel
  - Surfaced by: Section 1 — A2/R5, `TODO.md:61-70`
  - Files: `handlers/cves_sync.go`, `main.go`
  - Verify: two concurrent `Run` calls perform one ingest; the second gets 409
- [ ] **T5 (P1, human: ~4h / CC: ~25min)** — handlers/cves_sync — regression test pinning the legacy upsert and count contract
  - Surfaced by: Section 3 — 0% coverage on the rewritten write path (D5)
  - Files: `handlers/cves_sync_test.go`
  - Verify: re-syncing one CVE updates its four legacy columns, creates no duplicate; a failing batch is not counted
- [ ] **T6 (P2, human: ~2h / CC: ~15min)** — handlers/panel — replace per-item counts with one grouped aggregate
  - Surfaced by: Section 4 — P1 (N+1 on the watchlist list)
  - Files: `handlers/panel_store.go`
  - Verify: rendering 20 labels issues two queries, asserted with a counting pool wrapper
- [ ] **T7 (P2, human: ~3h / CC: ~20min)** — tests — seed script with 1.000 CVEs and 20 labels plus the matching-query benchmark
  - Surfaced by: Section 4 — P3 + Scope Challenge SC2/D3
  - Files: `testdata/seed_panel.sql`, `handlers/panel_bench_test.go`
  - Verify: `EXPLAIN (ANALYZE, BUFFERS)` shows no extra Sort; page renders under 1s at that size

## Unresolved decisions

None in this review. D1–D5 were answered; SC3 was carried by D2 and A2 by D4.

## Completion summary (eng review)

- Step 0: Scope Challenge — scope accepted as-is (structure B is an arrangement change, not a scope reduction)
- Reality rows: 7/7 applicable rows emitted, 0 unverified premises
- Architecture Review: 3 issues found (1 critical, resolved by D4; 2 accepted as mechanism/ordering)
- Code Quality Review: 1 issue found (already covered by the plan's T4 and by D5)
- Test Review: diagram produced, 24 gaps identified, 3 value cards written
- Performance Review: 3 issues found (1 mechanical N+1 fix, 1 accepted, 1 covered by D3)
- NOT in scope: written
- What already exists: written
- TODOS.md updates: 0 items proposed
- Failure modes: 1 critical gap flagged (silent half-render, fixed by T3)
- Unresolved decisions: 0 in this review
- Outside voice: codex, unavailable (CLI not installed; no Plan agent type or TaskStop in this host, so the native fallback was not dispatched)
- Parallelization: 0 lanes, 0 parallel / 7 sequential
- Lake Score: 4/5 = answers picking the highest-completeness option (D2, D3, D4, D5) / answers scored for Completeness; D1 is a kind-choice and excluded.
- Approval readiness: PASS — D1 (structure), D2 (R1), D3 (R2), D4 (R3), D5 (R4); carried: SC3 via D2, A2 via D4.

## GSTACK REVIEW REPORT

| Review | Trigger | Why | Runs | Status | Findings |
|--------|---------|-----|------|--------|----------|
| CEO Review | `/plan-ceo-review` | Scope & strategy | 0 | — | — |
| Outside Review | codex via `/plan-design-review` + `/plan-eng-review` | Independent 2nd opinion | 1 | unavailable | in-host: 30 design findings, all folded into the design passes |
| Eng Review | `/plan-eng-review` | Architecture & tests (required) | 1 | issues_open | 9 issues, 1 critical gap |
| Design Review | `/plan-design-review` | UI/UX gaps | 1 | clean | score: 1/10 → 8/10, 22 decisions |
| DX Review | `/plan-devex-review` | Developer experience gaps | 0 | — | — |

- **OUTSIDE COVERAGE:** provider `codex`, phases design and plan-review, **unavailable** — the CLI is not installed, and this host offers no `Plan` subagent type or `TaskStop`, so the bounded native fallback was not dispatched. Design coverage came from one independent in-host reviewer (30 findings); eng coverage is native only.
- **VERDICT:** DESIGN CLEARED. ENG ISSUES OPEN — 9 findings and 1 critical gap, all mapped to T1–T7; re-run `/plan-eng-review` after they land.

NO UNRESOLVED DECISIONS
