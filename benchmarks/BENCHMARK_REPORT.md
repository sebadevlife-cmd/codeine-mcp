# Codeine MCP — benchmark report

15 December 2026 · branch `codex/cti-session-hud` (PR #2) · Windows 11 · Python 3.14.3

## 1. Executive summary

1. **Codeine works and is installable and testable on this Windows machine.**
   242 tests pass, the real MCP handshake exposes 18 tools, and every tool I
   called over stdio returned correct results with no stdout pollution.
2. **The local tool layer is fast and small.** Warm index 33 ms (p95 35 ms),
   symbol search 37 ms, surgical patch 33 ms, log pruning 8 ms. The 18 MCP
   schemas cost 2,146 tokens versus 1,887 for the 15-tool version (+259).
3. **On a small repository, Codeine does not save total tokens.** In the pilot
   (3 tasks × 3 configurations, all solved) the agent with Codeine used 1.81×
   the total input tokens of the agent without it, because it took 2.07× the
   model turns. Uncached input, however, fell 37 %: it read much less source.
   The cost lives in the turns, not in the tools.
4. **The 18-tool surface should stay.** The measured schema delta (+259 tokens,
   94 % cached) is an order of magnitude smaller than the cost of one extra
   model turn.
5. **Five real defects were found and fixed** in this session, each with a
   regression test: a leaked SQLite handle after `surgical_patch` (WinError 32
   on Windows), the indexer following symlinks out of the workspace, an
   `initialize` reply that advertised the `mcp` library version instead of
   Codeine's, an IoC scan that answered nothing (which reads as "clean") when no
   blocklist was loaded, and a benchmark/smoke harness that could not run on
   Windows at all.
6. **Config D is not implemented and should not be, on current evidence.**

## 2. Environment

| Item | Value |
|---|---|
| OS | Windows 11 Pro 10.0.26100 |
| CPU | Intel Core i5-6300U, 2 cores / 4 threads |
| RAM | 15.9 GiB |
| Disk free | 168.7 GiB |
| Python | 3.14.3 (CPython) |
| Codeine | 1.2.0 (branch `codex/cti-session-hud` + local fixes) |
| mcp / tiktoken / tree-sitter | 1.30.0 / 0.14.0 / 0.26.0 |
| Client | codex-cli 0.178.0-alpha.5 (Codex desktop bundle) |
| Repo commit at start | `061f988` |

Full record: `environment.json`. No GPU. Laptop thermal throttling applies: use
these timings to compare configurations on this machine, not as a hardware
baseline.

## 3. Layer 1 — text reduction (deterministic, no model)

`scripts/benchmark_codeine.py`, 15 repetitions per case, tiktoken `o200k_base`.

| Case | p50 ms | p95 ms | Reference tokens | Result tokens | Reduction |
|---|---:|---:|---:|---:|---:|
| `repo_map` (80 files, 1,040 symbols) | 57.9 | 63.7 | 28,880 | 1,847 | 93.6 % |
| `search_symbols` | 37.1 | 43.5 | 28,880 | 40 | 99.9 % |
| `read_symbol` | 39.8 | 57.7 | 361 | 48 | 86.7 % |
| `search_text` | 36.0 | 40.1 | 28,880 | 41 | 99.9 % |
| `surgical_patch` | 32.6 | 38.4 | 1,208 | 29 | 97.6 % |
| Log pruning (800 lines) | 8.3 | 9.1 | 7,209 | 142 | 98.0 % |

Index: cold 422 ms / 1,040 symbols; warm 32.8 ms (p95 34.8 ms).
Real library fixture: `click` 8.5.0 — 667 symbols indexed in 682 ms;
`read_symbol("Group.invoke", "core.py")` resolved the class (883 tokens);
`find_callers("invoke")` returned 14 candidates.

**These are text reductions, not agent savings.** They say a tool result is
small; they do not say a task got cheaper.

## 4. Layer 2 — tool-schema cost

| Surface | Schema tokens | Delta |
|---|---:|---:|
| 15 tools (v1.2.0) | 1,887 | — |
| 18 tools (this branch) | 2,146 | +259 (+13.7 %) |

The 3 CTI tools add 259 tokens. In the pilot those same tokens were 94 % cached,
so the marginal uncached cost per request is ~16 tokens.

## 5. HUD and outbound DLP overhead

`scripts/bench_hud_overhead.py` (body = first 12 kB of `server.py`, 2,838 tokens):

| Component | Cost |
|---|---|
| HUD trailer (`[CODEINE_HUD] Saved… \| Action… \| CTI…`) | 27 tokens per call (0.95 % of the body) |
| Session accounting (`finish`, tiktoken) | 0.6 ms per call |
| `sanitize_external_input` | 2.5 ms per 12 kB |
| `guard_outbound_context` (DLP scan) | 13.6 ms per 12 kB |

The DLP scan is the largest per-call cost in the server and is still small
compared with an MCP round trip. HUD on/off cannot be toggled at runtime; these
are its measured parts, not a flag comparison. The HUD stays a separate trailer
on the tool result, so it never enters the model's context as an extra message.

## 6. Layer 3 — agent pilot (real tasks, real tokens)

3 tasks × 3 configurations, one replicate, isolated copies, identical prompts,
identical `AGENTS.md` guidance, `codex exec --json --trust --approve-for-me`.
All nine runs solved their task.

| Config | Input | Uncached input | Cache | Output | Turns | MCP calls | Wall | Solved |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A Control | 215,332 | 37,399 | 0.83 | 1,569 | 14 | 0 | 88 s | 3/3 |
| B Legacy (15) | 438,608 | 29,149 | 0.93 | 2,167 | 33 | 18 | 155 s | 3/3 |
| C Full (18) | 389,588 | 23,419 | 0.94 | 2,318 | 29 | 18 | 151 s | 3/3 |

Per solved task: control 71.8 k input / 12.5 k uncached / 523 output; full
129.9 k / 7.8 k / 773; legacy 146.2 k / 9.7 k / 722.

Reading:

- **Uncached input: full is 37 % below control** — the agent reads far less raw
  source. This is the effect Codeine is designed for.
- **Total input: full is 1.81× control** — because turns doubled. Each turn
  re-sends the prefix; with a 94 % cache ratio most of it is cheap, but it is
  still tokens and still time.
- **Wall clock: +71 %** for full. On this 2-core laptop each turn costs 3–5 s.
- **Legacy was worse than full on every axis here**, including 2 more turns and
  14 % more input. Small sample; do not generalise beyond these three tasks.
- **Full never lost a task**, so the pilot shows no accuracy difference.

Per-task table: `comparison.csv`. Aggregates: `comparison.json`,
`agent-<config>.json`. Raw run records: `benchmarks/runs/`.

### Validity notes

- Configuration D does not exist; `agent-adaptive.json` records that, with the
  design decision.
- Two earlier pilot attempts were **discarded, not reported**: one where the
  sandbox policy rejected every command, and one where Codex's automatic review
  blocked every MCP call. Both produced plausible-looking numbers that measured
  nothing. The retained pilot is the third.
- `cached_input_tokens` is a provider figure, not a KV-cache hit rate. It is the
  closest available signal and it is labelled as a proxy.

## 7. Privacy and CTI (summary)

Full detail: `security-report.md`.

- Live reachability from this host: npm 160 ms, PyPI 116 ms, crates.io 987 ms,
  OSV 378 ms, CISA KEV 332 ms — all `ok` (`cti-providers.json`).
- Forced offline with a clean cache: `left-pad: CTI unavailable`. Unreachable
  never becomes `OK`.
- Anonymisation on a synthetic sample: 9 of 9 sensitive items masked, exact
  round trip, foreign scope stays opaque, credentials are re-masked on the way
  out of `reveal_text`.
- Prompt injection: the directive is removed and the payload is wrapped as
  external untrusted data.
- Workspace escape (`../../../../Windows/win.ini`) is rejected.

## 8. Comparison of architectures

See `architecture-recommendation.md`. Summary: keep the 18 tools; attack turns,
not schemas; prototype a compact mode only behind a startup flag; reject the
router and lazy discovery for the main path, because both cost a turn and one of
them invalidates the cached prefix.

## 9. Limitations

1. **One client, one model, one machine, one day.** The pilot is 3 tasks × 1
   replicate; it cannot support p95 claims and should not be quoted as a
   product-level result.
2. **`cost_usd` is `unavailable`.** The account runs on a ChatGPT plan, not
   per-token billing. Token counts are reported; applying prices is left to the
   reader (`methodology.md` §7).
3. **KV-cache hit rate is unavailable.** `cached_input_tokens` is a proxy.
4. **The suite is 20 tasks but only 3 were run per configuration.** Tasks 8–20
   (bug fix, refactor, tests, logs, impact, secrets, IoCs, multi-file) have
   probes and a harness but no runs yet.
5. **The Codex client injects unrelated MCP tools** (`mcp__codex_apps__*`), which
   inflate every configuration's context equally. The comparison is still valid;
   the absolute numbers are not "a minimal agent".
6. **Heuristic detectors** (PII cues, IoC patterns) have limited recall. A clean
   result is not proof of safety.

## 10. Problems found and fixed

| # | Problem | Impact | Fix | Test |
|---|---|---|---|---|
| 1 | `surgical_patch` leaked the SQLite connection | `index.db` locked on Windows, workspace undeletable, one handle per patch | `indexer.reindex()` owns and closes the connection | `test_patch_releases_index_handle` |
| 2 | Indexer followed symlinks out of the workspace | signatures of files anywhere on the machine could enter the model context | skip symlinks and junctions | `test_index_skips_links_outside_workspace` |
| 3 | `initialize` reported `mcp` 1.30.0 as the server version | clients could not identify the Codeine version | set the low-level server version | `test_initialize_advertises_codeine_version` |
| 4 | `scan_repo_iocs` returned `""` with no blocklist | empty output reads as "clean repo" | explicit partial-coverage message | `test_ioc_scan_says_when_coverage_is_partial` |
| 5 | `scripts/smoke_stdio.py` hardcoded another user's paths | the MCP integration test could not run here | real harness: handshake, 18 tools, HUD, isolation, DLP, offline CTI | run in this session (`SMOKE OK`) |

## 11. Roadmap (priority order)

1. **Run the full 20-task suite** on this repo and on a `click` copy, 1 replicate
   first, then 2 with alternating order. Needed before any savings claim.
   Estimated cost: 60 runs × ~50 s ≈ 50 min, ~9 M input tokens (mostly cached);
   see §12 for the authorisation request.
2. **Reduce turns** (the measured cost driver): one-call `symbol_context` reads,
   and a filtered `repo_map`. Success = same answers, fewer turns.
3. **Prototype `CODEINE_TOOL_MODE=compact`** on a branch, measured with this
   harness; adopt only if turns do not rise.
4. **Finish the Windows install**: the project `.venv` console script is locked
   by a running Antigravity MCP session (PID 19256). The global install
   (`~/.local/bin/codeine-mcp.exe`, v1.2.0) is current and is what Codex uses;
   the venv copy still reports 1.1.0 metadata and lacks `codeine-setup`.
5. **Merge PR #2** once the last two macOS CI jobs pass and the 20-task suite is
   done.
6. **Break the per-turn DLP cost** (13.6 ms/12 kB) only if profiling shows it
   matters in interactive use.

## 12. Authorisation request

The pilot consumed ~1.0 k runs-seconds and ~1.04 M input tokens (96 % cached),
9 runs total. The full suite (20 tasks × 3 configs × 2 replicates = 120 runs)
would be ~13× that, roughly 100–120 minutes of wall time on this laptop and
~13 M input tokens. Config D is excluded (not implemented). Nothing is launched
until the owner approves it.
