# Architecture recommendation: tool surface

Date: 15 December 2026 · based on measured data, not intuition.

## 1. Where the tokens actually go

Pilot: 3 tasks × 3 configurations, one replicate, one model, this machine
(details and raw records: `benchmarks/runs/`, `comparison.json`).

| Config | Input tokens | Uncached input | Cache ratio | Output | Model turns | MCP calls | Wall |
|---|---:|---:|---:|---:|---:|---:|---:|
| A Control | 215,332 | 37,399 | 0.83 | 1,569 | 14 | 0 | 88 s |
| C Full (18) | 389,588 | **23,419** | 0.94 | 2,318 | 29 | 18 | 151 s |
| B Legacy (15) | 438,608 | 29,149 | 0.93 | 2,167 | 33 | 18 | 155 s |

Per solved task: control 71.8 k input (12.5 k uncached); full 129.9 k (7.8 k
uncached); legacy 146.2 k (9.7 k uncached). All nine runs solved their task.

Two facts decide every architecture question below:

1. **The schema is not the cost.** 18 schemas cost 2,146 tokens versus 1,887 for
   15 (+259). With a cache ratio of 0.93–0.94, the marginal uncached cost of
   that difference is roughly 16–26 tokens per request.
2. **Turns are the cost.** Codeine doubled the turn count (14 → 29). Each turn
   re-sends the whole prefix. That is why total input grew 1.81× while uncached
   input *fell* 37 %: the agent reads much less raw source, but it talks to the
   model twice as many times. Average input per turn: control 15,381, full
   13,434 — Codeine makes each turn slightly cheaper, not the task.

## 2. The five options

| # | Option | Schema cost | Extra model calls | Latency | Selection accuracy | MCP compatibility | KV-cache effect | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | Full (18 visible) | 2,146 tok, 94 % cached | none | none | model sees exact signatures | works everywhere | stable prefix, best case | **keep as default** |
| 2 | Compact (8 grouped) | ~600–900 tok (estimate) | none if documented | none | worse: grouped args are untyped | fine | stable prefix | measure before adopting |
| 3 | Deterministic router | ~300 tok + one `op` enum | **+1 turn** (~13 k input, +150–400 output, +2–6 s) | worse | best in theory, brittle on unseen requests | fine | +1 turn costs more than the 259 tok saved | **reject for the main path** |
| 4 | Hybrid (frequent direct + dispatcher) | ~1,800 tok | +1 turn for rare ops only | small | good | fine | prefix stable if membership is fixed at startup | acceptable fallback |
| 5 | Lazy discovery | ~300 tok until discovery | +1 turn per capability | worst | model may not know a tool exists | clients treat a changing tool list differently | **prefix changes → cached ratio 0.94 collapses** | **reject** without cache-aware clients |

Numbers for "one more turn" come from the pilot: 29 turns produced 389,588 input
tokens and 2,318 output tokens; the marginal cost of a turn is on the order of
10–15 k input tokens (mostly cached) plus 80–150 output tokens plus a round
trip. Three hidden special-case tools save 259 tokens. A router that costs one
turn to save 259 tokens loses by an order of magnitude.

Lazy discovery is worse than neutral: tools sit at the start of the request, so
any change to the tool list invalidates the cached prefix. The pilot measured a
0.94 cache ratio — the mechanism that makes 18 tools affordable. Trading it away
to hide tools is the exact inversion of Codeine's purpose.

## 3. Recommendation

1. **Keep the 18-tool surface as the default.** Evidence above: the cost is in
   turns, and no option here reduces turns for the common case.
2. **Attack turns, not schemas.** The measured opportunity is that Codeine made
   the agent take 2× the turns. Two cheap, deterministic directions:
   - make `symbol_context` the default read (one call instead of search + read);
   - let `repo_map` accept a symbol or path filter so orientation and location
     merge into one call.
   Both are local, deterministic changes with no extra model call.
3. **Prototype Compact behind `CODEINE_TOOL_MODE=compact`, fixed at process
   start** (never per turn), on a separate branch. Success criterion: same
   success rate with **fewer or equal turns**; if turns rise, drop it.
4. **Do not build the router or lazy discovery** for the main path. If a
   router is ever needed for a small-context client, expose it as a
   *replacement* of the surface, not an addition, and measure with this harness.
5. **Report uncached tokens and turns**, not "tokens saved". A 90 % smaller tool
   result coexists with 1.8× total input tokens on a small repo; presenting only
   the first number would be a false claim.

## 4. Where Codeine should win (next experiment)

The pilot used a small repository with an agent that can read the whole thing
cheaply (control: ~5–7 k uncached tokens per task). The advantage of Codeine
appears when the naive path is expensive: very large files, 700-line build logs
(T14), multi-file impact analysis (T15), and contexts with a hard window. The
full 20-task suite over the Codeine repo **and** a copy of `click` is the next
step; that is where "uncached tokens per solved task" should separate the
configurations.
