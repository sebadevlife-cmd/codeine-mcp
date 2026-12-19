# 🧬 Codeine — Universal MCP Server for LLM Context Offloading + Reversible Anonymization

[![CI](https://github.com/sebadevlife-cmd/codeine-mcp/actions/workflows/ci.yml/badge.svg)](../../actions)
[![Tests](https://img.shields.io/badge/tests-197%2F197-brightgreen)]()
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)]()
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-green)]()
[![License](https://img.shields.io/badge/license-MIT-blue)]()

**Codeine** (`codeine-mcp`) lets any LLM — local via Ollama or in the cloud
(Claude, GPT) — explore, understand and edit codebases, inspect databases and
analyze APIs with much smaller tool results: each call returns 86–99 % less
text than the raw file, log or search it replaces. It replaces "read the whole
file" workflows with AST-aware surgical operations.

Since v1.1 it also carries a **reversible anonymization layer**: personal data,
credentials, tokens and company names can be swapped for opaque tokens before
they reach a model, a log or a ticket, and restored exactly afterwards.

## What's new

- **Dependency CTI, IoC scan and a session HUD.** Three new MCP tools
  (`check_package_cti`, `scan_repo_iocs`, `sanitize_external_input`) grow the
  surface from 15 to 18. Lookups use a 24 h local cache, and an unreachable
  provider is reported as `unavailable`, never as "safe". A per-session HUD
  trailer reports tokens saved, the action and the CTI state without adding a
  message to the model context. These changes are in review in
  [PR #2](https://github.com/sebadevlife-cmd/codeine-mcp/pull/2).
- **Security and correctness fixes (same PR).** A patch no longer leaks the
  SQLite handle, so a workspace stays deletable on Windows (`WinError 32`); the
  indexer no longer follows symlinks or junctions out of the workspace;
  `initialize` reports the Codeine version instead of the `mcp` library one;
  and an IoC scan without a blocklist says that coverage is partial instead of
  returning nothing. Each fix has a regression test (242 tests on Windows 11 /
  Python 3.14).
- **Measured, not promised.** The full method, machine record, raw runs and
  limitations are published in the
  [benchmark report](https://github.com/sebadevlife-cmd/codeine-mcp/blob/codex/cti-session-hud/benchmarks/BENCHMARK_REPORT.md).
  Headline on a small repository: uncached input down 37 %, but total input up
  1.81× because the agent took 2× the turns. Tool results get smaller; a whole
  task does not automatically get cheaper. Read the report before quoting a
  saving.
- **Connectivity and CI.** All five CTI providers (npm, PyPI, crates.io, OSV,
  CISA KEV) answer from Windows, and the 12-job matrix (Ubuntu, Windows, macOS ×
  Python 3.11–3.14) passes on the branch.

**Status:** `main` is v1.2.0 with 15 tools. The 18-tool version with CTI, the
HUD and the fixes above is in PR #2 and lands on `main` after review.

## How it saves tokens

| Instead of… | Codeine gives you |
|---|---|
| `ls` + opening files to get your bearings | `repo_map` → ranked files + top-level symbols within a token budget |
| `Read` a 600-line file | `get_file_skeleton` → signatures + `[body: lines X-Y]` markers |
| Grepping around blindly | `search_symbols` → BM25 over name/signature/docstring; `search_text` → grouped, capped grep for strings/config |
| Reading whole files to find one function | `read_symbol` → only `L10-L45`, line-numbered, several per call |
| 3–5 calls to read a function, its helpers and its callers | `symbol_context` → source + callee signatures + callers with the exact call lines, in one call |
| Refactoring on faith | `impact_graph` → callees + confidence-tagged callers in ≤20 lines |
| `Edit` + pray | `surgical_patch` → replace / insert / delete a symbol, Tree-sitter-validated **before** writing, stale-edit guard, optional post-check |
| Pasting raw build logs | `run_pruned_command` → ANSI and third-party frames stripped, repeats folded, errors + context kept |
| Dumping huge API JSONs | `inspect_external_schema` → distilled schemas from `.env`-detected services |
| Guessing whether it helps | `codeine_stats` → tokens returned vs. what the plain workflow would have read, per tool |

## Reversible anonymization (v1.1)

Sensitive data rarely needs to travel in clear. `anonymize_text` replaces
every sensitive value with an **opaque, self-contained token**; `reveal_text`
restores the exact original text. Nothing is lost and nothing is stored: the
tokens carry their own ciphertext, so the same key restores them in any
process, on any machine, after any restart.

```text
Input    Contacto: María José de la Torre, maria.torre@acme.es, OPENAI_API_KEY=sk-proj-…
Anonym.  Contacto: [PERSON_8ae2f7677a6c.dTb7… .sSR1…], [EMAIL_0f3c9d21b7e4.QkxV… .xli7…], OPENAI_API_KEY=[OPENAI_KEY_ee04f3d93504.sA0N… .eSYw…]
Reveal   Contacto: María José de la Torre, maria.torre@acme.es, OPENAI_API_KEY=sk-proj-…   ← byte-for-byte identical
```

| Property | How |
|---|---|
| Reversible | Each token is `[TYPE_id.ciphertext.tag]`: the value is encrypted with a keystream derived (HKDF) from a local key and authenticated with an HMAC tag; `reveal_text` verifies the tag before decrypting |
| Deterministic | The same value in the same `scope` always yields the same token, so a person or company keeps one stable pseudonym across runs and documents |
| Scope-bound | Tokens minted under `scope="tenant-a"` are left untouched when revealed under another scope (tampered or foreign tokens never raise, they just stay as they are) |
| Vault-less | No database, no mapping table — only the key. Two processes with the same key reveal each other's tokens |
| Idempotent | Anonymizing already-anonymized text changes nothing; tokens are never nested |
| Self-contained | Standard library only (`hmac`, `hashlib`): no new dependency, no compilation, same offline story as the rest of Codeine |

**Key** — resolved in this order: `CODEINE_ANON_KEY` (hex, base64url or a
passphrase) → an explicit `CODEINE_ANON_KEY_FILE` → the operating system
credential store (Windows Credential Manager, macOS Keychain or Linux
Secret Service via `secret-tool`), entry `codeine-anon/master` (override with
`CODEINE_ANON_KEYRING_TARGET`). The first run generates 32 random bytes and
saves them in the store; it never creates `~/.codeine/anon.key`. A leftover
`~/.codeine/anon.key` is read only to migrate its key into an empty store, and
is deleted; if the store already has a key, the stale file is discarded. `key_fingerprint` in every
response tells you which key is in play, so you can confirm two machines share
one. Lose the key and the tokens stay opaque — by design.

**What it detects** (validated, to keep ordinary text and code untouched):

| Group | Types |
|---|---|
| Credentials | `OPENAI_KEY`, `ANTHROPIC_KEY`, `GITHUB_TOKEN`, `GITLAB_TOKEN`, `SLACK_TOKEN`, `GOOGLE_KEY`, `AWS_KEY`, `STRIPE_KEY`, `SENDGRID_KEY`, `TELEGRAM_BOT`, `SLACK_WEBHOOK`, `ZAPIER_WEBHOOK`, `JWT`, `BEARER`, `PRIVATE_KEY`, `URL_CRED`, `SECRET` (`password = …`, `"token": "…"`, YAML, JSON, `.env`) |
| Personal data | `EMAIL`, `PHONE`, `ES_DNI`, `ES_NIE`, `ES_CIF` (checksum-validated), `IBAN` (mod-97 validated), `CARD` (Luhn validated), `IPV4` (public only), `PERSON`, `ADDRESS` (cue-based) |
| Companies | `COMPANY` (legal suffix such as `S.L.`, `GmbH`, `Inc.` or cues like `Empresa:`, `Cliente:`) plus any names you pass in `extra_terms` (tokenized as `TERM`) |

Cue-based detectors (`PERSON`, `ADDRESS`, cue form of `COMPANY`) are
heuristics: they need an explicit cue (`Nombre:`, `Dirección:`, `Sr.`) to fire
and favor precision over recall. Pass `types=[…]` to narrow detection and
`extra_terms=[…]` for names only you know are sensitive.

The same engine is available without an MCP client:

```bash
echo 'Contacto: Juan Pérez, juan@acme.es' | codeine-anonymize anonymize --scope tickets
echo '[PERSON_…]' | codeine-anonymize reveal --scope tickets
echo 'postgres://user:pass@host/db' | codeine-anonymize detect
```

## Cross-platform (Windows / macOS / Linux) — zero local compilation

Codeine installs out-of-the-box on all three OSes with **no compilers
needed** (no gcc, no MSVC):

| Guarantee | How |
|---|---|
| No string-built paths | 100 % `pathlib.Path` in `indexer.py` / `parser.py` / `server.py` / `connectors.py` — backslashes on Windows, slashes on macOS/Linux handled natively |
| No local compilation | `tree-sitter` and `tree-sitter-language-pack` ship **prebuilt binary wheels** for Windows x64, macOS (Apple Silicon + Intel) and Linux (x86_64 + aarch64) on PyPI; the C parsers load directly from the wheel |
| No encoding surprises | Every file read/write forces `encoding="utf-8"` (with `errors="replace"` on reads) — safe on Windows machines whose default codec is cp1252 |
| Index isolation | `<workspace_root>/.codeine/` is created on demand, contains only `index.db` + a self-ignoring `.gitignore` (`*`); paths inside the DB are stored POSIX-style so the index is portable across OSes |
| Workspace containment | Tool paths that try to escape the workspace root (`../`, absolute paths outside) are rejected before any disk access |

A compiler is only ever required on exotic platforms/interpreters where pip
cannot find a prebuilt wheel — the three OSes above always have them.

## Environment variables

| Variable | Default | Effect |
|---|---|---|
| `CODEINE_ANON_KEY` | unset | Master key (hex, base64url or passphrase). Wins over every store. |
| `CODEINE_ANON_KEY_FILE` | unset | Explicit key file; created with mode `0600` if missing. Use it in containers with no credential store. |
| `CODEINE_ANON_KEYRING_TARGET` | `codeine-anon/master` | Entry name in the operating system credential store. |
| `CODEINE_ANON_ALLOW_REVEAL` | off | Set `1` to expose `reveal_text` to MCP clients and let its function reveal. Off by default: the model cannot restore originals. Use the local CLI `codeine-anonymize reveal` instead. |
| `CODEINE_WORKSPACE_ROOTS` | server working directory | Directories the tools may touch, separated by the OS path separator (`;` on Windows, `:` on POSIX). Any `workspace_root` outside these roots is rejected with `[ERROR] ... outside allowed roots`. Set it to the project folders you trust. |

## Install

```bash
pip install -e ~/codeine-mcp        # or: pip install codeine-mcp
```

Requirements: Python 3.11+, `mcp` (v1.x, FastMCP), `tree-sitter`,
`tree-sitter-language-pack`. Optional: `pip install 'codeine-mcp[postgres]'`
for Supabase/PostgreSQL inspection.

## Connect to Claude Code

```bash
claude mcp add codeine -- codeine-mcp
```

## Connect to Hermes Agent (`~/.hermes/config.yaml`)

```yaml
mcp_servers:
  codeine:
    command: codeine-mcp
    args: []
```

## Connect to any MCP client (stdio)

The server speaks standard MCP over stdio:

```json
{ "command": "codeine-mcp", "args": [] }
```

## Connect to opencode

Add it once globally (every project), in `~/.config/opencode/opencode.jsonc`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "codeine": { "type": "local", "command": ["codeine-mcp"] }
    }
  }
}
```

Tools appear as `codeine_get_file_skeleton`, `codeine_anonymize_text`,
`codeine_reveal_text`, `codeine_detect_sensitive`, … Check with
`opencode mcp list`. The server ships its anonymization rule in its MCP
instructions, so the agent is told when to use it.

## Golden rule (put in CLAUDE.md or your agent's system prompt)

> **STRICT CONTEXT RULE:** Never Read/cat whole code files. Orient with
> codeine's `repo_map`, locate with `search_symbols` / `search_text`, read
> with `symbol_context` / `read_symbol` / `read_lines`, edit with
> `surgical_patch`, and run tests/builds with `run_pruned_command`.

> **REVERSIBLE ANONYMIZATION RULE:** Before sending, logging or pasting
> sensitive data (personal data, credentials, tokens, companies) into an LLM,
> log, ticket, issue or commit, pass it through `anonymize_text`. Use
> `reveal_text` only at the final trusted destination. Never write secrets
> in clear.

Variant in Spanish, for Spanish-prompted agents:

> **REGLA DE CONTEXTO ESTRICTA:** Está prohibido usar Read o cat sobre
> archivos completos de código. Oriéntate con `repo_map` de codeine, localiza
> con `search_symbols` / `search_text`, lee con `symbol_context` /
> `read_symbol` / `read_lines`, edita con `surgical_patch` y ejecuta tests o
> builds con `run_pruned_command`.

> **REGLA DE ANONIMIZACIÓN REVERSIBLE:** Antes de enviar, registrar o pegar
> datos sensibles (personales, credenciales, tokens, empresas) a un LLM, log,
> ticket, issue o commit, pásalos por `anonymize_text`. Usa `reveal_text`
> solo en el destino final de confianza. Nunca escribas secretos en claro.

## The 15 tools

| Tool | What it does |
|---|---|
| `repo_map(workspace_root, budget_tokens=1500, path_prefix?)` | Files + top-level symbols with line numbers, ranked by call sites (`·N`), cut to a token budget. Classes list their members inline |
| `get_file_skeleton(file_path, workspace_root)` | Structural skeleton: imports/globals/signatures kept, bodies collapsed to `# ... [body: lines X-Y]` |
| `search_symbols(query, limit, workspace_root)` | BM25 (FTS5, porter) over symbols → `[file:L10-L45] (kind) signature — doc` |
| `search_text(pattern, workspace_root, glob?, regex?, ignore_case?, max_hits=40)` | Grep for strings, config keys, messages in **any** text file; hits grouped by file (8 per file), ignored dirs skipped |
| `read_symbol(symbol_name, file_path?, workspace_root)` | Only the symbol's `start_line..end_line`, `L<n>:` prefixed, with a `#hash` for stale-edit checks. Several at once: `"a, B.c, d"` |
| `read_lines(file_path, start, end, workspace_root)` | A line range of any text file (max 300 lines) |
| `symbol_context(symbol_name, file_path?, workspace_root, max_lines=120)` | Source + signatures of what it calls + callers with their exact call lines — one call instead of 3–5 |
| `impact_graph(symbol_name, workspace_root, file_path?)` | Defined-at / callees / callers in ≤20 lines; callers tagged `[likely]` / `[maybe]` when only a name match supports them |
| `surgical_patch(file_path, symbol_name, new_code, workspace_root, position="replace", expected_hash?, check_command?)` | Replace a symbol, insert before/after it (above its decorators), delete it (empty `new_code`) or append to the file (`symbol_name=""`, `position="after"`). **Validates syntax first, refuses to write on error**; `expected_hash` rejects edits to code that changed since it was read; `check_command` (lint/typecheck/tests) runs after writing and its pruned output is appended |
| `run_pruned_command(command, workspace_root, timeout, tail=15)` | Shell with cleaning + pruning (below) |
| `inspect_external_schema(service, target, workspace_root)` | `.env`-aware distilled schemas (below) |
| `codeine_stats()` | Session savings per tool: tokens returned vs. the plain-workflow baseline |
| `anonymize_text(text, scope?, types?, extra_terms?)` | Reversibly replaces sensitive data with opaque tokens → JSON `{text, count, entities[{type, token, start, end}], key_fingerprint}` |
| `reveal_text(text, scope?)` | Restores the originals behind every token that verifies → JSON `{text, revealed, unrevealed, key_fingerprint}` |
| `detect_sensitive(text, types?, extra_terms?)` | Lists what is sensitive without exposing the values → JSON `{count, entities[{type, token, start, end}]}` |

### Log cleaning and pruning (`run_pruned_command`)

1. **Clean**: ANSI colour/cursor codes removed; carriage-return progress bars
   keep their final state; stack frames inside `node_modules`,
   `site-packages`, `node:internal`, `<frozen …>`, the Rust/Go runtimes … fold
   into `[... N external frame(s) hidden ...]`; identical consecutive lines
   fold into `line  [x N]`; lines over 400 chars are cut.
2. **Prune**: success → summary lines found earlier (`N passed`, `Tests:`,
   `test result:`, `Done in` …) + the last `tail` lines; failure → first 10
   lines + every error line with one line of context (Python, pytest, jest,
   tsc, eslint, rustc, go, gcc/mypy patterns) + last 25 lines.
3. The header reports `N raw lines -> M shown`.

### Measuring savings

`codeine_stats` keeps per-session counters (always on, in memory, sizes
only). The baseline is what the plain workflow would have pulled into
context: the whole file for `get_file_skeleton` / `read_symbol` /
`symbol_context`, plain `grep -rn` output for `search_text`, the raw
transcript for `run_pruned_command`. Tools with no honest baseline
(`repo_map`, `read_lines`, `impact_graph`) count as zero savings. Set
`CODEINE_ACTIVITY_LOG=1` to also append one metadata line per call to
`~/.codeine/activity.log` (argument values are never written).

### Supported languages

Python · TypeScript · TSX · JavaScript/JSX · PHP · Rust · Go · HTML · CSS

### External inspectors (auto-detected from workspace `.env`)

| Service | `.env` keys | Output |
|---|---|---|
| Supabase / Postgres | `DATABASE_URL` or `SUPABASE_URL` | `table(col:type, col2 [PK], col3 [FK->other.col])` |
| Odoo | `ODOO_URL, ODOO_DB, ODOO_USER, ODOO_PASS` | `model -> field (type), …` via xmlrpc |
| WordPress / ACF | `WP_URL, WP_USER, WP_APP_PASSWORD` | CPTs + ACF field groups, no HTML junk |
| Typeform | `TYPEFORM_TOKEN` | hidden vars + field ids/choices |
| n8n | pass exported JSON path in `target` | logical node sequence + connections (no X/Y coordinates) |

Adapters stay disabled (and out of the prompt) until their keys exist in
`.env`. Call with `service=""` to list what's active.

## Architecture

```
codeine-mcp (stdio)
 ├─ parser.py     tree-sitter AST: symbols, signatures, calls, imports,
 │                skeletons, syntax validation (ERROR/MISSING descent)
 ├─ indexer.py    <root>/.codeine/index.db — SQLite + FTS5 (porter unicode61)
 │                + imports table; incremental: mtime + sha256, only
 │                re-parses changed files; callers with confidence levels
 ├─ runner.py     subprocess + log cleaning (ANSI, frames, repeats) + pruning
 ├─ connectors.py .env parsing + distilled external inspectors
 ├─ server.py     FastMCP tool surface (12 context-offloading tools, compact text
 │                responses, terse descriptions, per-session token accounting)
 ├─ anonymize.py  reversible tokens + checksum-validated detectors (stdlib HMAC/HKDF only)
 ├─ anonymize_mcp.py  anonymize_text / reveal_text / detect_sensitive + the usage rule
 ├─ anonymize_cli.py  `codeine-anonymize` (stdin → one JSON object on stdout)
 └─ app.py        `codeine-mcp` entry point: server.py + anonymization layer (15 tools)
```

The index self-hides: `.codeine/.gitignore` (containing `*`) is created
automatically. Garbage dirs (`.git node_modules venv .venv __pycache__ dist
build vendor .next …`) are skipped.

## Development

```bash
git clone <repo> && cd codeine-mcp
pip install -e '.[dev,postgres]'
python scripts/warm_parsers.py   # once, with network: fills the grammar cache
CODEINE_OFFLINE=1 pytest         # then the suite runs with no network at all
pytest            # 183 tests: skeletons, BM25, impact, patch rejection,
                   # pruning, connectors, cross-OS guarantees, reversible
                   # anonymization (round trip, scopes, detectors, CLI) — all offline
                   # 242 tests on the codex/cti-session-hud branch
```

CI runs the full suite on an **ubuntu / macos / windows × Python 3.11/3.12/3.13
matrix**, plus a live stdio handshake against the server — proving the
zero-compilation, cross-platform claim on every push.

## License

MIT
