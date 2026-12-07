# AgentSoul ECHO + Huanqi Decorator Kernel (`agentsoul.echo-huanqi`)

A zero-dependency SurfCore `surfcore.kernel/1` decorator kernel pack built exclusively on Node.js 22.13+ built-in modules (`node:sqlite`, `node:path`, `node:fs`, `node:crypto`).

It wraps the default SurfCore kernel instance returned by `deps.defaultFactory(options)` without altering any existing SurfCore method signatures, getters, or return contracts, while adding hybrid retrieval, anti-degradation braking, and KV-cache prefix protection.

## Features

### 1. ECHO Hybrid Retrieval Mirror (`kernel.echo`)
- Persisted in `<stateDir>/echo-index.sqlite` (WAL mode + `synchronous=NORMAL`) or `:memory:` when `stateDir` is omitted.
- Schema:
  - `echo_docs` — normalized memory records + optional `Float32Array` embedding BLOB & precomputed L2 norm.
  - `echo_fts` — SQLite FTS5 (`unicode61`) with safe query escaping and CJK 2-gram indexing to prevent `fts5: syntax error`.
  - `echo_edges` — directed/weighted knowledge graph edges for 1-hop associative expansion.
- Hybrid fusion ranks candidates across BM25, pure-JS cosine similarity, and 1-hop graph neighbors via weighted Reciprocal Rank Fusion (RRF).
- Automatically mirrors incoming records via `subscribeMemory` / `memory.ingest` and backfills from `memory.snapshot()` on startup and `load()`.
- Enhances `memory.recall(...)` with strict visibility enforcement: only records present in `base.memory.visible(viewer)` can be returned, preventing cross-channel leakage.

**API**
- `kernel.echo.indexRecord(rec, vector?)`
- `kernel.echo.search(query, opts?)`
- `kernel.echo.addEdge(src, dst, kind?, weight?)`
- `kernel.echo.neighbors(id, limit?)`
- `kernel.echo.stats()`
- `kernel.echo.close()`

### 2. Huanqi Anti-Degradation Brake (`kernel.huanqi`)
- `ngramContainment(a, b, n = 4)` — character n-gram containment ratio in `[0, 1]`.
- `detectTrailingCycle(text, minUnit = 6, minRepeats = 3)` — catches exact trailing periodic repetition loops.
- `DeclWindow` — sliding window of recent replies for cross-turn repetition checks.
- `DegradationTracker` — tracks consecutive degradation events across states `healthy | warning | braked`.
- Wraps `respond(event, viewer, request)` to evaluate emitted `say` intents, audit warnings/brakes via `base.audit.record(...)`, and attach a non-intrusive `huanqi: { state, score, reason, cycleDetected }` summary without modifying `intents`.

**API**
- `kernel.huanqi.analyze(text)`
- `kernel.huanqi.recordTurn(text, meta?)`
- `kernel.huanqi.status()`
- `kernel.huanqi.reset()`

### 3. KV-Cache Static Prefix Guard (`kernel.promptCache`)
- Separates immutable system/persona instructions from dynamic per-turn state wrapped in `<runtime_tail>...</runtime_tail>`.
- Tracks prefix SHA-256 hash stability, hit rate, prefix switches, and dynamic timestamp contamination warnings.

**API**
- `kernel.promptCache.compose(staticPrefix, runtimeTail)`
- `kernel.promptCache.extractRuntimeTail(prompt)`
- `kernel.promptCache.hashPrefix(staticPrefix)`
- `kernel.promptCache.stats()`

### 4. Telemetry & Lifecycle
- `kernel.snapshot()` extends `base.snapshot()` with `echo`, `huanqi`, and `promptCache` stats.
- `kernel.close()` cleanly closes the SQLite connection, unsubscribes from memory events, and restores wrapped hooks.

## Usage

```js
import { createKernel } from './index.mjs';

const kernel = await createKernel(
  { stateDir: './state' },
  { defaultFactory: builtinSurfCoreCreateKernel }
);

// Use all standard SurfCore APIs unchanged, plus kernel.echo / kernel.huanqi / kernel.promptCache
const snap = kernel.snapshot();
kernel.close();
```

## License

MIT
