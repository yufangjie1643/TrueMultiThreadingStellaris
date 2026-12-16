# Parallel simulation roadmap

Target the Stellaris 4.6.2 (9281) S9A scoring path first. Keep the synchronous
engine API and the existing path available until live verification is complete.

- [x] 1. Batch compatible ships on an immutable candidate slice. Reuse identical
  score rows, reject unsafe inputs and compare against independent per-ship calls.
- [x] 2. Assign exact counter RNG ranges in original order. Test ties, invalid
  candidates, counter wrap, history and logging fallbacks.
- [x] 3. Run the scoring pipeline through a reusable dependency scheduler. Test
  ordering, concurrency, error handling and repeatability. Measure the integrated path.
- [ ] 4. Measure daily-update hot loops and design a shared columnar snapshot.
- [ ] 5. Track modifier invalidations and test incremental recomputation.
- [ ] 6. Compare CPU and GPU kernels including transfers and synchronization.
- [ ] 7. Verify live parity, request sequences and actual game days per second
  on representative saves before enabling optimizations by default.

## Independent experiments pending live tests

- [x] Stage 4 prototype on [codex/s5-data-layout](https://github.com/yufangjie1643/TrueMultiThreadingStellaris/blob/codex/s5-data-layout/DAILY_LAYOUT.md).
  The S5 Pass 4 scan and index have offline timings. Live profiling remains open.
- [x] Optional [candidate-slot RNG](SLOT_RNG.md) for synchronous S9A picks.
  This changes simulation results. Use preview before any single-player trial.
- [ ] Measure both against their own controls. Keep changed-RNG results out of
  strict parity claims and review each experiment separately before merging.

## Offline implementation

[TaskGraph](mt/src/task_graph.h) accepts up to 64 nodes in dependency order.
A worker publishes its successors as soon as the last input is ready. The pool
is supplied by the caller. Graph callbacks cannot recursively dispatch into the
same pool. The S9A integration uses the existing worker pool and no new threads.

[S9aBatch](mt/src/s9a_batch.h) accepts up to 64 requests and 16,384 candidates
from an immutable slice. Every rebuild invalidates the cached rows, including
rebuilds at the same address. Distinct attackers share a row only when no
self-exclusion can change its scores and the other base inputs agree.

1. Build missing rows and count valid candidates per stripe.
2. Assign disjoint counter ranges in original ship and candidate order using
   unsigned 32-bit prefix sums. A reused row still consumes its own draws.
3. Reduce in parallel with fixed-point arithmetic. Resolve ties by original
   index, then update the engine counter and mirror on the owner thread.

The engine consumes each result immediately. The opt-in integration therefore
uses one synchronous request at a time, with row reuse across ships and parallel
reduction within a ship. The multi-request API is exercised offline. A real
multi-request caller requires a proven boundary with no intervening state
changes or RNG calls. Keep history-dependent selections, logging, non-indexed
RNG, extreme values and out-of-phase requests on the existing path.

## Reproduction

Run the isolated test on Windows with MSVC. Use a fresh output directory.

```powershell
$scratch = Join-Path $env:TEMP ("s9a-" + [guid]::NewGuid())
& .\.github\Scripts\build_isolated_test.ps1 -Test test_s9a_phase4_fleet -ScratchDir $scratch -KeepScratch -ExtraDefines /utf-8
& "$scratch\test_s9a_phase4_fleet.exe" --bench-batch 4
```

The benchmark compares the previous per-ship scheduling model with the
synchronous graph path and the full-batch API. Each starts with the same dense
input. The graph variants pay slice setup once per sequence. Timing includes
score construction and indexed selection, excludes engine callbacks and
rendering, and rotates the execution order. The test checks handles, winning
scores and ending counters. Launch without arguments for the full parity suite.

## Live gate for stage 7

The experimental switch `MTS_OPT_S9A_BATCH` defaults to 0. For a controlled
4.6.2 comparison, enable S9 combat and set the switch to 1. Use the environment
variable `MTS_S9_COMBAT_VERIFY=all` for correctness runs, then disable verification
for timing. Collect `batch_picks`, `batch_row_hits` and `verify_mismatches`.
Require zero mismatches. Time the same saves, camera and random seed with both
settings. Report wall seconds per game year separately from microbenchmarks.

## Offline measurements

The isolated Windows x64 build passed all 35 suites. The S9A suite passed
85 checks, including 160 batch comparisons and 512 graph replays. The first
synthetic 36-fleet pass had 407 eligible picks, 275 reused rows and zero
mismatches across 1,759 shadow checks. The DLL passed the offline PE audit.
No supported game executable was available for a live check.

Intel Core i7-12700, process mask 0x5555, 1,024 candidates, 64 requests.
Times are microseconds per sequence, medians of 63 block means across three
runs. Classes count the distinct base-scoring inputs in this synthetic fixture.

| Threads | Classes | Prior model | Synchronous | Full batch | Synchronous speedup | Full batch speedup |
|---|---|---|---|---|---|---|
| 4 | 4 | 449.03 | 144.93 | 84.30 | 3.10x | 5.33x |
| 4 | 64 | 457.53 | 326.27 | 201.93 | 1.40x | 2.27x |
| 8 | 4 | 371.03 | 131.23 | 45.87 | 2.83x | 8.09x |
| 8 | 64 | 425.90 | 257.27 | 117.63 | 1.66x | 3.62x |

Single requests with 512 candidates were close to parity, including a slight
slowdown at eight threads (3.64 to 3.69 microseconds). These timings exclude
the rest of the game. Full-batch results require all requests up front.
