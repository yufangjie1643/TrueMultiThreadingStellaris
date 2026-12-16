# Stage 4A daily update experiment

**PENDING_LIVE** · Windows x64 · Stellaris 4.6.2 (9281) · based on main 1168877

For the optional stage 4B follow-up see [incremental access](S5_INCREMENTAL.md). Keep `MTS_OPT_S5_PASS4_DELTA=0` to isolate the layout below. It contains no S9A experiments. Pass 4
recomputes a country's system access flags. The existing implementation
already takes a system and fleet snapshot and caches six access decisions
per owner within each country. Every country still hashes the same owner
pointers and scans every system.

## Layout and scheduling

1. Acquire the existing dispatch guard before building either snapshot.
   Keep the allocation alive until the existing workers have joined.
2. With at least eight non-null countries in this dispatch, construct one
   shared owner index in snapshot order. Keep the original snapshot for
   fallback and for engine calls which need full pointers or handles.
3. Stream [12-byte records](mt/src/s5_pass4_layout.h) containing a fleet
   offset, a system index, an owner slot, a fleet count and two flag bytes.
   Access the owner by slot. Each country owns a 512-byte table of access
   masks. Its first visit to an owner computes all six bits after visibility
   evaluation. Later visits read one byte. There is no inter-day reuse.
4. Preserve system order, sparse output indices and the existing worker
   partition by country. Invalid sizes, allocation failure, or a probe chain
   beyond the original 16-probe limit select the old scan for the dispatch.

This is a hot/cold split with a shared index. It adds 12 bytes per system
of retained capacity and a 4 KiB pointer table. The 32-byte source records
remain available. Complexity is still O(countries × systems). The eight-reader
guard is provisional and the live dispatch size matters.

## Offline checks and reproduction

```powershell
$scratch = Join-Path $env:TEMP ("pass4-" + [guid]::NewGuid())
& .\.github\Scripts\build_isolated_test.ps1 -Test test_s5_daily -ScratchDir $scratch -KeepScratch -ExtraDefines /utf-8
& "$scratch\test_s5_daily.exe" --bench-pass4
& "$scratch\test_s5_daily.exe" --bench-pass4-hot
```

Tests compare output bytes and access callback order across sparse indices,
reversed snapshots, null owners and probe wrap. The benchmarks force both paths
even below the reader guard. They include index construction and sequential
country scans over an existing snapshot with 96 synthetic owner identities.
The mixed test exercises occasional handle and pointer reads. The hot test
omits the two predicates needing those fields. Both use cheap synthetic
predicates and exclude real game callbacks, snapshot extraction and workers.

i7-12700, affinity 0x4, three runs of 24 measured block means per case.
Medians in microseconds per dispatch, alternating order.

| Systems | Countries | Mixed original | Mixed indexed | Ratio | Hot-only ratio |
|---:|---:|---:|---:|---:|---:|
| 800 | 1 | 2.003 | 2.639 | 0.759x | 0.744x |
| 800 | 8 | 15.881 | 14.429 | 1.101x | 1.190x |
| 800 | 64 | 127.283 | 109.300 | 1.165x | 1.278x |
| 5000 | 1 | 24.652 | 31.512 | 0.782x | 0.634x |
| 5000 | 8 | 196.140 | 197.980 | 0.991x | 0.919x |
| 5000 | 64 | 1506.950 | 1430.650 | 1.053x | 0.962x |

The large case is sensitive to the workload. An earlier mixed run at
5,000 systems and 64 countries measured only 1.006x. Cold reads alone
cannot explain the weak results. Small dispatches can lose to construction
cost. Keep this switch off by default.

## Live test checklist

- [x] Implement an opt-in shared index and a repeatable offline comparison.
- [ ] Check dispatch sizes and how often the new path operates on real saves.
- [ ] Require nonzero verification coverage and zero mismatches.
- [ ] Compare wall time per game year and tail day times across alternating runs.
- [ ] Profile the remaining callbacks and fleet traversal before extending the layout.

Keep `MTS_OPT_S5_DAILY=1` and `MTS_OPT_S5_DAILY_SENSOR=1`. Use
`MTS_OPT_S5_PASS4_COLUMNS=0` for control and `1` for the experiment.
Run the latter with `MTS_S5_DAILY_VERIFY=1` first. Check
`pass4_indexed_batches`, `pass4_index_fallbacks`, `verify_checks` and
`verify_mismatches` in the S5 daily stats. Disable verification for timing.
Reload the same save with the same mods, view and game speed each time.
If there are no indexed batches the comparison cannot show an index benefit.
