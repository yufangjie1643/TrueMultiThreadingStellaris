# Stage 5 ship modifier lookup reuse

**PENDING_LIVE** · Stellaris 4.6.2 (9281), Windows x64 · parent 1168877

This experiment covers the batches of modifier lookups used by S5B ship
regeneration and hull, shield and armor calculations. Follow the existing
multi-ID scan as the control. The engine's dirty propagation and modifier
recalculation still run. Establishing dependencies for those operations
would require live coverage of mutation and load paths.

## Mapping and invalidation

Each worker can retain eight mappings for arrays with 64 through 512 IDs
and up to 32 query targets. The cache takes about 18 KiB per active thread,
allocated on first use. Each lookup reads the current raw values and the
current clamp flag. Entries own copies of IDs and positions. They hold no
game object pointers. Source address reuse and reallocations therefore have
no role in validating a hit.

- Check all query IDs and the entire source ID array.
- For a changed array of the same length, compare the IDs four at a time.
  Retain the mapping if at most four slots changed and neither the old
  nor new ID of any changed slot appears in the query. Save the new ID array.
- Scan fully for query changes, capacity limits, or edits that can change a
  requested ID's first match. Preserve the first occurrence of duplicate IDs
  and zero for missing targets. Four rebuilds without a hit in a request
  bucket cause 48 full lookups before that bucket tries the cache again.
- Use the same clamp, fixed-point inputs and ship calculations. In
  shadow mode compare every reused result with the full multi-ID scan.
  On any mismatch return the scan result and disable reuse for the session.

The cache assumes the ID array stays stable throughout one lookup, the same
lifetime the existing multi-ID scan uses. The eight slots and admission
buckets bound memory. Collisions can change hit rate. A result is admitted
only by exact comparisons.

## Offline reproduction

```powershell
$scratch = Join-Path $env:TEMP ("modifier-" + [guid]::NewGuid())
& .\.github\Scripts\build_isolated_test.ps1 -Test test_s5_daily -ScratchDir $scratch -KeepScratch -ExtraDefines /utf-8
& "$scratch\test_s5_daily.exe" --bench-modifier
```

The suite has 4,096 differential iterations against an independent
first-match scan. Targeted cases cover invalidation from in-place changes,
duplicate source IDs and query targets, clamp flags, missing targets, cache
limits and recovery after throttling.

Intel Core i7-12700, Windows x64, MSVC. Affinity 0x4. Each reported value
is the median of 72 block means from three processes. A block contains
3,000 lookups of 32 targets. There is a raw value update on every call.
The layout changes in zero, about five, about twenty-five, or all calls
depending on the case. An edit replaces an ID in place while retaining
the array length. The two modes alternate block order and process identical
input streams. The timer includes input mutation, raw value loads, clamp
checks, copying or rebuilding the mapping and a result checksum. In
particular, the time for 16 edits includes the cost of those edits. The
fixture uses one query and one source per case and does not model the
in-game distribution of layouts or execute other ship calculations.

| Source IDs | Calls editing IDs | Edits per changed call | Scan (ns) | Reuse (ns) | Speedup |
|---:|---:|---:|---:|---:|---:|
| 64 | 5% | 1 | 72.58 | 42.15 | 1.72× |
| 128 | 25% | 1 | 107.00 | 67.27 | 1.59× |
| 512 | 0% | 1 | 237.15 | 96.20 | 2.47× |
| 512 | 5% | 1 | 234.07 | 78.85 | 2.97× |
| 512 | 25% | 1 | 239.95 | 102.80 | 2.33× |
| 512 | 100% | 1 | 244.62 | 181.58 | 1.35× |
| 512 | 100% | 16 | 352.63 | 405.98 | 0.87× |

Small and frequently edited layouts may lose time even with throttling.
These are lookup and harness timings. In-game hit rate and days per second
remain to be measured.

## Live gate

Use the same plugin binary and set `MTS_OPT_S5_DAILY_SHIPSTATS=1` alongside
`MTS_OPT_S5_DAILY=1` for both profiles. INI settings are overridden by
environment variables. `MTS_OPT_S5_MODIFIER_REUSE` defaults to 0.

| Profile | MTS_OPT_S5_MODIFIER_REUSE | MTS_S5_DAILY_VERIFY | MTS_PROBE_OUT |
|---|---:|---:|---|
| Verify | 1 | 1 | modifier-verify.json |
| Observe | 1 | 0 | modifier-observe.json |
| A scan | 0 | 0 | unset |
| B reuse | 1 | 0 | unset |

- [x] Implement and measure exact mapping reuse for one ship-stat hot path.
- [ ] Confirm positive `modifier_reuse_hits` and `modifier_reuse_checks`
  in `opt_modules.s5_daily`, with zero `modifier_reuse_mismatches` and
  `verify_mismatches`. A zero-hit run has no reuse coverage.
- [ ] Exercise fleet upgrades, modifiers expiring, changes to system
  ownership, joining fleets with different designs and save reloads.
- [ ] Compare seconds per game year from matched saves. Report
  `modifier_reuse_adjusted`, `modifier_reuse_builds` and
  `modifier_reuse_throttled` from separate observation runs. Use A and B
  only for timing.
- [ ] Measure node manager work in game to identify additional incremental
  opportunities. Keep population, planet and country modifier recomputation
  open in the roadmap.
