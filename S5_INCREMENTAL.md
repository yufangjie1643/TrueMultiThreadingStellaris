# Stage 4B incremental system access

**PENDING_LIVE** · Windows x64 · Stellaris 4.6.2 (9281) · parent e48167b

Compare this [Pass 4 experiment](mt/src/s5_pass4_delta.h) against the
[stage 4A indexed scan](DAILY_LAYOUT.md) with the same binary. It is default
off and does not include the S9A RNG experiment. No new engine hooks.

## What can be reused

The dispatch owner builds an ordered plan from the current snapshot. A
bitset records live slots, systems with fleets, the first occurrence of
each owner and changes to the owner slot or starbase flag. Each country
has a private memo associated with its dispatch index, identity and handle.
Only the immediately preceding prepared epoch can supply the memo. A cold
reader or changed index set refreshes every live slot. No stored object
address is dereferenced across dispatches.

- Recheck all six access decisions per owner at the usual first visit.
  If the resulting mask changes, update the high byte of later members
  using the owner's linked list. Writes to the engine array remain ordered.
- Classify visibility in 16-byte SSE2 groups, treating missing bytes as zero.
  Always revisit rows which can query external visibility, hostility,
  intel or fleets. Revisit rows affected by changes to the hidden flag.
- Revisit current and previous dynamic rows, including blocked and restricted
  systems, so a removed fleet or restriction cannot leave stale flags.
  Copy the intervening ranges before the next callback. Holes stay zero.
- Every call still pays for output initialization, visibility classification,
  owner callbacks and copying. The real game's visibility buffer must be
  stable through one country scan. The mock tests cannot establish that.

The plan supports strictly increasing system indices with holes, a maximum
dimension of 16,384 and the first 256 country positions in the dispatch.
Capacity is bounded at about 9.3 MiB including the shared plan. Memo rows
are allocated on first use. Reordered or duplicate indices, capacity limits,
or allocation failure take the previous path. Stage 4A requires at least
eight non-null countries. If fleets and opaque visibility together affect
more than one quarter of systems for a country, keep the indexed scan.
If every country rejects a plan, skip the following seven indexed dispatches
before probing again. A shadow mismatch on the experimental path leaves
the original result in place and disables new delta work for this session.

## Offline reproduction

```powershell
$scratch = Join-Path $env:TEMP ("pass4-delta-" + [guid]::NewGuid())
& .\.github\Scripts\build_isolated_test.ps1 -Test test_s5_daily -ScratchDir $scratch -KeepScratch -ExtraDefines /utf-8
& "$scratch\test_s5_daily.exe" --bench-delta
```

The synthetic visitor checks output bytes, callback order and a hash of the
output visible at each callback. 3,816 differential comparisons included
2,872 warm scans, 656 cold scans and 288 fallbacks. Separate tests rotate
64 reader positions across eight threads for 12 dispatches, exercise all
visibility tail lengths and check recovery from a rejected plan.

The benchmark rotates fleet and low-visibility sets, changes blocked and
restricted IDs and one starbase flag every dispatch, and updates one owner
mask every six dispatches. Both modes see the same synthetic inputs, clear
the output, rebuild the stage 4A columns and visit countries sequentially.
The experiment pays for the plan and fallback. Each dispatch compares full
output arrays. The opaque percentage is a target fraction assigned fleet
or low-visibility work in the fixture. It is **not** a measured in-game
change rate. Readers share the synthetic visibility pattern. The harness
excludes snapshot extraction, actual game callbacks, parallel dispatch,
verification and rendering.

Intel Core i7-12700, process affinity 0x4. Microseconds per dispatch, medians
of 72 block means per case across three runs after warmup, alternating order.

| Systems | Countries | Opaque | Indexed | Incremental | Ratio |
|---:|---:|---:|---:|---:|---:|
| 800 | 64 | 5% | 146.312 | 54.737 | 2.673x |
| 800 | 64 | 20% | 159.625 | 86.700 | 1.841x |
| 800 | 64 | 75% | 162.100 | 162.500 | 0.998x |
| 5000 | 8 | 75% | 139.258 | 141.150 | 0.987x |
| 5000 | 64 | 5% | 902.525 | 318.775 | 2.831x |
| 5000 | 64 | 20% | 1017.925 | 556.875 | 1.828x |
| 5000 | 64 | 75% | 1045.575 | 1048.600 | 0.997x |

## Live checklist

Keep `MTS_OPT_S5_DAILY=1`, `MTS_OPT_S5_DAILY_SENSOR=1` and
`MTS_OPT_S5_PASS4_COLUMNS=1` throughout. Environment overrides the INI.

| Profile | MTS_OPT_S5_PASS4_DELTA | MTS_S5_DAILY_VERIFY | MTS_PROBE_OUT |
|---|---:|---:|---|
| Verify | 1 | 1 | pass4-delta-verify.json |
| Observe | 1 | 0 | pass4-delta-observe.json |
| A indexed | 0 | 0 | unset |
| B incremental | 1 | 0 | unset |

```powershell
python mt/tools/check_pass4_delta.py pass4-delta-verify.json
python mt/tools/check_pass4_delta.py --observe pass4-delta-observe.json
```

- [x] Implement sparse updates, bounded storage, fallback and offline tests.
- [ ] Verify warm coverage after dispatch joins. Test load, border changes,
  alliance changes, fleet movement and cloak transitions.
- [ ] Inspect `opt_modules.s5_daily`. The `pass4_delta_` counters count plans
  and rejected or skipped plans, cold and warm reader calls, reader fallbacks,
  skipped visits (reused), high-byte writes (patched), checks and mismatches.
  Reused and patched can overlap. Require positive warm reuse and checks,
  zero mismatches and no failed hooks. An observation run measures use only.
- [ ] Alternate A/B/B/A on copies of matched saves with identical settings,
  speed, mods and camera. Compare seconds per game year and slow-day tails.
  Record typical fallback rates separately. Keep off until validated.
