# S9A deterministic candidate-slot RNG

**PENDING_LIVE** · Windows x64 · Stellaris 4.6.2 (9281) · based on the strict
scoring branch at 4d6e88a. Single-player experiment only. Enabling the
alternative changes target selections, combat outcomes and potentially
the entire future of a save. Never use it in multiplayer or for strict
replays. Back up saves and reload the original copy for each trial.

## Settings

Keep `MTS_OPT_S9_COMBAT=1`, `MTS_OPT_S9A_PHASE4=1` and
`MTS_OPT_S9A_BATCH=1` in each of the following profiles. The batch and
candidate-slot switches both default to zero in the source.

| Profile | MTS_S9A_SLOT_RNG | MTS_S9_COMBAT_VERIFY | Result committed |
|---|---:|---|---|
| Control | 0 | 0 | Ordered |
| Preview | 1 | all | Ordered, with alternative measured |
| Experiment | 1 | 0 | Candidate-slot, where eligible |

Environment overrides the INI. A nonzero verification budget keeps this
mode in preview for the entire session, even after a finite budget expires.
In preview check `slot_previews > 0`, `slot_applied = 0`,
`slot_counter_errors = 0`, `verify_checks > 0` and `verify_mismatches = 0`.
`slot_changed` measures different target handles. The verifier still checks
the ordered results. It cannot certify equivalence of the alternative.
In the active profile check `slot_applied > 0`. Preview pays for two paths
and is unsuitable for timing.

## What is parallel

For a frozen candidate slice, let R be the existing indexed generator.
Arithmetic on keys and counters wraps modulo 2^32.

```text
key = R(seed XOR 0x53394131, start) XOR (attacker_handle * 0x9e3779b9)
draw(i) = R(key, i)
end = start + sum(valid_count_per_stripe)
```

The original candidate position i specifies the draw even if earlier
candidates were rejected. Each worker can evaluate a new score stripe,
use its local draws and report the best target plus a draw count without
waiting for a prefix sum. Cached rows can also be reduced directly.
Keep the original jitter scaling, sticky bonus, fixed-point arithmetic
and earliest-index tie rule. Merge stripes in order and advance both
engine counters on the owner thread only. A different target can cause
later calls to diverge despite equal draw counts for this input.

Given the same seed, counter, attacker and ordered snapshot, changing the
number or scheduling of workers preserves the new output. This guarantee
does not extend to arbitrary reordered inputs or the complete simulation.
The live caller still needs one answer at a time. The alternative accepts
one synchronous request only. The existing threshold (256 candidates by
default), history, logging, phase and unsupported-input fallbacks remain.

## Reproduction and offline results

```powershell
$scratch = Join-Path $env:TEMP ("slots-" + [guid]::NewGuid())
& .\.github\Scripts\build_isolated_test.ps1 -Test test_s9a_phase4_fleet -ScratchDir $scratch -KeepScratch -ExtraDefines /utf-8
& "$scratch\test_s9a_phase4_fleet.exe" --bench-slots 4
& "$scratch\test_s9a_phase4_fleet.exe" --bench-slots 8
```

The alternative matched a scalar implementation in 1,152 checks at
1, 2, 4 and 8 threads, including counter wrap and empty candidate sets.
15,000 equal-score trials check for gross imbalance only. In the first
synthetic battle pass, 156 of 407 eligible picks changed in preview.
There were zero counter differences and zero mismatches in 1,759 checks
of the ordered path. Active mode committed 407 alternative selections.

i7-12700, affinity 0x5555, 64 synchronous picks, alternating order.
Times in microseconds per sequence are medians of 72 block means across
three runs. Classes count distinct base-scoring inputs. Both variants
include slice setup, scoring and selection. Ratios include the scheduling
change. They compare against the ordered synchronous graph from stage 3.

| Threads | Candidates | Classes | Ordered | Candidate-slot | Ratio |
|---:|---:|---:|---:|---:|---:|
| 4 | 1024 | 4 | 136.100 | 111.833 | 1.217x |
| 4 | 1024 | 64 | 330.717 | 250.533 | 1.320x |
| 8 | 1024 | 4 | 122.517 | 79.633 | 1.539x |
| 8 | 1024 | 64 | 246.700 | 159.583 | 1.546x |
| 8 | 4096 | 4 | 275.250 | 227.567 | 1.210x |
| 8 | 4096 | 64 | 661.400 | 519.567 | 1.273x |

## Live gate

Use the same pre-combat save, view and mods. Compare repeated short
windows and log counts of eligible requests, candidate sizes and ships.
Compare a second run of the alternative to itself. Report differences in
outcomes separately. A battle ending sooner can reduce total work.
Long-run game speed alone cannot identify selection cost. Keep this
optional path separate from parity-preserving changes.
