# Stage 6 ordered AVX2 fleet selection

**PENDING_LIVE** · Stellaris 4.6.2 (9281) · Windows x64 · parent 4d6e88a

The last step of a synchronous S9A pick evaluates indexed RNG, applies
fixed-point jitter and chooses the earliest maximum. The new path handles
eight candidates at a time. Validity prefixes preserve the strict order
even when some candidates were rejected. Merge stripes and commit the
engine counter on the owner thread as before. Each pick uses the same
RNG stream as the stage 3 implementation.

The first synchronous pick stays scalar. On a second request from the
same snapshot, pack four bytes per candidate handle, up to 64 KiB per
scratch object. The vector path uses the existing validity counts to keep
stripes with less than 50 percent valid candidates on scalar selection.
The 50-percent threshold is provisional. Tiles with a sticky target or
outlier use scalar selection. The score and jitter limits ensure that the
integer products are exact in double precision and that the signed
quotients fit in 32 bits. The reciprocal's error stays below the minimum
distance of a non-integer quotient from a truncation boundary. For exact
integer quotients the rounding error points away from zero. Restore the
floating-point status and control register after the call. An unmasked
floating-point exception configuration uses scalar reduction.

The score construction, per-candidate filters, RNG history and logging
fallbacks, S9A thread pool and verification stay on the established paths.
Everything uses the existing hooks. The experiment defaults to zero and
requires AVX2 with operating system support for YMM state. This branch is
based on the ordered scoring path from stage 3.

## CPU reproduction

```powershell
$scratch = Join-Path $env:TEMP ("s9a-simd-" + [guid]::NewGuid())
& .\.github\Scripts\build_isolated_test.ps1 -Test test_s9a_phase4_fleet -ScratchDir $scratch -KeepScratch -ExtraDefines /utf-8
& "$scratch\test_s9a_phase4_fleet.exe" --bench-simd-reduce
& "$scratch\test_s9a_phase4_fleet.exe" --bench-simd 4
& "$scratch\test_s9a_phase4_fleet.exe" --bench-simd 8
```

The reducer-only test compares AoS scalar, packed scalar and AVX2 reduction.
Packing runs on every batch in the latter two modes. Its input validity
percentages are controlled synthetic values. The integrated benchmark
compares the synchronous stage 3 code with the new vector path. Both include
slice validation, base scoring, row reuse, the worker pool and ordered
selection with advancing counters. The SIMD variant also pays for handle
packing when needed. The integrated harness compares results for all picks
after each timing block. One case can use 4 or 64 classes of base score inputs.
Per-pick tests confirmed identical scores, ties and counters across all
256 validity masks, mixed tile and scalar cases, arbitrary tails, large
fallback values and counter wrap. The simulated battle uses the module
entry and verifies the strict result against its mock engine callbacks.

## GPU latency probe

The [standalone D3D11 probe](mt/tools/s9a_gpu_rng_probe.cpp) computes just
the same counter RNG for each input count, uploads inputs for one mode
and synchronously reads back all draws. Another mode keeps the input
resident and still pays for dispatch, copy and completion. Each iteration
compares all draws against a CPU reference. Driver and device initialization,
shader compilation and allocation are outside the timed region.

From an x64 Visual Studio Developer Command Prompt, use an output directory
outside the game and project build directories.

```text
cl /nologo /O2 /EHsc /std:c++20 <repository>\mt\tools\s9a_gpu_rng_probe.cpp d3d11.lib d3dcompiler.lib
s9a_gpu_rng_probe.exe
```

Graphics libraries are dependencies of this standalone probe only. The
synchronous timings on the local UHD 770 measure the feasible narrow
request shape in the current integration. A different adapter or a
larger resident workload with asynchronous completion needs its own
measurement. The CPU optimisation keeps selection on the CPU.

## Offline measurements

CPU measurements use an i7-12700. The reducer-only test is pinned to one
logical P-core (mask 0x4). The integrated test runs on eight logical
P-cores (mask 0x5555). The table shows microseconds per request sequence,
median of 72 block averages across three launches. A class identifies
distinct base score inputs within the sequence. Single synchronous picks
remain scalar and are near parity. The simulations do not call the game
or render frames.

| Threads | Candidates | Requests | Classes | Scalar, µs | AVX2 profile, µs | Ratio |
|---:|---:|---:|---:|---:|---:|---:|
| 4 | 1024 | 64 | 4 | 144.28 | 134.40 | 1.074× |
| 4 | 1024 | 64 | 64 | 329.75 | 297.13 | 1.11× |
| 4 | 4096 | 64 | 4 | 420.03 | 304.30 | 1.38× |
| 4 | 4096 | 64 | 64 | 988.65 | 836.47 | 1.182× |
| 8 | 1024 | 1 | 1 | 5.56 | 5.51 | 1.01× |
| 8 | 1024 | 64 | 4 | 131.90 | 131.83 | 1.001× |
| 8 | 1024 | 64 | 64 | 271.53 | 260.55 | 1.042× |
| 8 | 4096 | 64 | 4 | 273.90 | 230.25 | 1.19× |
| 8 | 4096 | 64 | 64 | 586.67 | 533.68 | 1.099× |

Raw reducer comparison with 4,096 candidates and 64 requests. The timings
include packing for the two sidecar modes. The raw AVX2 probe exercises
the kernel directly at each density. The integrated profile keeps sparse
stripes on scalar selection.

| Invalid | Scalar AoS, µs | Scalar packed, µs | AVX2 packed, µs | Ratio |
|---:|---:|---:|---:|---:|
| 0% | 1069.10 | 1045.17 | 462.07 | 2.314× |
| 25% | 897.92 | 889.75 | 529.48 | 1.696× |
| 75% | 376.20 | 388.50 | 502.68 | 0.748× |

GPU results are medians of 180 synchronous dispatches per size on the
integrated UHD Graphics 770. The CPU column is the same RNG primitive
over an array of counters. The GPU always copies and synchronously
reads back its result. An iGPU readback probe with occasional stalls
does not establish discrete GPU throughput.

| Draws | CPU RNG, µs | GPU resident input, µs | GPU upload, µs |
|---:|---:|---:|---:|
| 256 | 0.101 | 126.45 | 130.60 |
| 1024 | 0.394 | 125.95 | 136.10 |
| 4096 | 1.575 | 173.20 | 166.10 |
| 16384 | 6.452 | 210.00 | 308.85 |

## Live gate

Use Stellaris 4.6.2 (9281), the same Windows x64 plugin binary and the
same pre-combat save. Keep S9 combat enabled, Phase 4 enabled and
`MTS_OPT_S9A_BATCH=1`. An environment variable overrides the INI.

| Profile | MTS_OPT_S9A_SIMD_REDUCE | MTS_S9_COMBAT_VERIFY | MTS_PROBE_OUT |
|---|---:|---:|---|
| Verify | 1 | all | s9a-simd-verify.json |
| Observe | 1 | 0 | s9a-simd-observe.json |
| A ordered scalar | 0 | 0 | unset |
| B ordered AVX2 | 1 | 0 | unset |

- [x] Compare exact CPU reducers with packing and scheduler costs.
- [x] Measure a hardware dispatch and readback for the same RNG primitive.
- [ ] Confirm `batch_picks` and `simd_reduce_tiles` above zero in
  `opt_modules.s9_combat.s9a`. Require positive `verify_checks` and
  zero `verify_mismatches`. Record both light and heavy fleet activity.
- [ ] Alternate A and B using the same save, speed, camera and mods.
  Compare real time per game year and slow combat days.
