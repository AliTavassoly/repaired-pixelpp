# Running repaired Pixel++

The original `pixel++.py`, `curve_ops.py`, `pairing.py`, and Bloom-filter code
are unchanged. The missing curve dependency is under
`vendor/bls_sigs_ref-master/python-impl`; its upstream revision is
`b499fdc44b303e681dd9f5dd8f889398da708b59` from
https://github.com/kwantam/bls_sigs_ref . The local environment uses Python
3.12.14 and bitarray 3.12.5.

From PowerShell in this directory:

```powershell
.\run_pixelpp.ps1 -Mode demo
.\run_pixelpp.ps1 -Mode test
.\run_pixelpp.ps1 -Mode benchmark
```

The wrapper needs no activation and configures the curve dependency path for
the duration of the command. To avoid any PowerShell script-policy issues,
the tests and benchmark can also be run directly:

```powershell
.\.venv\Scripts\python.exe -B -u test_pixelpp.py
.\.venv\Scripts\python.exe -B -u benchmark_pixelpp.py
```

For a new machine, install Python 3, run `python -m venv .venv`, then install
`bitarray==3.12.5` into that environment. The bundle includes its Windows
CPython 3.12 x64 wheel for offline installation:

```powershell
.\.venv\Scripts\python.exe -m pip install --no-index .\wheels\bitarray-3.12.5-cp312-cp312-win_amd64.whl
```

## Tests

`test_pixelpp.py` uses real BLS12-381 arithmetic (`curve=1`) and covers honest
signatures and aggregation, proofs of possession, wrong messages, changed
signatures and omega values, omega bounds, puncturing and exact component
erasure, synchronized signers, rejected aggregation inputs, mismatched Bloom
parameters, and Bloom false positives. The attack regression constructs a
signature using an off-message component retained after puncturing, verifies
that the unrestricted-position equation accepts it, and checks that the
repaired verifier rejects it for all omega values. These are functional tests,
not a complete malformed-input audit or a security proof.

## Practical benchmark methodology

- One process, pinned to one allowed logical CPU. CPU, OS, Python, dependency
  versions, source SHA-256 hashes and affinity status are recorded in JSON.
- Real BLS12-381 only. The pure-Python backend is unchanged.
- Wall time from `time.perf_counter_ns`; cyclic GC disabled only during each
  timed call. Explicit collection, fixture setup, validation, copying keys,
  and output writing are outside the timed region.
- Default: 20 samples and one warmup per short operation. KeyGen: 3 samples,
  no warmup; KeyAgg with PoP validation: 3 samples at n=10, 1 at n=100, no
  warmup. Counts are reported per row. No p95 is reported for fewer than 20
  samples. For 20 samples, p95 is the 19th ordered observation; this remains
  an exploratory estimate, not a robust tail-latency study.
- The measured practical profile is `(ell,k)=(480,4)`, capacity 100, false
  positive parameter 0.1. Full keys come from the unchanged KeyGen function.
- Aggregation fixtures contain 100 independent public keys, PoPs and valid
  signature shares generated from the honest equations outside timing.
  Unused full secret keys are not generated for these fixtures. The measured
  Sign and Punc operations use a complete KeyGen-generated secret key.
- Pre-validated KeyAgg is a separate benchmark wrapper; the implementation's
  KeyAgg validates all PoPs on every call. Wrapper results are checked against
  the actual KeyAgg results.
- The separate Sign+self-verify+Punc wrapper calls the implementation's three
  functions, without persistence, transaction commit, memory guard or readback.
- Punc includes this implementation's entire ell-position scan. Each timed
  call starts from a copy of a fresh table and key list. The original key stays
  alive; the measurement covers logical removal, not physical secure erasure.
- Native SigAgg checks matching omega and adds shares; it does not verify each
  share. Verify takes the aggregate key as an already obtained input.
- Results are checkpointed after every operation to `results.json` and
  `results.csv`. Existing output files at that path are replaced on rerun.

## Larger profiles

These are supported by the runner but not claimed as measured in the default
practical run:

| Requested ell | Actual ell | k |
|---:|---:|---:|
| 480 | 480 | 4 |
| 4,096 | 4,098 | 6 |
| 11,982 | 11,990 | 10 |
| 14,380 | 14,380 | 10 |

The existing Bloom filter uses equal-length slices, so its total bit count
must be a multiple of k. The runner selects capacity/error-rate inputs that
produce the listed actual lengths, and records those inputs in the JSON.

```powershell
.\.venv\Scripts\python.exe -B -u benchmark_pixelpp.py --profiles all --output benchmark_results_all
```

For at least 20 samples in all rows, including expensive KeyGen and KeyAgg:

```powershell
.\.venv\Scripts\python.exe -B -u benchmark_pixelpp.py --profiles all --samples 20 --keygen-samples 20 --keyagg10-samples 20 --keyagg100-samples 20 --output benchmark_results_full
```

This can take hours. The practical pilot on this machine measured about 48
seconds for KeyGen at ell=480; this pilot was not pinned and is not mixed into
the formal benchmark samples. No estimated timings are inserted into results.

## Comparison with the supplied MoonBit/blst table

This is a different implementation, backend, CPU and operating system. In
addition, the table's guarded signing, secure wipe/readback, per-share
verification and batch verification are not all present here. Compare only
rows with matching semantics; differences cannot be attributed solely to the
Pixel++ repair. Randomized multi-pairing batches and multicore scaling are not
implemented or measured by this runner.

After a completed run, generate readable tables with:

```powershell
.\.venv\Scripts\python.exe -B render_benchmark.py
```
