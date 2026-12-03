# Repaired Pixel++

A Python implementation of **repaired Pixel++**, the puncturable multi-signature
scheme from the paper *Cryptanalysis of Pixel+ and Pixel++*, with tests and
benchmarks.

The code is adapted, with minimal changes, from the proof-of-concept
implementation of Pixel++ by Wei et al. (USENIX Security 2024),
<https://github.com/Crypto4hub/Pixel-signatures>. It runs over the BLS12-381
curve, using the pure-Python reference code of
[bls_sigs_ref](https://github.com/kwantam/bls_sigs_ref).

This is research code. It is pure Python, unoptimized and not constant-time,
and it is not meant for production use.

## The repair

In the original scheme, a signature carries the Bloom-filter position used for
signing, and verification uses that position without checking that it belongs
to the message. In the repaired scheme:

- `sign` outputs the hash-function index ω instead of the position l′, and
  `verify` recomputes the position l′ = H_ω(m) from the message;
- `setup` fixes the shared Bloom-filter parameters and hash functions, and
  `keygen` returns `None` for any other parameters;
- `sigagg` returns `None` (⊥) unless all signatures use the same ω;
- `sign` returns `None` for a punctured message.

The index ω is 0-based in the code and 1-based in the paper.

The code also fixes three issues of the original implementation that are
independent of the attack:

- `keyagg` checks every proof of possession. The original never called
  `keyverify`, which also hashed public keys differently from `keygen`.
- The hash functions H1 and H3 are domain-separated. In the original they were
  the same function.
- H2 hashes into G1 with the standard hash-to-curve of bls_sigs_ref. The
  original multiplied the generator by a hash value, so the discrete logarithm
  of every hash was known.

In addition, `verify` and `keyverify` check that their inputs lie in the
prime-order subgroups.

To block only the attack in the original code while keeping its signature
format, it suffices to fix the Bloom-filter parameters in `setup` and to add
this check at the start of `verify`, where `bf_positions(m)` returns the
message's k Bloom-filter positions:

```python
if aggsig[2] not in bf_positions(m):
    return False
```

## Files

| Path | Contents |
|---|---|
| `pixel++.py` | The repaired scheme and a small demo |
| `bf/` | Bloom filter (pybloom, as vendored by Wei et al.) |
| `consts.py`, `curve_ops.py`, `pairing.py` | BLS12-381 constants, curve operations and pairing (copies of the bls_sigs_ref files, as in the original repository) |
| `vendor/bls_sigs_ref-master/python-impl/` | bls_sigs_ref, which provides the field arithmetic and the hash to G1 |
| `test_pixelpp.py`, `pixelpp_tools.py` | Tests, and the loader they share with the benchmark |
| `benchmark_pixelpp.py`, `render_benchmark.py` | Benchmark, and Markdown/HTML tables from its results |
| `benchmark_results/` | The measured results reported in the paper |
| `run_pixelpp.ps1` | Windows wrapper for the demo, tests and benchmark |

## Requirements

- Python 3 (tested with 3.10 on Linux and 3.12 on Windows)
- `bitarray` (see `requirements.txt`)

The BLS12-381 code needs no installation; it is included under `vendor/`.

## Running

Linux and macOS:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export PYTHONPATH=vendor/bls_sigs_ref-master/python-impl
python -B pixel++.py            # demo: sign, aggregate, verify, puncture
python -B test_pixelpp.py       # tests
python -B benchmark_pixelpp.py  # benchmark, written to benchmark_results/
python -B render_benchmark.py   # tables from the results
```

Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\run_pixelpp.ps1 -Mode demo    # or -Mode test, -Mode benchmark
```

Setting `curve = 0` at the top of `pixel++.py` switches to an insecure mode
that computes "in the exponent" modulo a small prime. It is only for debugging;
the tests and the benchmark use the real curve.

## Tests

`test_pixelpp.py` runs on real BLS12-381 and covers honest signing and
aggregation, proofs of possession, wrong messages, modified signatures and ω
values, the bounds on ω, puncturing and the erased positions, signers that
puncture the same messages, rejected aggregation inputs, mismatched Bloom-filter
parameters, and Bloom-filter false positives. It also checks that a signature
made with a key component that survives puncturing but does not belong to the
message is rejected for every ω. These are functional tests, not a security
proof.

## Benchmark

Measured for ℓ = 480 and k = 4 (Bloom-filter capacity 100, false-positive rate
0.1) on an Intel Core Ultra 7 256V, Windows 11, CPython 3.12.14, bitarray
3.12.5, in one process pinned to one logical CPU. Median and 95th percentile of
20 runs, unless stated otherwise.

| Operation | Median | p95 |
|---|---:|---:|
| KeyGen (3 runs) | 44.4 s | – |
| KeyVerify | 1.31 s | 1.51 s |
| Sign | 89.8 ms | 99.6 ms |
| Punc | 23.9 µs | 39.8 µs |
| KeyAgg, n = 10, checking proofs (3 runs) | 13.3 s | – |
| KeyAgg, n = 10, proofs checked before | 1.81 ms | 2.06 ms |
| KeyAgg, n = 100, checking proofs (1 run) | 132 s | – |
| KeyAgg, n = 100, proofs checked before | 18.1 ms | 19.5 ms |
| SigAgg, n = 10 | 2.08 ms | 2.40 ms |
| SigAgg, n = 100 | 20.0 ms | 21.1 ms |
| Verify, n = 100 | 1.46 s | 1.65 s |

No 95th percentile is given for fewer than 20 runs. Checking the proofs of
possession dominates `keyagg`, at two pairings per key; in practice each key is
checked once, when it is registered.

Method:

- Wall time from `time.perf_counter_ns`, with garbage collection disabled during
  each timed call. Setup, copying inputs and writing results are not timed.
- One warm-up run for the short operations, none for KeyGen and for KeyAgg with
  proof checks.
- Sign and Punc use a complete key from `keygen`. The aggregation inputs are
  independent valid public keys, proofs and signature shares, generated before
  timing.
- "Proofs checked before" calls the aggregation without re-checking the proofs.
  `sigagg` checks that ω is common but does not verify each share; `verify`
  takes the aggregate public key as input.
- Punc scans the whole Bloom-filter table and measures removing the components
  from a copy of the key, not secure erasure from memory.

`benchmark_results/results.json` contains the raw samples, the hashes of the
measured source files and the environment. Larger Bloom filters are supported
but were not measured:

```sh
python -B benchmark_pixelpp.py --profiles all --output benchmark_results_all
```

A full run with 20 samples in every row can take hours:

```sh
python -B benchmark_pixelpp.py --profiles all --samples 20 --keygen-samples 20 \
    --keyagg10-samples 20 --keyagg100-samples 20 --output benchmark_results_full
```

## Third-party code

- The Pixel++ proof of concept by Wei et al.,
  <https://github.com/Crypto4hub/Pixel-signatures>, which states no license.
- bls_sigs_ref, under the MIT License; see
  `vendor/bls_sigs_ref-master/LICENSE`.
- pybloom, in `bf/`, as vendored by Wei et al.
