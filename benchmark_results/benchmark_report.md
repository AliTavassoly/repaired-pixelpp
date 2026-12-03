# Repaired Pixel++: measured pure-Python BLS12-381 performance

Intel(R) Core(TM) Ultra 7 256V; Windows-11-10.0.26200-SP0; CPython 3.12.14; bitarray 3.12.5; one process, affinity {'pinned': True, 'logical_cpu': 0}. Median / p95; KeyGen in ms, other operations in microseconds.

| Operation | ell | k | Unit | Samples | Median | p95 |
|---|---|---|---|---|---|---|
| KeyGen (full key + PoP) | 480 | 4 | ms | 3 | 44,435.7 | - |
| KeyVerify | 480 | 4 | us | 20 | 1,308,017.0 | 1,512,630.6 |
| Sign (no self-verify or puncture) | 480 | 4 | us | 20 | 89,840.6 | 99,601.9 |
| Punc (existing full-table scan) | 480 | 4 | us | 20 | 23.9 | 39.8 |
| Sign + self-verify + Punc (wrapper) | 480 | 4 | us | 20 | 1,558,095.5 | 1,664,324.6 |
| KeyAgg (n=10, validates PoPs) | 480 | 4 | us | 3 | 13,341,854.6 | - |
| KeyAgg (n=10, pre-validated wrapper) | 480 | 4 | us | 20 | 1,814.8 | 2,056.6 |
| SigAgg (n=10, no per-share verify) | 480 | 4 | us | 20 | 2,081.4 | 2,395.6 |
| KeyAgg (n=100, validates PoPs) | 480 | 4 | us | 1 | 132,443,798.0 | - |
| KeyAgg (n=100, pre-validated wrapper) | 480 | 4 | us | 20 | 18,090.8 | 19,511.5 |
| SigAgg (n=100, no per-share verify) | 480 | 4 | us | 20 | 19,993.7 | 21,070.7 |
| Verify (100-signer aggregate) | 480 | 4 | us | 20 | 1,463,215.9 | 1,646,162.5 |

10 functional/attack regression tests passed on real BLS12-381; see tests.log. The original implementation source is unchanged.

Practical measured profile: ell=480, k=4. Larger profiles are available in the runner but were not measured in this run.

p95 is nearest-rank and is shown only with at least 20 samples. A dash means insufficient samples, not zero. Twenty samples provide an exploratory tail estimate.

One warmup for short operations; zero warmups for KeyGen and KeyAgg with PoP validation. Setup, input copying and validation are outside timing. Cyclic GC is disabled during timed calls.

Pre-validated KeyAgg and Sign+self-verify+Punc are explicitly labelled benchmark wrappers. Native KeyAgg validates PoPs; native SigAgg does not verify individual shares.

Punc scans the full Bloom table. It measures logical removal on a copied secret key, not physical secure erasure, readback or persistent commit.

The 100-signer aggregation fixtures are independent valid public keys, PoPs and signature shares constructed from the honest equations. Sign and Punc use an actual complete KeyGen-generated key.

These timings are not directly comparable to the supplied MoonBit/blst table: hardware, backend and operation semantics differ. Randomized batch verification and multicore scaling were not measured.

Raw nanosecond samples, source hashes, dependency revision and environment metadata are in results.json. Reproduction details are in BENCHMARK_README.md.
