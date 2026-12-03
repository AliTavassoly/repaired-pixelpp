"""Measured BLS12-381 benchmarks for the existing pure-Python Pixel++ code.

Default: practical 480-bit profile. --profiles all includes all four target
sizes and may take hours. No curve=0 or extrapolated timings are used.
"""
import argparse
import csv
import ctypes
import gc
import hashlib
import json
import math
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from pixelpp_tools import ROOT, load_pixelpp, clone_secret

TARGETS = [(480, 4), (4096, 6), (11982, 10), (14380, 10)]


def pin_one_cpu():
    if os.name == 'nt':
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.GetCurrentProcess.restype = ctypes.c_void_p
        kernel.GetProcessAffinityMask.argtypes = [ctypes.c_void_p,
                                                ctypes.POINTER(ctypes.c_size_t),
                                                ctypes.POINTER(ctypes.c_size_t)]
        kernel.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        proc = kernel.GetCurrentProcess()
        allowed, system = ctypes.c_size_t(), ctypes.c_size_t()
        if not kernel.GetProcessAffinityMask(proc, ctypes.byref(allowed), ctypes.byref(system)):
            return {'pinned': False, 'error': ctypes.get_last_error()}
        mask = allowed.value & -allowed.value
        if not kernel.SetProcessAffinityMask(proc, mask):
            return {'pinned': False, 'error': ctypes.get_last_error()}
        return {'pinned': True, 'logical_cpu': mask.bit_length() - 1}
    if hasattr(os, 'sched_getaffinity'):
        cpu = min(os.sched_getaffinity(0))
        os.sched_setaffinity(0, {cpu})
        return {'pinned': True, 'logical_cpu': cpu}
    return {'pinned': False, 'error': 'affinity API unavailable'}


def cpu_name():
    if os.name == 'nt':
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                           r'HARDWARE\DESCRIPTION\System\CentralProcessor\0') as key:
            return winreg.QueryValueEx(key, 'ProcessorNameString')[0].strip()
    return platform.processor()


def parameters(target, k):
    if (target, k) == (480, 4):
        return 100, 0.1
    # The existing partitioned Bloom filter requires ell to be a multiple of k.
    ell = math.ceil(target / k) * k
    capacity = round(target * math.log(2) / (k - 0.5))
    error_rate = math.exp(-(ell - 0.5) * math.log(2) ** 2 / capacity)
    return capacity, error_rate


def keyagg_prevalidated(p, pks):
    apk = p.G2add(p.g2gen, p.G2neg(p.g2))
    for pk in pks.values():
        apk = p.G2add(apk, pk)
    return apk


def signing_fixtures(p, message, n):
    """Independent valid signers; only public keys, PoPs and shares are needed.

    These unmeasured fixtures evaluate the honest signature equation directly:
    sigma1=h*x+(h0+h1*H1(index)+h2*H3(m))*r_total; sigma2=g2*r_total.
    r_total has the same distribution as r_i+r'_i. Full secret keys are not
    generated for these aggregation-only fixtures. Sign/Punc measurements use
    a real, complete key produced by the unchanged keygen implementation.
    """
    omega = 0  # smallest position is in the first slice for a fresh table
    index = p.bf_positions(message)[omega]
    base = p.G1add(p.h0, p.G1add(p.G1mul(p.h1, p.H1(index)), p.G1mul(p.h2, p.H3(message))))
    pks, pis, sigs = {}, {}, {}
    for i in range(n):
        x, r = p.randint(1, p.q - 1), p.randint(1, p.q - 1)
        pk = p.G2mul(p.g2, x)
        pks[i] = pk
        pis[i] = p.G1mul(p.H2(pk), x)
        sigs[i] = [p.G1add(p.G1mul(p.h, x), p.G1mul(base, r)), p.G2mul(p.g2, r), omega]
    return pks, pis, sigs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--samples', type=int, default=20)
    parser.add_argument('--keygen-samples', type=int, default=3)
    parser.add_argument('--keyagg10-samples', type=int, default=3)
    parser.add_argument('--keyagg100-samples', type=int, default=1)
    parser.add_argument('--profiles', choices=['practical', 'all'], default='practical')
    parser.add_argument('--output', type=Path, default=ROOT / 'benchmark_results')
    args = parser.parse_args()
    if min(args.samples, args.keygen_samples, args.keyagg10_samples, args.keyagg100_samples) < 1:
        parser.error('sample counts must be positive')
    args.output.mkdir(parents=True, exist_ok=True)
    affinity = pin_one_cpu()
    import bitarray
    p = load_pixelpp()
    data = {
        'status': 'running', 'started_utc': datetime.now(timezone.utc).isoformat(),
        'cpu': cpu_name(), 'os': platform.platform(), 'python': sys.version,
        'bitarray': bitarray.__version__, 'affinity': affinity,
        'backend': 'unchanged pure-Python BLS12-381, curve=1',
        'curve_dependency_commit': 'b499fdc44b303e681dd9f5dd8f889398da708b59',
        'source_sha256': {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                          for name in ('pixel++.py', 'curve_ops.py', 'pairing.py', 'bf/pybloom.py')},
        'timer': 'time.perf_counter_ns; wall time; GC disabled inside timed region',
        'p95': 'nearest-rank; only reported for at least 20 samples',
        'fixtures': '100 independent valid public keys, PoPs and shares constructed from the honest equations outside timing; Sign/Punc use full KeyGen output',
        'rows': [], 'profiles': [],
    }

    def save():
        (args.output / 'results.json').write_text(json.dumps(data, indent=2), encoding='utf-8')
        fields = ['ell', 'k', 'operation', 'unit', 'samples', 'warmups', 'median', 'p95', 'min', 'max']
        with (args.output / 'results.csv').open('w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
            writer.writeheader()
            writer.writerows(data['rows'])

    def measure(profile, operation, fn, count, unit='us', prepare=None, validate=None, warmups=1):
        print(f'MEASURING {operation}, samples={count}', flush=True)
        timings, result = [], None
        for i in range(warmups + count):
            state = prepare() if prepare else None
            gc.collect()
            enabled = gc.isenabled()
            gc.disable()
            try:
                start = time.perf_counter_ns()
                result = fn(state) if prepare else fn()
                elapsed = time.perf_counter_ns() - start
            finally:
                if enabled:
                    gc.enable()
            if validate:
                validate(result, state)
            if i >= warmups:
                timings.append(elapsed)
        scale = 1e6 if unit == 'ms' else 1e3
        values = [x / scale for x in timings]
        row = dict(ell=profile['ell'], k=profile['k'], operation=operation, unit=unit,
                   samples=count, warmups=warmups, median=statistics.median(values),
                   p95=sorted(values)[math.ceil(.95 * count)-1] if count >= 20 else None,
                   min=min(values), max=max(values), raw_ns=timings)
        data['rows'].append(row)
        save()
        print(f"DONE {operation}: median={row['median']:.3f} {unit}, p95={row['p95']}", flush=True)
        return result

    def require(condition, message):
        if not condition:
            raise AssertionError(message)

    save()
    for target, k in TARGETS if args.profiles == 'all' else TARGETS[:1]:
        capacity, error_rate = parameters(target, k)
        p.setup(capacity, error_rate)
        profile = dict(requested_ell=target, ell=p.bf_pp.num_bits, k=p.bf_pp.num_slices,
                       capacity=capacity, error_rate=error_rate)
        data['profiles'].append(profile)
        print('PROFILE', profile, flush=True)
        key = measure(profile, 'KeyGen (full key + PoP)', lambda: p.keygen(capacity, error_rate),
                      args.keygen_samples, 'ms', warmups=0,
                      validate=lambda result, _: require(result is not None and p.keyverify(result[1], result[2]), 'KeyGen PoP failed'))
        sk, pk, pi = key
        message = 'Pixel++ benchmark message'
        measure(profile, 'KeyVerify', lambda: p.keyverify(pk, pi), args.samples,
                validate=lambda result, _: require(result, 'KeyVerify failed'))
        measure(profile, 'Sign (no self-verify or puncture)', lambda: p.sign(sk, message), args.samples,
                validate=lambda result, _: require(result is not None, 'Sign rejected'))
        require(p.verify(pk, p.sign(sk, message), message), 'Sign fixture failed')

        def puncture_check(result, state):
            require(p.sign(result, message) is None, 'punctured key still signs')
            require(all(result['skb'][pos] is None for pos in p.bf_positions(message)), 'key component retained')

        measure(profile, 'Punc (existing full-table scan)', lambda fresh: p.punc(fresh, message), args.samples,
                prepare=lambda: clone_secret(sk), validate=puncture_check)
        # Restoring/copying the secret key is outside timing; references in the
        # original key remain alive, so secure physical memory wiping is NOT measured.
        def guarded_sign(fresh):
            sig = p.sign(fresh, message)
            require(p.verify(pk, sig, message), 'self verification failed')
            p.punc(fresh, message)
            return sig

        measure(profile, 'Sign + self-verify + Punc (wrapper)', guarded_sign, args.samples,
                prepare=lambda: clone_secret(sk),
                validate=lambda result, fresh: require(p.sign(fresh, message) is None, 'wrapper failed to puncture'))
        print('PREPARING 100 independent aggregation fixtures (outside timing)', flush=True)
        all_pks, all_pis, all_sigs = signing_fixtures(p, message, 100)
        for n, checks in ((10, args.keyagg10_samples), (100, args.keyagg100_samples)):
            pks = {i: all_pks[i] for i in range(n)}
            pis = {i: all_pis[i] for i in range(n)}
            sigs = {i: all_sigs[i] for i in range(n)}
            apk = measure(profile, f'KeyAgg (n={n}, validates PoPs)', lambda: p.keyagg(pks, pis), checks,
                          warmups=0, validate=lambda result, _: require(result is not None, 'KeyAgg failed'))
            measure(profile, f'KeyAgg (n={n}, pre-validated wrapper)', lambda: keyagg_prevalidated(p, pks), args.samples,
                    validate=lambda result, _: require(p.point_eq(result, apk), 'prevalidated aggregate mismatch'))
            agg = measure(profile, f'SigAgg (n={n}, no per-share verify)', lambda: p.sigagg(sigs), args.samples,
                          validate=lambda result, _: require(result is not None, 'SigAgg failed'))
            require(p.verify(apk, agg, message), 'aggregate fixture failed')
            if n == 100:
                measure(profile, 'Verify (100-signer aggregate)', lambda: p.verify(apk, agg, message), args.samples,
                        validate=lambda result, _: require(result, 'Verify failed'))
    data['status'] = 'complete'
    data['finished_utc'] = datetime.now(timezone.utc).isoformat()
    save()
    print('BENCHMARK COMPLETE:', args.output, flush=True)


if __name__ == '__main__':
    main()
