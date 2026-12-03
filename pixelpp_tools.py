"""Load the existing Pixel++ implementation and its pinned local dependency."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENDOR = ROOT / 'vendor' / 'bls_sigs_ref-master' / 'python-impl'
sys.path.insert(0, str(VENDOR))
sys.path.insert(0, str(ROOT))


def load_pixelpp():
    spec = importlib.util.spec_from_file_location('pixelpp', ROOT / 'pixel++.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if module.curve != 1:
        raise RuntimeError('These tests and benchmarks require real BLS12-381 (curve = 1).')
    return module


def clone_secret(sk):
    # Puncturing changes the table and outer key list, not the curve coordinates.
    import copy
    return {'bloomfilter': copy.deepcopy(sk['bloomfilter']), 'skb': sk['skb'].copy()}
