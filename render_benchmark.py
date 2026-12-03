"""Render measured results as Markdown and a standalone printable HTML table."""
import html
import json
from pathlib import Path

root = Path(__file__).resolve().parent
out = root / 'benchmark_results'
data = json.loads((out / 'results.json').read_text(encoding='utf-8'))
if data['status'] != 'complete':
    raise SystemExit('Benchmark is incomplete; refusing to label partial data as final.')

title = 'Repaired Pixel++: measured pure-Python BLS12-381 performance'
caption = (f"{data['cpu']}; {data['os']}; CPython {data['python'].split()[0]}; "
           f"bitarray {data['bitarray']}; one process, affinity {data['affinity']}. "
           'Median / p95; KeyGen in ms, other operations in microseconds.')
notes = [
    '10 functional/attack regression tests passed on real BLS12-381; see tests.log. The original implementation source is unchanged.',
    'Practical measured profile: ell=480, k=4. Larger profiles are available in the runner but were not measured in this run.',
    'p95 is nearest-rank and is shown only with at least 20 samples. A dash means insufficient samples, not zero. Twenty samples provide an exploratory tail estimate.',
    'One warmup for short operations; zero warmups for KeyGen and KeyAgg with PoP validation. Setup, input copying and validation are outside timing. Cyclic GC is disabled during timed calls.',
    'Pre-validated KeyAgg and Sign+self-verify+Punc are explicitly labelled benchmark wrappers. Native KeyAgg validates PoPs; native SigAgg does not verify individual shares.',
    'Punc scans the full Bloom table. It measures logical removal on a copied secret key, not physical secure erasure, readback or persistent commit.',
    'The 100-signer aggregation fixtures are independent valid public keys, PoPs and signature shares constructed from the honest equations. Sign and Punc use an actual complete KeyGen-generated key.',
    'These timings are not directly comparable to the supplied MoonBit/blst table: hardware, backend and operation semantics differ. Randomized batch verification and multicore scaling were not measured.',
    'Raw nanosecond samples, source hashes, dependency revision and environment metadata are in results.json. Reproduction details are in BENCHMARK_README.md.',
]

headers = ['Operation', 'ell', 'k', 'Unit', 'Samples', 'Median', 'p95']
rows = []
for row in data['rows']:
    rows.append([row['operation'], str(row['ell']), str(row['k']), row['unit'],
                 str(row['samples']), f"{row['median']:,.1f}",
                 '-' if row['p95'] is None else f"{row['p95']:,.1f}"])
md = '# ' + title + '\n\n' + caption + '\n\n'
md += '| ' + ' | '.join(headers) + ' |\n|' + '|'.join(['---'] * len(headers)) + '|\n'
md += '\n'.join('| ' + ' | '.join(row) + ' |' for row in rows)
md += '\n\n' + '\n\n'.join(notes) + '\n'
(out / 'benchmark_report.md').write_text(md, encoding='utf-8')

table = '<thead><tr>' + ''.join('<th>' + html.escape(x) + '</th>' for x in headers) + '</tr></thead><tbody>'
table += ''.join('<tr>' + ''.join('<td>' + html.escape(x) + '</td>' for x in row) + '</tr>' for row in rows) + '</tbody>'
document = '<!doctype html><html lang="en"><meta charset="utf-8"><title>' + title + '</title>'
document += '<style>body{font-family:Georgia,serif;max-width:1200px;margin:40px auto;padding:0 24px;color:#17212a}h1{font-size:26px}p{line-height:1.5}table{border-collapse:collapse;width:100%;margin:28px 0;font-variant-numeric:tabular-nums;font-size:15px}th,td{padding:9px 10px;text-align:right;border-bottom:1px solid #dce2e6}th:first-child,td:first-child{text-align:left}thead{border-top:2px solid #17212a;border-bottom:2px solid #17212a}tbody tr:last-child{border-bottom:2px solid #17212a}.notes{font-family:system-ui,sans-serif;font-size:13px;color:#42505a}@media print{body{margin:15px;max-width:none}table{font-size:11px}td,th{padding:6px}}</style>'
document += '<h1>' + title + '</h1><p>' + html.escape(caption) + '</p><table>' + table + '</table><div class="notes">'
document += ''.join('<p>' + html.escape(x) + '</p>' for x in notes) + '</div></html>'
(out / 'benchmark_report.html').write_text(document, encoding='utf-8')
print('Wrote benchmark_report.md and benchmark_report.html')
