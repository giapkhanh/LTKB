"""TN3: measure HTTPS response time independently in three connection modes."""
import argparse
import json
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
MODES = ('direct', 'tor', 'bridge')
LABELS = {'direct': 'Trực tiếp', 'tor': 'Tor không Bridge', 'bridge': 'Tor + obfs4'}
CHECK = 'https://check.torproject.org/api/ip'
TARGET = 'https://example.com/'


def run(mode, port, n):
    result = {'mode': mode, 'time_utc': datetime.now(timezone.utc).isoformat(),
              'target': TARGET, 'attempts': n, 'ip_check': None,
              'samples_s': [], 'errors': [], 'mean_s': None, 'median_s': None,
              'status': 'not_verified'}
    with requests.Session() as s:
        s.trust_env = False
        if mode != 'direct':
            proxy = f'socks5h://127.0.0.1:{port}'
            s.proxies.update({'http': proxy, 'https': proxy})
        try:
            r = s.get(CHECK, timeout=60)
            r.raise_for_status()
            result['ip_check'] = r.json()
        except (requests.RequestException, ValueError) as e:
            result['errors'].append({'stage': 'ip_check', 'error': str(e)})
            return result
        if result['ip_check'].get('IsTor') is not (mode != 'direct'):
            result['errors'].append({'stage': 'ip_check', 'error': 'IsTor differs from declared mode'})
            return result
    for i in range(n):
        # Fresh Session each trial: no HTTP connection reuse between trials.
        try:
            with requests.Session() as s:
                s.trust_env = False
                if mode != 'direct':
                    s.proxies.update({'http': proxy, 'https': proxy})
                t0 = time.perf_counter()
                r = s.get(TARGET, timeout=60)
                r.raise_for_status()
                elapsed = time.perf_counter() - t0
            result['samples_s'].append(elapsed)
            print(f'Trial {i + 1}/{n}: {elapsed:.3f} s')
        except requests.RequestException as e:
            result['errors'].append({'trial': i + 1, 'error': str(e)})
            print(f'Trial {i + 1}/{n}: FAILED')
    samples = result['samples_s']
    if samples:
        result['mean_s'] = statistics.mean(samples)
        result['median_s'] = statistics.median(samples)
    result['status'] = 'ok' if len(samples) == n else ('partial' if samples else 'failed')
    return result


def make_chart():
    import matplotlib.pyplot as plt
    rows = []
    for mode in MODES:
        path = ROOT / 'results' / mode / 'TN3.json'
        data = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
        # Only complete and verified runs are plotted as comparable values.
        value = data.get('mean_s') if data.get('status') == 'ok' else None
        rows.append((mode, value, data.get('attempts'), data.get('status', 'missing')))
    valid = [r for r in rows if r[1] is not None]
    if not valid:
        raise SystemExit('No complete verified measurements to chart.')
    if len({r[2] for r in valid}) > 1:
        raise SystemExit('Trial counts differ. Rerun with the same --n.')
    fig, ax = plt.subplots(figsize=(8, 4.8))
    ymax = max(r[1] for r in valid) * 1.25 or 1
    for i, (mode, value, n, status) in enumerate(rows):
        if value is None:
            ax.text(i, ymax * .06, 'Chưa có dữ liệu', ha='center', fontsize=9)
        else:
            ax.bar(i, value, width=.55)
            ax.text(i, value + ymax * .025, f'{value:.3f} s', ha='center')
    ax.set_xticks(range(3), [LABELS[r[0]] for r in rows])
    ax.set_ylim(0, ymax)
    ax.set_ylabel('Thời gian phản hồi trung bình (s)')
    ax.set_title('So sánh thời gian phản hồi HTTPS')
    ax.grid(axis='y', alpha=.2)
    fig.tight_layout()
    out = ROOT / 'charts' / 'Hinh_3.10.png'
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=180)
    plt.close(fig)
    for row in rows:
        print(row)
    print('Saved:', out)
    print('Operator must verify same network, bridge setting and measurement conditions.')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=(*MODES, 'chart'))
    p.add_argument('--port', type=int, default=9150)
    p.add_argument('--n', type=int, default=5)
    a = p.parse_args()
    if a.mode == 'chart':
        make_chart()
        return 0
    if a.n < 1:
        p.error('--n must be positive')
    result = run(a.mode, a.port, a.n)
    out = ROOT / 'results' / a.mode / 'TN3.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print('Saved:', out)
    return 0 if result['status'] == 'ok' else 1


if __name__ == '__main__':
    raise SystemExit(main())