"""TN1: verify public IP using the same public endpoint in each mode."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
MODES = ('direct', 'tor', 'bridge')
URL = 'https://check.torproject.org/api/ip'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=MODES)
    p.add_argument('--port', type=int, default=9150)
    p.add_argument('--country', default=None, help='Optional country verified for THIS exit IP')
    a = p.parse_args()
    result = {'mode': a.mode, 'time_utc': datetime.now(timezone.utc).isoformat(),
              'endpoint': URL, 'country': a.country, 'ip': None, 'is_tor': None,
              'status': 'error', 'error': None}
    try:
        with requests.Session() as s:
            s.trust_env = False
            if a.mode != 'direct':
                proxy = f'socks5h://127.0.0.1:{a.port}'
                s.proxies.update({'http': proxy, 'https': proxy})
            r = s.get(URL, timeout=60)
            r.raise_for_status()
            data = r.json()
            result.update(ip=data.get('IP'), is_tor=data.get('IsTor'))
            expected = a.mode != 'direct'
            result['status'] = ('ok' if result['ip'] and result['is_tor'] is expected
                                else 'unexpected')
    except (requests.RequestException, ValueError) as e:
        result['error'] = str(e)
    out = ROOT / 'results' / a.mode / 'TN1.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print('Saved:', out)
    print('Note: mode is declared by the operator; IsTor does not distinguish Bridge.')
    return 0 if result['status'] == 'ok' else 1


if __name__ == '__main__':
    raise SystemExit(main())