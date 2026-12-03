"""TN5: compare browser observation and one request to an official public Onion Service."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests

ROOT = Path(__file__).resolve().parent.parent


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('direct', 'tor', 'bridge'))
    p.add_argument('url', help='Official public Onion Service URL used in the screenshots')
    p.add_argument('--port', type=int, default=9150)
    p.add_argument('--browser-result', choices=('success', 'failed', 'not_tested'), default='not_tested')
    p.add_argument('--browser-note', default='')
    a = p.parse_args()
    u = urlsplit(a.url)
    if u.scheme not in ('http', 'https') or not (u.hostname or '').endswith('.onion') or u.username or u.password:
        p.error('Provide a public HTTP(S) .onion URL without credentials')
    result = {'mode': a.mode, 'time_utc': datetime.now(timezone.utc).isoformat(),
              'url': a.url, 'browser_result': a.browser_result, 'browser_note': a.browser_note,
              'http_status': None, 'request_status': 'not_run', 'error': None}
    if a.mode != 'direct':
        try:
            with requests.Session() as s:
                s.trust_env = False
                proxy = f'socks5h://127.0.0.1:{a.port}'
                s.proxies.update({'http': proxy, 'https': proxy})
                # Keep this check on the supplied Onion Service; do not follow redirects.
                r = s.get(a.url, timeout=90, allow_redirects=False)
                result['http_status'] = r.status_code
                result['request_status'] = ('success' if 200 <= r.status_code < 300 else
                                            'redirect' if 300 <= r.status_code < 400 else 'http_error')
        except requests.RequestException as e:
            result['request_status'] = 'failed'
            result['error'] = str(e)
    else:
        # Record direct-browser evidence without issuing an extra public DNS lookup.
        result['request_status'] = 'manual_browser_only'
    out = ROOT / 'results' / a.mode / 'TN5.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print('Saved:', out)
    print('Browser observation and Python request are separate measurements.')
    return 0 if result['request_status'] in ('success', 'redirect', 'manual_browser_only') else 1


if __name__ == '__main__':
    raise SystemExit(main())