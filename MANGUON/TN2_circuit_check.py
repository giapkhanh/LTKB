"""TN2: record and compare two circuits observed in Tor Browser."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROLES = ('entry', 'middle', 'exit')


def read_circuit(title):
    print('\n' + title)
    data = {}
    for role in ROLES:
        print(f'-- {role} --')
        data[role] = {
            'address': input('IP (choose IPv4 or IPv6 consistently): ').strip(),
            'country': input('Country (Enter if unknown): ').strip() or None,
        }
    return data


def compare(before, after):
    result = {}
    for role in ROLES:
        a, b = before[role]['address'], after[role]['address']
        result[role] = 'unknown' if not a or not b else ('same' if a == b else 'changed')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('tor', 'bridge'))
    p.add_argument('--site', default='www.torproject.org')
    a = p.parse_args()
    print('Enter data from the TWO screenshots of the SAME site, not from an IP check site.')
    print('For bridge mode, entry is the Bridge. For tor mode, entry is the Guard.')
    before = read_circuit('Circuit before')
    after = read_circuit('Circuit after New Tor Circuit for this Site')
    result = {'mode': a.mode, 'site': a.site, 'time_utc': datetime.now(timezone.utc).isoformat(),
              'source': 'manual transcription from Tor Browser screenshots',
              'before': before, 'after': after, 'comparison': compare(before, after)}
    out = ROOT / 'results' / a.mode / 'TN2.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print('Saved:', out)
    print('Note: different circuits need not have different exit IPs.')


if __name__ == '__main__':
    main()