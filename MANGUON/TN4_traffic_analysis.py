"""TN4: offline analysis of your own Wireshark capture (no live capture)."""
import argparse
import ipaddress
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def find_tshark():
    found = shutil.which('tshark')
    if found:
        return found
    default = Path(r'C:\Program Files\Wireshark\tshark.exe')
    if default.is_file():
        return str(default)
    raise FileNotFoundError('TShark not found. Install Wireshark with TShark.')


def count(tshark, path, display_filter=None):
    cmd = [tshark, '-n', '-r', str(path)]
    if display_filter:
        cmd += ['-Y', display_filter]
    cmd += ['-T', 'fields', '-e', 'frame.number']
    r = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return len([line for line in r.stdout.splitlines() if line.strip()])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('direct', 'tor', 'bridge'))
    p.add_argument('capture', type=Path)
    p.add_argument('--entry-ip', help='Guard or Bridge IP observed in the matching circuit')
    a = p.parse_args()
    if a.mode != 'direct' and not a.entry_ip:
        p.error('--entry-ip is required for Tor and Bridge captures')
    if not a.capture.is_file():
        p.error('capture file not found')
    filters = {'http_neverssl': 'http.host contains "neverssl.com"',
               'dns_neverssl': 'dns.qry.name contains "neverssl.com"',
               'http_or_dns_neverssl': 'http.host contains "neverssl.com" || dns.qry.name contains "neverssl.com"'}
    if a.entry_ip:
        addr = ipaddress.ip_address(a.entry_ip)
        field = 'ip.addr' if addr.version == 4 else 'ipv6.addr'
        base = f'{field} == {addr}'
        filters.update(entry_tcp=f'{base} && tcp',
                       entry_tcp_payload=f'{base} && tcp.len > 0',
                       entry_tls=f'{base} && tls')
    tshark = find_tshark()
    result = {'mode': a.mode, 'capture': str(a.capture), 'entry_ip': a.entry_ip,
              'time_utc': datetime.now(timezone.utc).isoformat(),
              'total_frames': count(tshark, a.capture), 'counts': {}, 'filters': filters}
    for name, flt in filters.items():
        result['counts'][name] = count(tshark, a.capture, flt)
    out = ROOT / 'results' / a.mode / 'TN4.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print('Saved:', out)
    print('Zero matching frames is not proof of no leak; inspect capture conditions.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print('Analysis failed:', e)
        if isinstance(e, subprocess.CalledProcessError):
            print(e.stderr)
        raise SystemExit(1)