"""Build a static dashboard from the ten synthetic replay runs."""
import json
from pathlib import Path
from shutil import copyfile

from replay import PROBE_IP, TRACES, run_replay
from server import TARGET


ROOT = Path(__file__).resolve().parent
UI = ROOT / 'ui'


def build(output):
    output.mkdir(exist_ok=True)
    allowed = {'dashboard.css', 'dashboard.js', 'index.html', 'config.json'}
    allowed.update(f'{key}-{mode}.ndjson' for key in TRACES for mode in ('on', 'off'))
    if any(p.name not in allowed or p.is_symlink() for p in output.iterdir()):
        raise ValueError('Unexpected content in publish directory')
    for asset in ('dashboard.css', 'dashboard.js'):
        copyfile(UI / asset, output / asset)
    page = (UI / 'index.html').read_text(encoding='utf-8')
    page = page.replace('<html lang="vi">', '<html lang="vi" data-demo="static">')
    page = page.replace('Lab cục bộ', 'Demo · Log tổng hợp').replace('class="modes"', 'class="modes" hidden')
    page = page.replace('Thử đăng nhập từ IP mới', 'Kết quả xác thực mô phỏng')
    (output / 'index.html').write_text(page, encoding='utf-8')
    config = {'probe_account': TARGET, 'probe_ip': PROBE_IP,
              'attempts': {key: len(trace) for key, trace in TRACES.items()}}
    (output / 'config.json').write_text(json.dumps(config), encoding='utf-8')
    for key in TRACES:
        for mode in ('on', 'off'):
            with (output / f'{key}-{mode}.ndjson').open('w', encoding='utf-8', newline='\n') as stream:
                for event in run_replay(key, mode == 'on'):
                    line = json.dumps(event)
                    if any(field in line for field in ('session_token', 'challenge_id', 'totp_secret', 'password')):
                        raise ValueError('Unexpected sensitive field in demo')
                    print(line, file=stream)


if __name__ == '__main__':
    build(ROOT / 'dist')
