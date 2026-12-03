import argparse
import os
import platform
import struct
import tempfile
from pathlib import Path

from call_monitor.config import default_data_dir


def self_check() -> int:
    from call_monitor.credentials import CredentialStore
    from call_monitor.store import StateStore

    bits = struct.calcsize('P') * 8
    if os.name != 'nt' or bits != 64:
        print('SELF-CHECK FAILED: Windows x64 required')
        return 1
    with tempfile.TemporaryDirectory(prefix='call-monitor-check-') as temp:
        path = Path(temp)
        store = StateStore(path / 'check.sqlite3')
        credentials = CredentialStore(path)
        credentials.put('self-check', 'synthetic local probe')
        if store.read_snapshot().adb != 'unknown' or credentials.get('self-check') != 'synthetic local probe':
            print('SELF-CHECK FAILED: SQLite or DPAPI')
            return 1
    print(f'SELF-CHECK OK: Windows {platform.version()}, {bits}-bit Python {platform.python_version()}, SQLite, DPAPI')
    return 0


def run(mode: str, argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--data-dir', type=Path)
    if mode == 'worker':
        parser.add_argument('--self-check', action='store_true')
    else:
        parser.add_argument('--smoke-check', action='store_true')
    args = parser.parse_args(argv)
    if mode == 'worker' and args.self_check:
        return self_check()
    if mode == 'gui' and args.smoke_check and args.data_dir is None:
        parser.error('--smoke-check requires an isolated --data-dir')
    data = (args.data_dir or default_data_dir()).resolve()
    config = data / 'config.json'
    if mode == 'worker':
        from call_monitor.collector import run_worker
        return run_worker(config, data)
    from call_monitor.gui import launch_gui
    return launch_gui(config, data, smoke=args.smoke_check)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('worker', 'gui'))
    args, rest = parser.parse_known_args()
    return run(args.mode, rest)


if __name__ == '__main__':
    raise SystemExit(main())
