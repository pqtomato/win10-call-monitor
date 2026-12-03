"""Read-only Android observations against the one configured ADB serial."""

import os
import re
import subprocess


class AdbClient:
    def __init__(self, executable: str, endpoint: str):
        self.executable = executable
        self.endpoint = endpoint
        self._options = {'creationflags': subprocess.CREATE_NO_WINDOW} if os.name == 'nt' else {}

    def _run(self, *args: str) -> subprocess.CompletedProcess[str] | None:
        try:
            return subprocess.run([self.executable, *args], stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=5, encoding='utf-8', errors='replace',
                                  **self._options)
        except (OSError, subprocess.TimeoutExpired):
            return None

    def connection(self) -> str:
        result = self._run('-s', self.endpoint, 'get-state')
        if result is None:
            return 'unknown'
        if result.returncode == 0 and result.stdout.strip() == 'device':
            return 'online'
        detail = (result.stderr + '\n' + result.stdout).lower()
        if 'unauthorized' in detail:
            return 'unauthorized'
        if any(text in detail for text in ('offline', 'not found', 'no devices/emulators')):
            return 'offline'
        return 'unknown'

    def connect(self) -> str:
        result = self._run('connect', self.endpoint)
        return self.connection() if result is not None else 'unknown'

    def shell(self, *args: str) -> str | None:
        # Only fixed tokens from monitor probes reach the remote Android shell.
        result = self._run('-s', self.endpoint, 'shell', *args)
        if result is not None and result.returncode == 0:
            return result.stdout
        return None

    def device_time(self) -> float | None:
        result = self.shell('date', '+%s.%N')
        if result is not None and re.fullmatch(r'\d{9,12}\.\d{1,9}', result.strip()):
            return float(result.strip())
        # Older toybox versions don't print fractional seconds. The coarse guard
        # excludes the current device second rather than calling its replay new.
        result = self.shell('date', '+%s')
        if result is not None and re.fullmatch(r'\d{9,12}', result.strip()):
            return float(result.strip()) + 1
        return None

    def stream(self) -> subprocess.Popen[str]:
        return subprocess.Popen([self.executable, '-s', self.endpoint, 'logcat',
                                 '-b', 'main', '-b', 'system', '-b', 'crash',
                                 '-v', 'threadtime', '-v', 'epoch', '-v', 'usec'],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, encoding='utf-8', errors='replace',
                                bufsize=1, **self._options)
