"""Recognize bounded, package-attributed Android runtime crash evidence."""

import hashlib
import re
from dataclasses import dataclass

from .status import target_process

_LOG = re.compile(r'^\s*(\d{1,12}\.\d{1,9})\s+(\d+)\s+(\d+)\s+([VDIWEFS])\s+([^:]+): ?(.*)$')
_JAVA_ID = re.compile(r'Process: ([^\s,]+), PID: (\d+)\s*$')
_LIBC = re.compile(r'Fatal signal \d+ \((SIG[A-Z0-9]+)\).*?\bpid (\d+) \(([^)]+)\)')
_TOMBSTONE = re.compile(r'pid:\s*(\d+),\s*tid:\s*\d+,[^\r\n]*?>>>\s*([^\s]+)\s*<<<')
_SIGNAL = re.compile(r'signal \d+ \((SIG[A-Z0-9]+)\)(?:,|\s|$)')


@dataclass(frozen=True)
class LogRecord:
    device: str
    timestamp: float
    pid: int
    tid: int
    priority: str
    tag: str
    message: str


def parse_log_line(line: str, device: str) -> LogRecord | None:
    match = _LOG.fullmatch(line.rstrip('\r\n'))
    if match is None:
        return None
    ts, pid, tid, priority, tag, message = match.groups()
    return LogRecord(device, float(ts), int(pid), int(tid), priority, tag.strip(), message)


@dataclass(frozen=True)
class CrashEvent:
    device: str
    package: str
    process: str
    pid: int
    timestamp: float
    kind: str
    summary: str
    source: str

    @property
    def key(self) -> str:
        value = (f'{self.device}|{self.package}|{self.process}|{self.pid}|{self.timestamp:.6f}'
                 f'|{self.kind}|{self.source}')
        return hashlib.sha256(value.encode('utf-8')).hexdigest()


class CrashDetector:
    def __init__(self, package: str, boundary: float):
        self.package = package
        self.boundary = boundary
        self._java: dict[int, float] = {}
        self._tombstones: dict[int, tuple[float, int, str]] = {}
        self._latest = 0.0

    def feed(self, record: LogRecord) -> CrashEvent | None:
        now, pid, tag, message = record.timestamp, record.pid, record.tag, record.message.strip()
        if now < self.boundary or record.priority not in ('E', 'F'):
            return None
        if self._latest == 0 or now > self._latest + 1:
            self._latest = now
            self._java = {key: time for key, time in self._java.items() if now - time <= 2}
            self._tombstones = {key: item for key, item in self._tombstones.items() if now - item[0] <= 5}
        if tag == 'AndroidRuntime':
            if message.startswith('FATAL EXCEPTION:'):
                self._java[pid] = now
            if identity := _JAVA_ID.fullmatch(message):
                start = self._java.pop(pid, None)
                if start is not None and 0 <= now - start <= 2 and int(identity[2]) == pid:
                    return self._event(record, identity[1], pid, start, 'java', 'Java/Kotlin FATAL EXCEPTION', 'runtime')
        if tag == 'libc' and (fatal := _LIBC.match(message)) and int(fatal[2]) == pid:
            return self._event(record, fatal[3], pid, now, 'native', fatal[1], 'libc')
        if tag == 'DEBUG':
            if message.startswith('*** *** ***'):
                self._tombstones.pop(pid, None)
            if identity := _TOMBSTONE.fullmatch(message):
                self._tombstones[pid] = (now, int(identity[1]), identity[2])
            if signal := _SIGNAL.match(message):
                target = self._tombstones.pop(pid, None)
                if target is not None and 0 <= now - target[0] <= 5:
                    timestamp, target_pid, process = target
                    return self._event(record, process, target_pid, timestamp, 'native', signal[1], 'tombstone')
        return None

    def _event(self, record: LogRecord, process: str, pid: int, timestamp: float,
               kind: str, summary: str, source: str) -> CrashEvent | None:
        if target_process(process, self.package):
            return CrashEvent(record.device, self.package, process, pid, timestamp, kind, summary, source)
        return None
