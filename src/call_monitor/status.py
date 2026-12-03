import re
from dataclasses import dataclass
from datetime import datetime

from .adb import AdbClient
from .config import PACKAGE_PATTERN

_PROCESS = re.compile(rf'({PACKAGE_PATTERN})(?::[A-Za-z0-9_.]+)?')
_ACTIVITY = re.compile(rf'^\s*(topResumedActivity|mResumedActivity)\s*[:=]\s*'
                       rf'ActivityRecord\{{[^\n]*?\bu\d+\s+({PACKAGE_PATTERN})/', re.MULTILINE)


def target_process(name: str, package: str) -> bool:
    match = _PROCESS.fullmatch(name)
    return match is not None and match[1] == package


@dataclass(frozen=True)
class AppStatus:
    process: str = 'unknown'
    foreground: str = 'unknown'
    observed_at: str = ''


def probe_app(adb: AdbClient, package: str) -> AppStatus:
    process = foreground = 'unknown'
    output = adb.shell('ps', '-A', '-o', 'PID,NAME')
    rows = output.strip().splitlines() if output else []
    if rows and rows[0].split() == ['PID', 'NAME']:
        entries = [line.split(maxsplit=1) for line in rows[1:] if line.strip()]
        if all(len(entry) == 2 and entry[0].isdigit() for entry in entries):
            process = 'running' if any(target_process(entry[1], package) for entry in entries) else 'stopped'

    activities = adb.shell('dumpsys', 'activity', 'activities')
    policy = adb.shell('dumpsys', 'window', 'policy')
    if activities and policy and 'KeyguardServiceDelegate' in policy:
        showing = set(re.findall(r'\bshowing\s*=\s*(true|false)\b', policy))
        restricted = set(re.findall(r'\binputRestricted\s*=\s*(true|false)\b', policy))
        # Missing or contradictory keyguard evidence cannot prove visibility.
        if showing == {'false'} and restricted == {'false'}:
            top, resumed = set(), set()
            for marker, candidate in _ACTIVITY.findall(activities):
                (top if marker == 'topResumedActivity' else resumed).add(candidate)
            has_top = re.search(r'^\s*topResumedActivity\s*[:=]', activities, re.MULTILINE)
            candidates = top if has_top else resumed
            if len(candidates) == 1:
                foreground = 'foreground' if package in candidates else 'not_foreground'
    return AppStatus(process, foreground, datetime.now().astimezone().isoformat(timespec='seconds'))
