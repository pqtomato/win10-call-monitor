"""Status digest and local delivery coordination."""

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from time import monotonic
from email.message import EmailMessage
from pathlib import Path

from .config import Config, SmtpConfig
from .credentials import CredentialStore
from .crash import CrashEvent
from .mail import SendResult, build_alert, send_message, text_message
from .store import StateStore, StatusSnapshot

ADB = {'online': '在线', 'offline': '离线', 'unknown': '未知', 'unauthorized': '未授权'}
PROCESS = {'running': '运行中', 'stopped': '已停止', 'unknown': '未知'}
FOREGROUND = {'foreground': '在前台', 'not_foreground': '不在前台', 'unknown': '未知'}


@dataclass(frozen=True)
class DailyStats:
    as_of: datetime
    count: int
    last_crash: str


def schedule_due(now: datetime, send_at: time, enabled: bool) -> str | None:
    if enabled and now.time() >= send_at:
        return now.date().isoformat()
    return None


def build_report(snapshot: StatusSnapshot, stats: DailyStats, smtp: SmtpConfig) -> EmailMessage:
    stamp = stats.as_of.isoformat(timespec='seconds')
    process, foreground = snapshot.process, snapshot.foreground
    if snapshot.adb != 'online':
        process = foreground = 'unknown'
    return text_message(smtp, '叫号监控状态日报',
                        f'截至：{stamp}\nADB：{ADB.get(snapshot.adb, "未知")}\n'
                        f'进程：{PROCESS.get(process, "未知")}\n前台：{FOREGROUND.get(foreground, "未知")}\n'
                        f'最近采集：{snapshot.last_log or "暂无"}\n今日确认崩溃：{stats.count}\n'
                        f'最近确认崩溃：{stats.last_crash or "暂无"}\n')


class Notifications:
    def __init__(self, store: StateStore, logs, directory: Path, *, transport=send_message, credential_reader=None):
        self.store, self.logs, self.transport = store, logs, transport
        self.read_credential = credential_reader or CredentialStore(directory / 'credentials').get
        self.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix='monitor-mail')
        self.lock = threading.Lock()
        self.latest_scope = None
        self.alert_active = False
        self.alert_config = None
        self.daily_key = None
        self.next_poll = 0.0
        self.store.recover_mail(self._stamp())

    @staticmethod
    def _stamp() -> str:
        return datetime.now(timezone.utc).isoformat(timespec='milliseconds')

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self) -> None:
        self.executor.shutdown(wait=True)

    def _scope(self, cfg: Config) -> str:
        return f'{cfg.egress_scope}:{cfg.attach_logs}:{cfg.attachment_scope}' if cfg.smtp.enabled else ''

    def poll_alerts(self, cfg: Config, now: datetime, *, immediate=False) -> None:
        tick = monotonic()
        scope = self._scope(cfg)
        with self.lock:
            if self.latest_scope != scope:
                self.store.retire_alerts(scope, self._stamp())
                self.latest_scope = scope
                immediate = True
            self.alert_config = (cfg, now)
            if scope and not self.alert_active and (immediate or tick >= self.next_poll):
                self.next_poll = tick + 1
                self.alert_active = True
                self.executor.submit(self._send_alerts)

    def _send_alerts(self) -> None:
        try:
            while True:
                with self.lock:
                    scope = self.latest_scope
                    event = self.store.pending_alert(scope) if scope else None
                    if event is None:
                        self.alert_active = False
                        return
                    cfg, now = self.alert_config
                    if not self.store.start_alert(event.key, scope, self._stamp()):
                        continue
                # Authorization at observation and unchanged policy at claim are required.
                self._deliver('告警', event.key, cfg.smtp, lambda: build_alert(cfg, event, self.logs, now))
        except Exception:
            with self.lock:
                self.alert_active = False
            raise

    def _deliver(self, kind: str, key: str, smtp: SmtpConfig, build, *, deadline=None) -> None:
        try:
            credential = self.read_credential(smtp.credential_key)
            if deadline is not None and monotonic() >= deadline:
                result = SendResult('expired')
            elif credential:
                result = self.transport(build(), smtp, credential)
            else:
                result = SendResult('failed', '缺少 SMTP 凭据')
        except (OSError, ValueError):
            result = SendResult('failed', '无法读取 SMTP 凭据或构建邮件')
        self.store.finish_mail(kind, key, result.label, self._stamp())

    def crash(self, cfg: Config, event: CrashEvent, local_crash: datetime, now: datetime) -> bool:
        added = self.store.record_crash(event, local_crash.date().isoformat(), local_crash.isoformat(timespec='seconds'),
                                        self._scope(cfg), self._stamp())
        if added:
            self.poll_alerts(cfg, now, immediate=True)
        return added

    def daily(self, cfg: Config, snapshot: StatusSnapshot, now: datetime) -> None:
        key = schedule_due(now, time.fromisoformat(cfg.daily_time), cfg.daily_enabled and cfg.smtp.enabled)
        if key is None or key == self.daily_key:
            return
        self.daily_key = key
        midnight = datetime.combine(now.date() + timedelta(days=1), time())
        deadline = monotonic() + max(0, midnight.timestamp() - now.timestamp())
        if self.store.claim_mail('日报', key, self._stamp()):
            count, last = self.store.crash_stats(snapshot.device, snapshot.package, key)
            stats = DailyStats(now, count, last)
            self.executor.submit(self._deliver, '日报', key, cfg.smtp,
                                 lambda: build_report(snapshot, stats, cfg.smtp), deadline=deadline)
