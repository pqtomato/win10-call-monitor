import tempfile
import unittest
from dataclasses import replace
from datetime import time, timedelta
from pathlib import Path
from unittest.mock import patch

from call_monitor.collector import DailyLog
from call_monitor.config import Config
from call_monitor.mail import SendResult
from call_monitor.report import DailyStats, Notifications, build_report, schedule_due
from call_monitor.store import StateStore, StatusSnapshot
from test_mail import EVENT, NOW, SMTP


class ReportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.logs = DailyLog(self.path / 'logs')
        self.sent = []
        self.cfg = Config(smtp=SMTP, daily_enabled=True)
        self.status = StatusSnapshot(adb='offline', device=EVENT.device, package=EVENT.package)

    def notify(self, result='sent'):
        def transport(message, cfg, credential):
            self.sent.append(message)
            return SendResult(result)

        store = StateStore(self.path / 'monitor.sqlite3')
        return Notifications(store, self.logs, self.path, transport=transport, credential_reader=lambda _: 'simulated')

    def test_daily_offline_report_has_no_attachment(self):
        message = build_report(self.status, DailyStats(NOW, 0, ''), SMTP)
        self.assertEqual(list(message.iter_attachments()), [])
        body = message.get_body().get_content()
        self.assertIn('ADB：离线', body)
        self.assertIn('进程：未知', body)
        self.assertIn('前台：未知', body)
        self.assertIn('今日确认崩溃：0', body)

    def test_after_time_same_day_catchup_only(self):
        self.assertIsNone(schedule_due(NOW - timedelta(minutes=1), time(9), True))
        self.assertIsNone(schedule_due(NOW, time(9), False))
        self.assertEqual(schedule_due(NOW + timedelta(hours=6), time(9), True), '2026-10-29')
        self.assertIsNone(schedule_due(NOW + timedelta(hours=16), time(9), True))
        self.assertEqual(schedule_due(NOW + timedelta(days=1), time(9), True), '2026-10-30')

    def test_digest_that_waited_until_the_next_day_is_not_sent(self):
        just_before_midnight = NOW.replace(hour=23, minute=59, second=59)
        with patch('call_monitor.report.monotonic', side_effect=[100, 102]), self.notify() as notify:
            notify.daily(self.cfg, self.status, just_before_midnight)
        self.assertEqual(self.sent, [])
        self.assertIn('已错过当天', notify.store.read_snapshot().mail_result)

    def test_daily_key_survives_restart(self):
        with self.notify() as first:
            first.daily(self.cfg, self.status, NOW)
            first.daily(self.cfg, self.status, NOW)
        with self.notify() as second:
            second.daily(self.cfg, self.status, NOW + timedelta(hours=1))
            second.daily(self.cfg, self.status, NOW + timedelta(days=1))
        self.assertEqual(len(self.sent), 2)

    def test_replayed_crash_does_not_resend(self):
        with self.notify('unknown') as first:
            self.assertTrue(first.crash(self.cfg, EVENT, NOW, NOW))
        with self.notify() as second:
            self.assertFalse(second.crash(self.cfg, EVENT, NOW, NOW))
            self.assertIn('未知', second.store.read_snapshot().mail_result)
        self.assertEqual(len(self.sent), 1)

    def test_native_libc_and_tombstone_share_one_alert_but_new_pid_reuse_counts(self):
        event = replace(EVENT, kind='native', summary='SIGSEGV', source='libc')
        with self.notify() as notify:
            self.assertTrue(notify.crash(self.cfg, event, NOW, NOW))
            self.assertFalse(notify.crash(self.cfg, replace(event, source='tombstone', timestamp=event.timestamp + 1), NOW, NOW))
            self.assertTrue(notify.crash(self.cfg, replace(event, timestamp=event.timestamp + 3), NOW, NOW))
            count, _ = notify.store.crash_stats(event.device, event.package, NOW.date().isoformat())
        self.assertEqual((len(self.sent), count), (2, 2))

    def test_unattempted_alert_is_recovered_but_changed_policy_retires_pending(self):
        with self.notify() as first:
            scope = first._scope(self.cfg)
            stamp = NOW.isoformat()
            self.assertTrue(first.store.record_crash(EVENT, NOW.date().isoformat(), stamp, scope, stamp))
        with self.notify() as second:
            second.poll_alerts(self.cfg, NOW)
        self.assertEqual(len(self.sent), 1)
        next_event = replace(EVENT, timestamp=EVENT.timestamp + 20)
        with self.notify() as third:
            self.assertTrue(third.store.record_crash(next_event, NOW.date().isoformat(), stamp, scope, stamp))
            changed_cfg = replace(self.cfg, smtp=replace(SMTP, recipients=('changed@example.invalid',)))
            third.poll_alerts(changed_cfg, NOW)
        self.assertEqual(len(self.sent), 1)

    def test_claim_interrupted_before_result_is_not_retried(self):
        store = StateStore(self.path / 'monitor.sqlite3')
        store.claim_mail('日报', '2026-10-29', NOW.isoformat())
        with self.notify() as notify:
            notify.daily(self.cfg, self.status, NOW)
            self.assertIn('上次发送中断', notify.store.read_snapshot().mail_result)
        self.assertEqual(self.sent, [])
