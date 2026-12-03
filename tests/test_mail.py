import gzip
import smtplib
import ssl
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from call_monitor.collector import DailyLog
from call_monitor.config import APPROVED_POLICY, Config, SmtpConfig
from call_monitor.crash import CrashEvent
from call_monitor.mail import build_alert, send_message

SMTP = SmtpConfig(host='smtp.example.invalid', port=587, username='test', sender='monitor@example.invalid',
                  recipients=('ops@example.invalid',))
NOW = datetime(2026, 10, 29, 9).astimezone()
EVENT = CrashEvent('test-device', 'com.example.queue', 'com.example.queue', 42,
                   NOW.timestamp(), 'java', 'Java/Kotlin FATAL EXCEPTION', 'runtime')


class Transport:
    def __init__(self, *, result=None, tls_error=None):
        self.actions = []
        self.result = result
        self.tls_error = tls_error

    def ehlo(self):
        self.actions.append('ehlo')
        return 250, b'local test'

    def starttls(self, *, context):
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        self.actions.append('tls')
        if self.tls_error:
            raise self.tls_error

    def login(self, username, password):
        self.actions.append('auth')

    def send_message(self, message, **kwargs):
        self.actions.append('send')
        if isinstance(self.result, Exception):
            raise self.result
        return self.result or {}

    def close(self):
        self.actions.append('close')


class MailTests(unittest.TestCase):
    def test_smtp_uncertain_result_is_not_success_or_auto_resent(self):
        transport = Transport(result=smtplib.SMTPServerDisconnected('simulated interrupted DATA'))
        msg = build_alert(Config(smtp=SMTP), EVENT, None, NOW)
        with patch('call_monitor.mail.smtplib.SMTP', return_value=transport):
            result = send_message(msg, SMTP, 'synthetic credential')
        self.assertEqual(result.state, 'unknown')
        self.assertEqual(transport.actions, ['ehlo', 'tls', 'ehlo', 'auth', 'send', 'close'])

    def test_failed_tls_stops_before_authentication(self):
        transport = Transport(tls_error=ssl.SSLCertVerificationError('test'))
        msg = build_alert(Config(smtp=SMTP), EVENT, None, NOW)
        with patch('call_monitor.mail.smtplib.SMTP', return_value=transport):
            result = send_message(msg, SMTP, 'synthetic credential')
        self.assertEqual(result.state, 'failed')
        self.assertNotIn('auth', transport.actions)

    def test_attachment_approval_cannot_follow_changed_recipients_or_target(self):
        with tempfile.TemporaryDirectory() as directory:
            logs = DailyLog(Path(directory))
            cfg = Config(endpoint=EVENT.device, package=EVENT.package, smtp=SMTP, attach_logs=True,
                         attachment_policy=APPROVED_POLICY, attachment_approval='sample approval')
            cfg = replace(cfg, attachment_scope=cfg.egress_scope)
            logs.write(NOW, EVENT.device, 'adb', package=EVENT.package, tag='libc', priority='F',
                       device_time=EVENT.timestamp, message='raw fixture')
            self.assertEqual(len(list(build_alert(cfg, EVENT, logs, NOW).iter_attachments())), 1)
            for changed in (replace(cfg, smtp=replace(SMTP, recipients=('changed@example.invalid',))),
                            replace(cfg, endpoint='different-device')):
                self.assertEqual(list(build_alert(changed, EVENT, logs, NOW).iter_attachments()), [])

    def test_attachment_requires_redaction_and_size_check(self):
        with tempfile.TemporaryDirectory() as directory:
            logs = DailyLog(Path(directory))
            cfg = Config(endpoint=EVENT.device, package=EVENT.package, smtp=SMTP, attach_logs=True,
                         attachment_policy=APPROVED_POLICY)
            fields = {'package': EVENT.package, 'pid': 42, 'tag': 'AndroidRuntime', 'priority': 'E',
                      'message': 'simulated secret payload and raw identifiers'}
            logs.write(NOW, EVENT.device, 'adb', device_time=EVENT.timestamp - 1, **fields)
            logs.write(NOW, EVENT.device, 'adb', device_time=EVENT.timestamp + 1, **fields)
            self.assertEqual(list(build_alert(cfg, EVENT, logs, NOW).iter_attachments()), [])
            cfg = replace(cfg, attachment_approval='Test approval only')
            cfg = replace(cfg, attachment_scope=cfg.egress_scope)
            attachment, = build_alert(cfg, EVENT, logs, NOW).iter_attachments()
            payload = gzip.decompress(attachment.get_payload(decode=True)).decode()
            self.assertEqual(payload.splitlines(), ['milliseconds_before_crash,category,priority', '1000,android_runtime,E'])
            self.assertNotIn('secret', payload)
            for millis in range(1100):
                logs.write(NOW, EVENT.device, 'adb', device_time=EVENT.timestamp - (millis / 1000), **fields)
            limited = replace(cfg, attachment_limit_kib=1)
            limited = replace(limited, attachment_scope=limited.egress_scope)
            self.assertEqual(list(build_alert(limited, EVENT, logs, NOW).iter_attachments()), [])
            logs.write(NOW + timedelta(seconds=1), EVENT.device, 'adb', **fields)
            self.assertEqual(list(build_alert(cfg, EVENT, logs, NOW).iter_attachments()), [])
