import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from call_monitor.config import Config, SmtpConfig, load_config, save_config
from call_monitor.credentials import CredentialStore


class ConfigTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'config.json'

    def test_save_does_not_write_secret(self):
        cfg = Config(smtp=SmtpConfig(host='mail.invalid', username='operator',
                                      sender='monitor@example.invalid',
                                      recipients=('ops@example.invalid',)))
        save_config(self.path, cfg)
        self.assertEqual(load_config(self.path), cfg)
        self.assertNotIn('password', self.path.read_text(encoding='utf-8'))
        fields = json.loads(self.path.read_text(encoding='utf-8'))
        fields['smtp']['password'] = 'synthetic-value'
        self.path.write_text(json.dumps(fields), encoding='utf-8')
        with self.assertRaises(ValueError):
            load_config(self.path)

    def test_daily_report_defaults_disabled(self):
        cfg = load_config(self.path)
        self.assertFalse(cfg.daily_enabled)
        self.assertEqual(cfg.daily_time, '09:00')
        self.assertFalse(cfg.attach_logs)

    def test_invalid_endpoint_and_hhmm_are_rejected(self):
        for cfg in (Config(endpoint='192.168.250.1'), Config(endpoint='203.0.113.1:5555'),
                    Config(endpoint='192.168.250.1:99999'), Config(daily_time='24:00'),
                    Config(package='com.example; whoami'), Config(smtp=SmtpConfig(mode='plain'))):
            with self.subTest(cfg=cfg), self.assertRaises(ValueError):
                save_config(self.path, cfg)
        good = replace(Config(), endpoint='192.168.250.1:5555', package='com.example.queue')
        save_config(self.path, good)
        self.assertEqual(load_config(self.path), good)

    @unittest.skipUnless(sys.platform == 'win32', 'DPAPI requires Windows')
    def test_current_user_dpapi_round_trip(self):
        store = CredentialStore(self.path.parent)
        self.assertIsNone(store.get('test'))
        secret = 'simulated-凭据-only'
        store.put('test', secret)
        self.assertEqual(CredentialStore(self.path.parent).get('test'), secret)
        blobs = list(self.path.parent.iterdir())
        self.assertEqual(len(blobs), 1)
        self.assertNotIn(secret.encode(), blobs[0].read_bytes())
        blobs[0].write_bytes(b'invalid DPAPI blob')
        with self.assertRaises(OSError):
            store.get('test')
        store.put('test', '')
        self.assertIsNone(store.get('test'))
