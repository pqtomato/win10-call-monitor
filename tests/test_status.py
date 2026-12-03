import subprocess
import unittest
from unittest.mock import patch

from call_monitor.adb import AdbClient
from call_monitor.status import probe_app

PACKAGE = 'com.example.queue'
UNLOCKED = 'KeyguardServiceDelegate\n  showing=false\n  inputRestricted=false\n'


class Android:
    def __init__(self, process='PID NAME\n123 com.example.queue\n',
                 focus='topResumedActivity=ActivityRecord{d u0 com.android.launcher/.Home t8}',
                 policy=UNLOCKED):
        self.results = {'ps': process, 'dumpsys activity': focus, 'dumpsys window': policy}

    def shell(self, *args):
        key = ' '.join(args[:2]) if args[0] == 'dumpsys' else args[0]
        return self.results[key]


class StatusTests(unittest.TestCase):
    def test_home_keeps_process_alive(self):
        status = probe_app(Android(), PACKAGE)
        self.assertEqual((status.process, status.foreground), ('running', 'not_foreground'))

    def test_adb_or_focus_probe_failure_is_unknown(self):
        status = probe_app(Android(None, None, None), PACKAGE)
        self.assertEqual((status.process, status.foreground), ('unknown', 'unknown'))
        for focus, policy in ((None, UNLOCKED), ('unrecognized output', UNLOCKED),
                              ('mResumedActivity: ActivityRecord{1 u0 com.example.queue/.Main t9}', None),
                              ('mResumedActivity: ActivityRecord{1 u0 com.example.queue/.Main t9}',
                               UNLOCKED.replace('showing=false', 'showing=true'))):
            with self.subTest(focus=focus, policy=policy):
                status = probe_app(Android(focus=focus, policy=policy), PACKAGE)
                self.assertEqual((status.process, status.foreground), ('running', 'unknown'))

    def test_missing_top_activity_does_not_fall_back_to_a_stale_resumed_entry(self):
        status = probe_app(Android(focus='topResumedActivity=null\n'
                                   'mResumedActivity: ActivityRecord{a u0 com.example.queue/.Main t8}'), PACKAGE)
        self.assertEqual(status.foreground, 'unknown')

    def test_target_is_foreground_and_package_process_is_exact(self):
        status = probe_app(Android(process='PID NAME\n123 com.example.queue:service\n',
                                   focus='mResumedActivity: ActivityRecord{d u0 com.example.queue/.Main t3}'), PACKAGE)
        self.assertEqual((status.process, status.foreground), ('running', 'foreground'))
        status = probe_app(Android(process='PID NAME\n123 com.example.queue2\n'), PACKAGE)
        self.assertEqual(status.process, 'stopped')
        self.assertEqual(probe_app(Android(process='ps: unsupported option'), PACKAGE).process, 'unknown')

    def test_adb_commands_select_only_configured_target(self):
        adb = AdbClient('C:/Tools/adb.exe', '192.168.250.1:5555')
        with patch('call_monitor.adb.subprocess.run', side_effect=[
            subprocess.CompletedProcess([], 0, 'connected to 192.168.250.1:5555\n', ''),
            subprocess.CompletedProcess([], 0, 'device\n', ''),
            subprocess.CompletedProcess([], 0, 'PID NAME\n', ''),
        ]) as run:
            self.assertEqual(adb.connect(), 'online')
            self.assertEqual(adb.shell('ps', '-A', '-o', 'PID,NAME'), 'PID NAME\n')
            args = [call.args[0] for call in run.call_args_list]
            self.assertEqual(args, [
                ['C:/Tools/adb.exe', 'connect', '192.168.250.1:5555'],
                ['C:/Tools/adb.exe', '-s', '192.168.250.1:5555', 'get-state'],
                ['C:/Tools/adb.exe', '-s', '192.168.250.1:5555', 'shell', 'ps', '-A', '-o', 'PID,NAME'],
            ])
            self.assertTrue(all(not call.kwargs.get('shell', False) for call in run.call_args_list))
