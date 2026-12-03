import unittest

from call_monitor.crash import CrashDetector, parse_log_line

PACKAGE = 'com.example.queue'
DEVICE = 'simulated-device'


def log(timestamp, pid, tag, text, priority='E'):
    return parse_log_line(f'{timestamp:.6f} {pid} 45 {priority} {tag}: {text}', DEVICE)


class CrashTests(unittest.TestCase):
    def detector(self, boundary=100):
        return CrashDetector(PACKAGE, boundary)

    def java(self, process, *, start=101, pid=42):
        return (log(start, pid, 'AndroidRuntime', 'FATAL EXCEPTION: main'),
                log(start + .001, pid, 'AndroidRuntime', f'Process: {process}, PID: {pid}'))

    def test_java_exact_package_or_child(self):
        for package, confirmed in ((PACKAGE, True), (PACKAGE + ':service', True),
                                   (PACKAGE + '2', False), (PACKAGE + '2:service', False)):
            with self.subTest(package=package):
                detector = self.detector()
                header, identity = self.java(package)
                self.assertIsNone(detector.feed(header))
                event = detector.feed(identity)
                self.assertEqual(event is not None, confirmed)
                if event:
                    self.assertEqual((event.kind, event.package, event.pid), ('java', PACKAGE, 42))
                    self.assertEqual(self.detector().feed(identity), None)

    def test_native_requires_attribution(self):
        detector = self.detector()
        unknown = log(101, 42, 'libc', 'Fatal signal 11 (SIGSEGV) in tid 45 (main), pid 42 (unrelated)')
        self.assertIsNone(detector.feed(unknown))
        header = log(102, 60, 'DEBUG', 'pid: 42, tid: 45, name: main  >>> com.example.queue <<<', 'F')
        signal = log(102.1, 60, 'DEBUG', 'signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0', 'F')
        self.assertIsNone(detector.feed(header))
        self.assertEqual(detector.feed(signal).kind, 'native')
        exact = log(103, 43, 'libc', 'Fatal signal 6 (SIGABRT), code -1 in tid 45 (main), pid 43 (com.example.queue)', 'F')
        self.assertEqual(detector.feed(exact).process, PACKAGE)
        mismatch = log(104, 99, 'libc', 'Fatal signal 6 (SIGABRT) in tid 45 (main), pid 43 (com.example.queue)', 'F')
        self.assertIsNone(detector.feed(mismatch))

    def test_anr_and_process_died_are_not_crashes(self):
        detector = self.detector()
        for text in ('ANR in com.example.queue', 'Process com.example.queue (pid 42) has died'):
            self.assertIsNone(detector.feed(log(101, 1, 'ActivityManager', text)))

    def test_historical_crash_is_not_new(self):
        detector = self.detector(boundary=102)
        for record in self.java(PACKAGE, start=101.9995):
            self.assertIsNone(detector.feed(record))
        header, identity = self.java(PACKAGE, start=102.002)
        self.assertIsNone(detector.feed(header))
        self.assertIsNotNone(detector.feed(identity))

    def test_old_pid_context_cannot_attribute_a_new_report(self):
        detector = self.detector()
        header, _ = self.java(PACKAGE)
        detector.feed(header)
        self.assertIsNone(detector.feed(log(130, 42, 'AndroidRuntime', 'Process: com.example.queue, PID: 42')))
        detector.feed(log(131, 60, 'DEBUG', 'pid: 42, tid: 45, name: main  >>> com.example.queue <<<', 'F'))
        detector.feed(log(131.1, 60, 'DEBUG', '*** *** *** ***', 'F'))
        self.assertIsNone(detector.feed(log(131.2, 60, 'DEBUG', 'signal 11 (SIGSEGV), code 1', 'F')))

    def test_runtime_log_header_parses_microseconds_and_replay_key_stays_stable(self):
        header, identity = self.java(PACKAGE)
        first, second = self.detector(), self.detector()
        for detector in (first, second):
            detector.feed(header)
        self.assertEqual(first.feed(identity).key, second.feed(identity).key)
        self.assertIsNone(parse_log_line('--------- beginning of crash', DEVICE))
