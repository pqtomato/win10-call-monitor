import io
import json
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from call_monitor.collector import Collector, DailyLog, WorkerLock, run_worker
from call_monitor.config import Config, save_config
from call_monitor.store import StateStore

DEVICE = '192.168.250.1:5555'
PACKAGE = 'com.example.queue'
CONFIG = Config(adb_path='C:/Platform Tools/adb.exe', endpoint=DEVICE, package=PACKAGE)
NOW = datetime(2026, 10, 29, 23, 59, 59, tzinfo=timezone(timedelta(hours=8)))


class SimulatedStream:
    def __init__(self, lines):
        self.stdout = lines

    def poll(self):
        return None

    def terminate(self):
        pass

    def kill(self):
        pass

    def wait(self, timeout=None):
        return 0


class SimulatedAdb:
    def __init__(self, stdout):
        self.stdout = stdout

    def connect(self):
        return 'online'

    connection = connect

    def device_time(self):
        return NOW.timestamp()

    def stream(self):
        return SimulatedStream(self.stdout)

    def shell(self, *args):
        return None


def wait_for(check, limit=4):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(.02)
    return False


class CollectorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.logs = DailyLog(self.dir / 'logs')
        self.store = StateStore(self.dir / 'monitor.sqlite3')

    def test_reconnect_marks_gap(self):
        adb = SimulatedAdb(io.StringIO(''))
        collector = Collector(self.store, self.logs, adb_factory=lambda *_: adb)
        self.addCleanup(collector.close)
        collector.step(CONFIG, NOW, 0)
        self.assertTrue(wait_for(lambda: collector.step(CONFIG, NOW, 0) or self.store.read_snapshot().gap_since))
        self.assertEqual(self.store.read_snapshot().gap_since, NOW.isoformat(timespec='seconds'))
        hold = threading.Event()
        self.addCleanup(hold.set)

        def recovered_stream():
            hold.wait(4)
            yield from ()

        adb.stdout = recovered_stream()
        collector.step(CONFIG, NOW + timedelta(seconds=2), 2)
        self.assertEqual(self.store.read_snapshot().adb, 'online')
        self.assertEqual(self.store.read_snapshot().gap_since, '')
        self.assertEqual(self.store.read_snapshot().last_gap_end, (NOW + timedelta(seconds=2)).isoformat(timespec='seconds'))
        self.assertIn('gap_open', self.logs.path_for(NOW.date()).read_text(encoding='utf-8'))
        recovered_day = (NOW + timedelta(seconds=2)).date()
        self.assertIn('gap_closed', self.logs.path_for(recovered_day).read_text(encoding='utf-8'))

    def test_log_rotates_at_local_midnight(self):
        next_day = NOW + timedelta(seconds=1)
        self.logs.write(NOW, DEVICE, 'marker', message='today')
        self.logs.write(next_day, DEVICE, 'marker', message='tomorrow')
        first, second = (self.logs.path_for(value.date()) for value in (NOW, next_day))
        self.assertEqual(json.loads(first.read_text(encoding='utf-8'))['message'], 'today')
        self.assertEqual(json.loads(second.read_text(encoding='utf-8'))['message'], 'tomorrow')
        unrelated = self.logs.directory / 'call-monitor-not-a-date.jsonl'
        unrelated.touch()
        self.logs.prune(next_day.date(), days=1)
        self.assertFalse(first.exists())
        self.assertTrue(second.exists() and unrelated.exists())

    def test_worker_keeps_collecting_after_gui_exits(self):
        path = self.dir / 'config.json'
        save_config(path, CONFIG)
        stop = threading.Event()
        write_event = threading.Event()
        initial = time.time()

        class LiveAdb(SimulatedAdb):
            def device_time(self):
                return initial

        def stream():
            yield f'{initial + .01:.6f} 1 1 I Example: first line\n'
            if write_event.wait(4):
                yield f'{initial + .02:.6f} 1 1 I Example: after GUI exits\n'
            stop.wait(4)

        adb = LiveAdb(stream())
        worker = threading.Thread(target=run_worker, args=(path, self.dir),
                                  kwargs={'stop': stop, 'adb_factory': lambda *_: adb})
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(stop.set)
        self.assertTrue(wait_for(lambda: self.store.read_snapshot().last_log))
        view = StateStore(self.dir / 'monitor.sqlite3')
        self.assertEqual(view.read_snapshot().adb, 'online')
        del view
        write_event.set()
        log_path = self.logs.path_for(datetime.now().date())
        self.assertTrue(wait_for(lambda: 'after GUI exits' in log_path.read_text(encoding='utf-8')))
        self.assertTrue(worker.is_alive())

    def test_restart_replay_ignores_history_and_preserves_latest_confirmed_crash(self):
        def java(epoch, pid):
            return (f'{epoch:.6f} {pid} 1 E AndroidRuntime: FATAL EXCEPTION: main\n'
                    f'{epoch + .01:.6f} {pid} 1 E AndroidRuntime: Process: {PACKAGE}, PID: {pid}\n')

        baseline = NOW.timestamp()
        tape = java(baseline - 3, 39) + java(baseline + 5, 41) + java(baseline + 2, 42)

        def collect(at):
            adb = SimulatedAdb(io.StringIO(tape))
            adb.device_time = lambda: at.timestamp()
            collector = Collector(self.store, self.logs, adb_factory=lambda *_: adb)
            try:
                collector.step(CONFIG, at, 0)
                self.assertTrue(wait_for(lambda: collector.step(CONFIG, at, 0) or
                                         self.store.read_snapshot().gap_since))
            finally:
                collector.close()

        collect(NOW)
        latest = datetime.fromtimestamp(baseline + 5).astimezone()
        count, display = self.store.crash_stats(DEVICE, PACKAGE, latest.date().isoformat())
        self.assertIn(latest.isoformat(timespec='seconds'), display)
        self.assertEqual(self.store.read_snapshot().last_crash, display)
        collect(NOW + timedelta(seconds=6))
        self.assertEqual(self.store.crash_stats(DEVICE, PACKAGE, latest.date().isoformat()), (count, display))
        self.assertEqual(self.store.read_snapshot().last_crash, display)
        rows = self.logs.path_for(NOW.date()).read_text(encoding='utf-8')
        self.assertNotIn('PID: 39', rows)
        self.assertEqual(rows.count('FATAL EXCEPTION:'), 2)

    def test_second_worker_does_not_start(self):
        lock = self.dir / 'worker.lock'
        with WorkerLock(lock) as first:
            self.assertTrue(first)
            self.assertEqual(run_worker(self.dir / 'config.json', self.dir), 2)
        with WorkerLock(lock) as recovered:
            self.assertTrue(recovered)
