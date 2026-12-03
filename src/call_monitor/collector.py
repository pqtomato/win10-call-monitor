"""Independent ADB collector. It owns the stream, local logs and worker lock."""

import json
import logging
import os
import queue
import re
import sqlite3
import subprocess
import threading
import time
from dataclasses import replace
from datetime import date, datetime, timedelta
from pathlib import Path

from .adb import AdbClient
from .config import Config, load_config
from .crash import CrashDetector, parse_log_line
from .status import probe_app
from .store import StateStore, StatusSnapshot

HEARTBEAT_TIMEOUT = 60
REPLAY_SECONDS = 900
REPLAY_OVERLAP = 10
_LOG_NAME = re.compile(r'call-monitor-(\d{4}-\d{2}-\d{2})\.jsonl')


class WorkerLock:
    def __init__(self, path: Path):
        self.path = path
        self.file = None

    def __enter__(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = self.path.open('a+b')
        try:
            self.file.seek(0)
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self.file.close()
            self.file = None
            if exc.errno not in (11, 13) and getattr(exc, 'winerror', None) not in (33, 36):
                raise
            return False
        return True

    def __exit__(self, *_):
        if self.file:
            self.file.close()


class DailyLog:
    def __init__(self, directory: Path):
        self.directory = directory

    def path_for(self, local_day: date) -> Path:
        return self.directory / f'call-monitor-{local_day.isoformat()}.jsonl'

    def write(self, now: datetime, device: str, kind: str, **fields) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        row = {'time': now.isoformat(timespec='milliseconds'), 'device': device, 'kind': kind, **fields}
        with self.path_for(now.date()).open('a', encoding='utf-8', newline='\n') as file:
            file.write(json.dumps(row, ensure_ascii=False) + '\n')

    def prune(self, local_day: date, days: int) -> None:
        cutoff = local_day - timedelta(days=days - 1)
        for path in self.directory.glob('call-monitor-*.jsonl'):
            if (match := _LOG_NAME.fullmatch(path.name)) and not path.is_symlink() and path.is_file():
                try:
                    file_day = date.fromisoformat(match[1])
                except ValueError:
                    continue
                if file_day < cutoff:
                    path.unlink(missing_ok=True)


class _LogStream:
    def __init__(self, process):
        self.process = process
        self.lines: queue.Queue[str] = queue.Queue(maxsize=4096)
        self.stopped = threading.Event()
        self.ended = threading.Event()
        self.reader = threading.Thread(target=self._read, name='adb-logcat', daemon=True)
        self.reader.start()

    def _read(self) -> None:
        try:
            for line in self.process.stdout:
                while not self.stopped.is_set():
                    try:
                        self.lines.put(line, timeout=.2)
                        break
                    except queue.Full:
                        continue
                if self.stopped.is_set():
                    break
        except (OSError, ValueError):
            pass
        finally:
            self.ended.set()

    def close(self) -> None:
        self.stopped.set()
        if self.process.poll() is None:
            try:
                self.process.terminate()
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
            except ProcessLookupError:
                pass
        self.reader.join(timeout=.5)
        if not self.reader.is_alive() and hasattr(self.process.stdout, 'close'):
            self.process.stdout.close()


class Collector:
    def __init__(self, store: StateStore, logs: DailyLog, *, adb_factory=AdbClient, notifications=None):
        self.store, self.logs = store, logs
        self.adb_factory, self.notifications = adb_factory, notifications
        self.snapshot = store.read_snapshot()
        self.target = None
        self.stream = None
        self.adb = None
        self.detector = None
        self.boundary = self.high = self.log_floor = 0.0
        self.next_connect = self.next_probe = 0.0
        self.backoff = 1
        self.pruned = None
        self.next_snapshot = 0.0

    def _gap(self, now: datetime, reason: str, *, start='') -> None:
        if not self.snapshot.gap_since:
            stamp = start or now.isoformat(timespec='seconds')
            self.logs.write(now, self.snapshot.device, 'gap_open', start=stamp, reason=reason)
            self.snapshot = replace(self.snapshot, gap_since=stamp)
        self.snapshot = replace(self.snapshot, collector='waiting', process='unknown', foreground='unknown',
                                observed_at='', detail=reason)

    def _failed(self, now: datetime, tick: float, state: str, reason: str) -> None:
        self.close()
        self._gap(now, reason)
        self.snapshot = replace(self.snapshot, adb=state)
        self.next_connect = tick + self.backoff
        self.backoff = min(60, self.backoff * 2)

    def _connect(self, now: datetime, tick: float, cfg: Config) -> None:
        state = self.adb.connect()
        if state != 'online':
            self._failed(now, tick, state, '等待 ADB 重连')
            return
        device_time = self.adb.device_time()
        if device_time is None:
            self._failed(now, tick, state, '无法确定 Android 日志时间')
            return
        cursor = self.store.read_cursor(cfg.endpoint, cfg.package)
        if cursor is None:
            self.boundary = self.high = device_time
            self.store.write_cursor(cfg.endpoint, cfg.package, self.boundary, self.high)
        elif device_time < cursor[1] - 2:
            self._gap(now, 'Android 时钟回拨，重新建立日志边界')
            self.boundary = self.high = device_time
            self.store.write_cursor(cfg.endpoint, cfg.package, self.boundary, self.high)
        else:
            self.boundary, self.high = cursor
        self.log_floor = self.high
        boundary = max(self.boundary, self.high - REPLAY_OVERLAP, device_time - REPLAY_SECONDS)
        self.detector = CrashDetector(cfg.package, boundary)
        try:
            self.stream = _LogStream(self.adb.stream())
        except OSError:
            self._failed(now, tick, state, '无法启动 ADB logcat')
            return
        if self.snapshot.gap_since:
            stamp = now.isoformat(timespec='seconds')
            self.logs.write(now, cfg.endpoint, 'gap_closed', start=self.snapshot.gap_since, end=stamp,
                            reason='重新启动日志流，期间记录可能不完整')
            self.snapshot = replace(self.snapshot, gap_since='', last_gap_start=self.snapshot.gap_since,
                                    last_gap_end=stamp)
        self.snapshot = replace(self.snapshot, collector='collecting', adb=state, detail='')
        self.next_probe = tick

    def _consume(self, cfg: Config, now: datetime) -> None:
        high = self.high
        for _ in range(1024):
            try:
                line = self.stream.lines.get_nowait()
            except queue.Empty:
                break
            record = parse_log_line(line, cfg.endpoint)
            if record is None:
                continue
            if record.timestamp > self.log_floor:
                self.logs.write(now, cfg.endpoint, 'adb', package=cfg.package, device_time=record.timestamp,
                                pid=record.pid, tid=record.tid, priority=record.priority,
                                tag=record.tag, message=record.message)
                self.snapshot = replace(self.snapshot, last_log=now.isoformat(timespec='seconds'))
            if event := self.detector.feed(record):
                local_crash = datetime.fromtimestamp(event.timestamp).astimezone()
                display_time = local_crash.isoformat(timespec='seconds')
                if self.notifications:
                    added = self.notifications.crash(cfg, event, local_crash, now)
                else:
                    added = self.store.record_crash(event, local_crash.date().isoformat(), display_time)
                if added:
                    _, latest = self.store.crash_stats(cfg.endpoint, cfg.package, now.date().isoformat())
                    self.snapshot = replace(self.snapshot, last_crash=latest)
            high = max(high, record.timestamp)
        if high > self.high:
            self.high = high
            self.backoff = 1
            self.store.write_cursor(cfg.endpoint, cfg.package, self.boundary, self.high)

    def step(self, cfg: Config, now: datetime, tick: float) -> None:
        target = (cfg.adb_path, cfg.endpoint, cfg.package)
        changed = self.target != target
        if changed:
            self.close()
            old = self.snapshot
            self.target = target
            self.next_connect = tick
            self.backoff = 1
            if cfg.adb_ready:
                self.adb = self.adb_factory(cfg.adb_path, cfg.endpoint)
                _, last = self.store.crash_stats(cfg.endpoint, cfg.package, now.date().isoformat())
                same_device = (old.device, old.package) == (cfg.endpoint, cfg.package)
                self.snapshot = StatusSnapshot(device=cfg.endpoint, package=cfg.package, last_crash=last,
                                               last_log=old.last_log if same_device else '')
                if same_device and old.heartbeat:
                    self._gap(now, '后台重启或 ADB 路径变更', start=old.gap_since or old.heartbeat)
            else:
                self.snapshot = StatusSnapshot(collector='unconfigured', device=cfg.endpoint, package=cfg.package)
        retention = now.date(), cfg.retention_days
        if retention != self.pruned:
            self.logs.prune(*retention)
            self.pruned = retention
        if cfg.adb_ready:
            if self.stream is None and tick >= self.next_connect:
                self._connect(now, tick, cfg)
                changed = True
            if self.stream:
                previous = self.snapshot
                self._consume(cfg, now)
                if self.stream.ended.is_set() and self.stream.lines.empty():
                    state = self.adb.connection()
                    self._failed(now, tick, state, '日志流结束，可能存在采集缺口')
                elif tick >= self.next_probe:
                    state = self.adb.connection()
                    if state != 'online':
                        self._failed(now, tick, state, 'ADB 状态不可用，可能存在采集缺口')
                    else:
                        app = probe_app(self.adb, cfg.package)
                        # Verify that the transport stayed usable through the shell probes.
                        state = self.adb.connection()
                        if state != 'online':
                            self._failed(now, tick, state, '应用探测期间 ADB 连接中断')
                        else:
                            self.snapshot = replace(self.snapshot, process=app.process, foreground=app.foreground,
                                                    observed_at=app.observed_at)
                    self.next_probe = tick + 10
                changed = changed or self.snapshot != previous
        self.snapshot = replace(self.snapshot, heartbeat=now.isoformat(timespec='seconds'))
        if changed or tick >= self.next_snapshot:
            self.store.write_snapshot(self.snapshot)
            self.next_snapshot = tick + 2
        if self.notifications:
            self.notifications.poll_alerts(cfg, now)

    def close(self) -> None:
        if self.stream:
            self.stream.close()
            self.stream = None


def run_worker(config_path: Path, data_dir: Path, *, stop=None, adb_factory=AdbClient) -> int:
    stop = stop if stop is not None else threading.Event()
    with WorkerLock(data_dir / 'worker.lock') as acquired:
        if not acquired:
            return 2
        store = StateStore(data_dir / 'monitor.sqlite3')
        logs = DailyLog(data_dir / 'logs')
        from .report import Notifications
        notify = Notifications(store, logs, data_dir)
        collector = Collector(store, logs, adb_factory=adb_factory, notifications=notify)
        try:
            while not stop.is_set():
                now = datetime.now().astimezone()
                try:
                    config = load_config(config_path)
                except (OSError, ValueError):
                    collector.close()
                    collector.target = None
                    notify.poll_alerts(Config(), now)
                    store.write_snapshot(StatusSnapshot(heartbeat=now.isoformat(timespec='seconds'),
                                                        collector='config_error', detail='配置读取失败，请在界面重新保存'))
                else:
                    collector.step(config, now, time.monotonic())
                    notify.daily(config, collector.snapshot, datetime.now().astimezone())
                stop.wait(.25)
        except KeyboardInterrupt:
            return 0
        except (OSError, ValueError, sqlite3.Error) as exc:
            logging.error('后台采集终止：%s', type(exc).__name__)
            return 1
        finally:
            collector.close()
            snapshot = store.read_snapshot()
            store.write_snapshot(replace(snapshot, collector='stopped', adb='unknown', process='unknown',
                                         foreground='unknown'))
            notify.close()
    return 0
