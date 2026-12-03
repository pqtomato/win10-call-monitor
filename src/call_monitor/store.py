"""Durable crash evidence, replay checkpoints, and the GUI's shared snapshot."""

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from .crash import CrashEvent


@dataclass(frozen=True)
class StatusSnapshot:
    heartbeat: str = ''
    collector: str = 'stopped'
    adb: str = 'unknown'
    device: str = ''
    package: str = ''
    process: str = 'unknown'
    foreground: str = 'unknown'
    observed_at: str = ''
    last_log: str = ''
    last_crash: str = ''
    mail_result: str = ''
    gap_since: str = ''
    last_gap_start: str = ''
    last_gap_end: str = ''
    detail: str = ''


class StateStore:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute('PRAGMA journal_mode = WAL')
            db.executescript('''
                CREATE TABLE IF NOT EXISTS snapshot (id INTEGER PRIMARY KEY CHECK(id = 1), body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS cursors (
                    device TEXT, package TEXT, boundary REAL NOT NULL, high REAL NOT NULL,
                    PRIMARY KEY(device, package)
                );
                CREATE TABLE IF NOT EXISTS crashes (
                    event_key TEXT PRIMARY KEY, canonical_key TEXT NOT NULL, device TEXT NOT NULL,
                    package TEXT NOT NULL, process TEXT NOT NULL, pid INTEGER NOT NULL,
                    event_time REAL NOT NULL, kind TEXT NOT NULL, summary TEXT NOT NULL,
                    source TEXT NOT NULL, local_day TEXT NOT NULL, display_time TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS crashes_identity ON crashes(device, package, pid, event_time);
                CREATE INDEX IF NOT EXISTS crashes_day ON crashes(device, package, local_day);
                CREATE TABLE IF NOT EXISTS mail (
                    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, delivery_key TEXT NOT NULL,
                    result TEXT NOT NULL, updated TEXT NOT NULL, scope TEXT NOT NULL DEFAULT '', UNIQUE(kind, delivery_key)
                );
            ''')

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=5)
        try:
            with db:
                yield db
        finally:
            db.close()

    def read_snapshot(self) -> StatusSnapshot:
        with self._db() as db:
            row = db.execute('SELECT body FROM snapshot WHERE id=1').fetchone()
            mail = db.execute('SELECT kind, result, updated FROM mail ORDER BY updated DESC, id DESC LIMIT 1').fetchone()
        body = json.loads(row[0]) if row else {}
        if mail:
            body['mail_result'] = ' · '.join(mail)
        return StatusSnapshot(**{field.name: body[field.name] for field in fields(StatusSnapshot) if field.name in body})

    def write_snapshot(self, snapshot: StatusSnapshot) -> None:
        with self._db() as db:
            db.execute('INSERT INTO snapshot VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET body=excluded.body',
                       (json.dumps(asdict(snapshot), ensure_ascii=False),))

    def read_cursor(self, device: str, package: str) -> tuple[float, float] | None:
        with self._db() as db:
            return db.execute('SELECT boundary, high FROM cursors WHERE device=? AND package=?',
                              (device, package)).fetchone()

    def write_cursor(self, device: str, package: str, boundary: float, high: float) -> None:
        with self._db() as db:
            db.execute('INSERT INTO cursors VALUES (?, ?, ?, ?) ON CONFLICT(device, package) '
                       'DO UPDATE SET boundary=excluded.boundary, high=excluded.high',
                       (device, package, boundary, high))

    def record_crash(self, event: CrashEvent, local_day: str, display_time: str,
                     mail_scope: str = '', updated: str = '') -> bool:
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM crashes WHERE event_key=?', (event.key,)).fetchone():
                return False
            canonical = event.key
            if event.kind == 'native':
                # Pair one libc line with one tombstone for the same identity and signal.
                other = db.execute('''
                    SELECT candidate.event_key FROM crashes AS candidate
                    WHERE device=? AND package=? AND process=? AND pid=? AND kind='native'
                      AND source<>? AND summary=? AND event_time BETWEEN ? AND ?
                      AND canonical_key=event_key AND NOT EXISTS (
                          SELECT 1 FROM crashes AS alias WHERE alias.canonical_key=candidate.event_key
                              AND alias.event_key<>candidate.event_key
                      )
                    ORDER BY ABS(event_time - ?) LIMIT 1
                ''', (event.device, event.package, event.process, event.pid, event.source, event.summary,
                      event.timestamp - 10, event.timestamp + 10, event.timestamp)).fetchone()
                if other:
                    canonical = other[0]
            db.execute('INSERT INTO crashes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                       (event.key, canonical, event.device, event.package, event.process, event.pid,
                        event.timestamp, event.kind, event.summary, event.source, local_day, display_time))
            if canonical == event.key and mail_scope:
                db.execute("INSERT INTO mail(kind, delivery_key, result, updated, scope) VALUES ('告警', ?, '待发送', ?, ?)",
                           (event.key, updated, mail_scope))
        return canonical == event.key

    def pending_alert(self, scope: str) -> CrashEvent | None:
        with self._db() as db:
            row = db.execute('''
                SELECT c.device, c.package, c.process, c.pid, c.event_time, c.kind, c.summary, c.source
                FROM crashes c JOIN mail m ON m.delivery_key=c.event_key
                WHERE m.kind='告警' AND m.result='待发送' AND m.scope=? ORDER BY m.id LIMIT 1
            ''', (scope,)).fetchone()
        return CrashEvent(*row) if row else None

    def start_alert(self, key: str, scope: str, updated: str) -> bool:
        with self._db() as db:
            return db.execute("UPDATE mail SET result='发送中', updated=? WHERE kind='告警' AND delivery_key=? "
                              "AND scope=? AND result='待发送'", (updated, key, scope)).rowcount == 1

    def retire_alerts(self, scope: str, updated: str) -> None:
        with self._db() as db:
            db.execute("UPDATE mail SET result='已取消（采集目标或邮件配置已变更）', updated=? "
                       "WHERE kind='告警' AND scope<>? AND result='待发送'", (updated, scope))

    def crash_stats(self, device: str, package: str, day: str) -> tuple[int, str]:
        with self._db() as db:
            count, = db.execute('SELECT COUNT(*) FROM crashes WHERE device=? AND package=? AND local_day=? '
                                'AND canonical_key=event_key', (device, package, day)).fetchone()
            latest = db.execute('SELECT display_time, process, summary FROM crashes WHERE device=? AND package=? '
                                'AND canonical_key=event_key ORDER BY event_time DESC LIMIT 1', (device, package)).fetchone()
        return count, ' · '.join(latest) if latest else ''

    def claim_mail(self, kind: str, key: str, updated: str) -> bool:
        with self._db() as db:
            return db.execute('INSERT OR IGNORE INTO mail(kind, delivery_key, result, updated) VALUES (?, ?, ?, ?)',
                              (kind, key, '发送中', updated)).rowcount == 1

    def finish_mail(self, kind: str, key: str, result: str, updated: str) -> None:
        with self._db() as db:
            db.execute('UPDATE mail SET result=?, updated=? WHERE kind=? AND delivery_key=?',
                       (result, updated, kind, key))

    def recover_mail(self, updated: str) -> None:
        with self._db() as db:
            db.execute("UPDATE mail SET result='结果未知（上次发送中断）', updated=? WHERE result='发送中'", (updated,))
