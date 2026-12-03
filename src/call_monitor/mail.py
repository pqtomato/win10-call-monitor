"""Authenticated TLS transport and the crash notification's egress policy."""

import gzip
import json
import math
import smtplib
import ssl
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.message import EmailMessage

from .config import APPROVED_POLICY, Config, SmtpConfig
from .crash import CrashEvent

_RESULT = {'sent': '服务器已接受', 'partial': '部分收件人被拒绝', 'failed': '发送失败',
           'unknown': '结果未知', 'expired': '已错过当天发送窗口'}
_ALLOWED_TAGS = {'AndroidRuntime': 'android_runtime', 'libc': 'native_runtime', 'DEBUG': 'native_debugger',
                 'ActivityManager': 'activity_manager', 'ActivityTaskManager': 'activity_task_manager'}
_MAX_ATTACHMENT_INPUT = 8 * 1024 * 1024


@dataclass(frozen=True)
class SendResult:
    state: str
    detail: str = ''

    @property
    def label(self) -> str:
        return ' · '.join(value for value in (_RESULT[self.state], self.detail) if value)


def send_message(message: EmailMessage, config: SmtpConfig, credential: str) -> SendResult:
    if not config.enabled or not credential:
        return SendResult('failed', 'SMTP 未配置或缺少凭据')
    server = None
    sending = False
    try:
        config.validate()
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if config.mode == 'ssl':
            server = smtplib.SMTP_SSL(config.host, config.port, context=context, timeout=10)
        else:
            server = smtplib.SMTP(config.host, config.port, timeout=10)
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
        server.login(config.username, credential)
        sending = True
        refused = server.send_message(message, from_addr=config.sender, to_addrs=config.recipients)
        return SendResult('partial' if refused else 'sent')
    except ssl.SSLCertVerificationError:
        return SendResult('failed', 'TLS 证书验证失败')
    except smtplib.SMTPRecipientsRefused:
        return SendResult('failed', '所有收件人被拒绝')
    except smtplib.SMTPResponseException as exc:
        return SendResult('failed', f'SMTP {exc.smtp_code}')
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        return SendResult('unknown' if sending else 'failed', type(exc).__name__)
    finally:
        if server is not None:
            try:
                server.close()
            except OSError:
                pass


def text_message(config: SmtpConfig, subject: str, body: str) -> EmailMessage:
    message = EmailMessage()
    message['Subject'] = subject
    message['From'] = config.sender
    message['To'] = ', '.join(config.recipients)
    message.set_content(body)
    return message


def _redacted_logs(cfg: Config, event: CrashEvent, logs, now: datetime) -> bytes | None:
    if not (logs and cfg.attach_logs and cfg.attachment_policy == APPROVED_POLICY and
            cfg.attachment_approval.strip() and cfg.attachment_scope == cfg.egress_scope and
            (cfg.endpoint, cfg.package) == (event.device, event.package)):
        return None
    rows = ['milliseconds_before_crash,category,priority\n']
    total = 0
    try:
        for day in (now.date() - timedelta(days=1), now.date()):
            path = logs.path_for(day)
            if not path.exists():
                continue
            with path.open('rb') as file:
                while line := file.readline(_MAX_ATTACHMENT_INPUT - total + 1):
                    total += len(line)
                    if total > _MAX_ATTACHMENT_INPUT:
                        return None
                    row = json.loads(line)
                    if row['kind'] != 'adb' or row['device'] != event.device or row['package'] != event.package:
                        continue
                    stamp = float(row['device_time'])
                    if not math.isfinite(stamp):
                        return None
                    delta = event.timestamp - stamp
                    if 0 <= delta <= 60:
                        level = row['priority']
                        if level not in ('V', 'D', 'I', 'W', 'E', 'F'):
                            return None
                        tag = _ALLOWED_TAGS.get(row['tag'])
                        if tag:
                            rows.append(f'{round(delta * 1000)},{tag},{level}\n')
        if len(rows) == 1:
            return None
        compressed = gzip.compress(''.join(rows).encode('ascii'), mtime=0)
        if len(compressed) <= cfg.attachment_limit_kib * 1024:
            return compressed
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        return None
    return None


def build_alert(cfg: Config, event: CrashEvent, logs, now: datetime) -> EmailMessage:
    when = datetime.fromtimestamp(event.timestamp).astimezone().isoformat(timespec='seconds')
    message = text_message(cfg.smtp, '叫号程序崩溃告警',
                           f'已确认崩溃\n包名：{event.package}\n进程：{event.process}\n'
                           f'发生时间：{when}\n类型：{event.kind}\n证据：{event.summary}\n')
    if attachment := _redacted_logs(cfg, event, logs, now):
        message.add_attachment(attachment, maintype='application', subtype='gzip', filename='redacted-crash.csv.gz')
    return message
