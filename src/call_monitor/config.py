"""Validated per-user settings. Credentials live in a separate DPAPI store."""

import hashlib
import ipaddress
import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

PACKAGE_PATTERN = r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+'
_PACKAGE = re.compile(PACKAGE_PATTERN)
_ENDPOINT = re.compile(r'(\[[0-9a-fA-F:]+\]|[0-9.]+):([0-9]{1,5})')
_LAN = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7')))
_MAILBOX = re.compile(r'[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+')
_HOST = re.compile(r'(?:[A-Za-z0-9.-]+|[0-9a-fA-F:]+)')
APPROVED_POLICY = 'safe-metadata-v1'


@dataclass(frozen=True)
class SmtpConfig:
    host: str = ''
    port: int = 587
    mode: str = 'starttls'
    username: str = ''
    sender: str = ''
    recipients: tuple[str, ...] = ()

    @property
    def enabled(self) -> bool:
        return bool(self.host)

    @property
    def credential_key(self) -> str:
        return f'{self.mode}|{self.host.lower()}|{self.port}|{self.username}'

    def validate(self) -> None:
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError('SMTP 端口需为 1–65535')
        if self.mode not in ('starttls', 'ssl'):
            raise ValueError('SMTP 只支持 STARTTLS 或 SSL/TLS')
        if self.enabled and (not _HOST.fullmatch(self.host) or not self.username or
                             not _MAILBOX.fullmatch(self.sender) or not self.recipients):
            raise ValueError('请完整填写 SMTP 主机、账号、发件人和收件人')
        if any(not _MAILBOX.fullmatch(address) for address in self.recipients):
            raise ValueError('收件人必须填写邮箱地址')
        if any(ord(char) < 32 or ord(char) == 127 for char in self.username):
            raise ValueError('SMTP 账号不能含控制字符')


@dataclass(frozen=True)
class Config:
    adb_path: str = ''
    endpoint: str = ''
    package: str = ''
    retention_days: int = 7
    smtp: SmtpConfig = field(default_factory=SmtpConfig)
    daily_enabled: bool = False
    daily_time: str = '09:00'
    attach_logs: bool = False
    attachment_limit_kib: int = 128
    attachment_policy: str = ''
    attachment_approval: str = ''
    attachment_scope: str = ''

    @property
    def egress_scope(self) -> str:
        scope = (self.endpoint, self.package, asdict(self.smtp), self.attachment_policy,
                 self.attachment_approval, self.attachment_limit_kib)
        return hashlib.sha256(repr(scope).encode('utf-8')).hexdigest()

    @property
    def adb_ready(self) -> bool:
        return bool(self.adb_path and self.endpoint and self.package)

    def validate(self) -> None:
        if self.endpoint:
            match = _ENDPOINT.fullmatch(self.endpoint)
            if not match or not 1 <= int(match[2]) <= 65535:
                raise ValueError('ADB 目标需为内网 IP:端口，IPv6 使用 [IP]:端口')
            address = ipaddress.ip_address(match[1].strip('[]'))
            if not any(address in network for network in _LAN):
                raise ValueError('ADB 仅允许私有 IPv4 或 IPv6 ULA 地址')
            canonical = f'[{address}]' if address.version == 6 else str(address)
            if self.endpoint != f'{canonical}:{int(match[2])}':
                raise ValueError(f'请使用规范 ADB 地址 {canonical}:{int(match[2])}')
        if self.adb_path:
            path = Path(self.adb_path)
            if not path.is_absolute() or path.name.lower() != 'adb.exe' or '\0' in self.adb_path:
                raise ValueError('请选择 adb.exe 的绝对路径')
        if self.package and not _PACKAGE.fullmatch(self.package):
            raise ValueError('请输入准确的 Android 应用包名')
        if type(self.retention_days) is not int or not 1 <= self.retention_days <= 365:
            raise ValueError('日志保留天数需为 1–365')
        if not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', self.daily_time):
            raise ValueError('日报时间格式为 HH:MM，使用本机 24 小时制')
        if type(self.attachment_limit_kib) is not int or not 1 <= self.attachment_limit_kib <= 1024:
            raise ValueError('附件压缩上限需为 1–1024 KiB')
        if type(self.daily_enabled) is not bool or type(self.attach_logs) is not bool:
            raise ValueError('日报和附件开关须为布尔值')
        if self.attachment_policy not in ('', APPROVED_POLICY):
            raise ValueError('不支持该附件脱敏规则')
        self.smtp.validate()


def default_data_dir() -> Path:
    return Path(os.environ['LOCALAPPDATA']) / 'Win10CallMonitor'


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f'.{path.name}.', delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            os.replace(temporary, path)
        finally:
            file.close()
            temporary.unlink(missing_ok=True)


def load_config(path: Path) -> Config:
    try:
        values = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return Config()
    try:
        smtp = values.pop('smtp', {})
        if 'recipients' in smtp:
            if not isinstance(smtp['recipients'], list):
                raise TypeError('recipients must be a JSON array')
            smtp['recipients'] = tuple(smtp['recipients'])
        cfg = Config(smtp=SmtpConfig(**smtp), **values)
        cfg.validate()
    except (AttributeError, TypeError) as exc:
        raise ValueError('配置字段或类型无效') from exc
    return cfg


def save_config(path: Path, config: Config) -> None:
    config.validate()
    data = json.dumps(asdict(config), ensure_ascii=False, indent=2) + '\n'
    atomic_write(path, data.encode('utf-8'))
