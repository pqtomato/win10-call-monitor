"""Operator interface. Closing it leaves the independent collector running."""

import os
import queue
import sqlite3
import subprocess
import sys
import threading
import tkinter as tk
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .adb import AdbClient
from .collector import HEARTBEAT_TIMEOUT
from .config import APPROVED_POLICY, Config, SmtpConfig, atomic_write, load_config, save_config
from .credentials import CredentialStore
from .mail import send_message, text_message
from .report import ADB, FOREGROUND, PROCESS
from .store import StateStore, StatusSnapshot

_COLLECTOR = {'stopped': '已停止', 'waiting': '等待重连', 'collecting': '采集中',
              'unconfigured': '待配置', 'config_error': '配置错误'}
_DETAILS = {
    'target': '监控目标', 'collector': '后台采集', 'adb': 'ADB 连接', 'process': '应用进程',
    'foreground': 'Android 前台', 'observed_at': '最近状态探测', 'last_log': '最近采集日志',
    'last_crash': '最近确认崩溃', 'mail_result': '最近后台邮件', 'gap': '采集缺口',
}


class MonitorWindow:
    def __init__(self, root: tk.Tk, config_path: Path, data_dir: Path):
        self.root, self.config_path, self.data_dir = root, config_path, data_dir
        self.store = StateStore(data_dir / 'monitor.sqlite3')
        self.credentials = CredentialStore(data_dir / 'credentials')
        self.inputs = {}
        self.outputs = {key: tk.StringVar(value='—') for key in _DETAILS}
        self.notice = tk.StringVar()
        self.worker = None
        self.tasks = queue.SimpleQueue()
        self.busy = False
        root.title('叫号程序闪退监控')
        root.geometry('760x570')
        root.minsize(660, 520)
        container = ttk.Frame(root, padding=16)
        container.pack(fill='both', expand=True)
        ttk.Label(container, text='叫号程序闪退监控', font=('Microsoft YaHei UI', 17, 'bold')).pack(anchor='w', pady=(0, 12))
        self.tabs = ttk.Notebook(container)
        self.tabs.pack(fill='both', expand=True)
        self._status_tab()
        self._device_tab()
        self._mail_tab()
        self._policy_tab()
        footer = ttk.Frame(container, padding=(0, 10, 0, 0))
        footer.pack(fill='x')
        ttk.Button(footer, text='保存配置', command=self.save).pack(side='right')
        ttk.Label(footer, textvariable=self.notice, wraplength=505).pack(side='left', fill='x', expand=True)
        try:
            config = load_config(config_path)
        except (OSError, ValueError):
            config = Config()
            self.notice.set('配置无法读取，请核对后重新保存。')
        self.saved_config = config
        self.populate(config)
        self.refresh()

    def _page(self, name):
        page = ttk.Frame(self.tabs, padding=18)
        page.columnconfigure(1, weight=1)
        self.tabs.add(page, text=name, padding=6)
        return page

    def _status_tab(self):
        self.status_page = self._page('运行状态')
        for row, (key, title) in enumerate(_DETAILS.items()):
            ttk.Label(self.status_page, text=title, width=16).grid(row=row, column=0, sticky='nw', pady=4)
            ttk.Label(self.status_page, textvariable=self.outputs[key], wraplength=490).grid(
                row=row, column=1, columnspan=2, sticky='w', pady=4)
        actions = ttk.Frame(self.status_page)
        actions.grid(row=len(_DETAILS), column=0, columnspan=3, sticky='w', pady=(14, 0))
        ttk.Button(actions, text='启动后台', command=self.start_worker).pack(side='left', padx=(0, 8))
        ttk.Button(actions, text='打开数据目录', command=self.open_data).pack(side='left')

    def _field(self, page, row, key, label, *, options=None, password=False):
        ttk.Label(page, text=label, width=16).grid(row=row, column=0, sticky='w', pady=6)
        var = self.inputs[key] = tk.StringVar()
        if options:
            widget = ttk.Combobox(page, textvariable=var, values=options, state='readonly')
        else:
            widget = ttk.Entry(page, textvariable=var, show='•' if password else '')
        widget.grid(row=row, column=1, sticky='ew', padx=(0, 8), pady=6)

    def _check(self, page, row, key, label):
        var = self.inputs[key] = tk.BooleanVar()
        ttk.Checkbutton(page, text=label, variable=var).grid(row=row, column=0, columnspan=3, sticky='w', pady=7)

    def _note(self, page, row, text):
        ttk.Label(page, text=text, wraplength=550).grid(row=row, column=0, columnspan=3, sticky='w', pady=8)

    def _device_tab(self):
        page = self._page('ADB 与日志')
        for row, (key, label) in enumerate((('adb_path', 'adb.exe 路径'), ('endpoint', '设备 IP:端口'),
                                            ('package', '应用包名'), ('retention_days', '日志保留天数'))):
            self._field(page, row, key, label)
        ttk.Button(page, text='浏览…', command=self.choose_adb).grid(row=0, column=2, sticky='e')
        self._note(page, 4, '填写一台已授权的内网设备。测试使用当前表单值。')
        ttk.Button(page, text='测试 ADB', command=self.test_adb).grid(row=5, column=0, columnspan=2, sticky='w')

    def _mail_tab(self):
        page = self._page('邮件与日报')
        labels = (('host', 'SMTP 主机'), ('port', 'SMTP 端口'), ('mode', '安全连接'), ('username', 'SMTP 账号'),
                  ('password', 'SMTP 密码'), ('sender', '发件邮箱'), ('recipients', '收件邮箱'), ('daily_time', '日报时间'))
        for row, (key, label) in enumerate(labels):
            self._field(page, row, key, label, options=('starttls', 'ssl') if key == 'mode' else None,
                        password=key == 'password')
        self._check(page, 8, 'daily_enabled', '启用每日状态邮件（本机时间）')
        self._note(page, 9, '收件邮箱用逗号分隔。密码留空时沿用当前账号已保存的凭据。')
        ttk.Button(page, text='发送测试邮件', command=self.test_mail).grid(row=10, column=0, sticky='w')

    def _policy_tab(self):
        page = self._page('崩溃附件')
        self._check(page, 0, 'attach_logs', '允许为崩溃邮件附加脱敏日志')
        self._field(page, 1, 'attachment_policy', '脱敏规则', options=('', APPROVED_POLICY))
        self._field(page, 2, 'attachment_approval', '现场审批编号')
        self._field(page, 3, 'attachment_limit_kib', '压缩上限（KiB）')
        self._note(page, 4, '审批需覆盖所选规则和收件邮箱。附件仅包含崩溃前最多 60 秒的固定类别、级别和相对时间。')

    def populate(self, cfg):
        for key, variable in self.inputs.items():
            if key == 'password':
                variable.set('')
            elif key == 'recipients':
                variable.set(', '.join(cfg.smtp.recipients))
            elif hasattr(cfg, key):
                variable.set(getattr(cfg, key))
            else:
                variable.set(getattr(cfg.smtp, key))

    def _text(self, key):
        return self.inputs[key].get().strip()

    def _device_settings(self):
        return Config(adb_path=self._text('adb_path'), endpoint=self._text('endpoint'), package=self._text('package'))

    def _smtp_settings(self):
        return SmtpConfig(self._text('host'), int(self._text('port')), self._text('mode'), self._text('username'),
                          self._text('sender'), tuple(x.strip() for x in self._text('recipients').split(',') if x.strip()))

    def save(self):
        try:
            device = self._device_settings()
            cfg = Config(adb_path=device.adb_path, endpoint=device.endpoint, package=device.package,
                         retention_days=int(self._text('retention_days')), smtp=self._smtp_settings(),
                         daily_enabled=self.inputs['daily_enabled'].get(), daily_time=self._text('daily_time'),
                         attach_logs=self.inputs['attach_logs'].get(), attachment_policy=self._text('attachment_policy'),
                         attachment_approval=self._text('attachment_approval'),
                         attachment_limit_kib=int(self._text('attachment_limit_kib')))
            cfg.validate()
            if cfg.attach_logs:
                if not (cfg.adb_ready and cfg.smtp.enabled and cfg.attachment_policy == APPROVED_POLICY and
                        cfg.attachment_approval):
                    raise ValueError('请填写获批的脱敏规则、现场审批编号、设备和邮件设置')
                if self.saved_config.attachment_scope != cfg.egress_scope:
                    recipients = '\n'.join(cfg.smtp.recipients)
                    if not messagebox.askyesno('确认附件审批范围',
                                               f'请确认现场已审批以下范围：\n{cfg.endpoint} · {cfg.package}\n'
                                               f'{recipients}\n\n{cfg.attachment_policy} · '
                                               f'{cfg.attachment_limit_kib} KiB', parent=self.root):
                        self.notice.set('附件审批范围尚未确认，配置未保存。')
                        return
                cfg = replace(cfg, attachment_scope=cfg.egress_scope)
            secret = self.inputs['password'].get()
            if secret and not cfg.smtp.enabled:
                raise ValueError('保存密码前请填写 SMTP 配置')
            if secret:
                self.credentials.put(cfg.smtp.credential_key, secret)
            save_config(self.config_path, cfg)
            self.saved_config = cfg
            self.inputs['password'].set('')
            self.notice.set('已保存。后台会自动读取配置。')
        except ValueError as exc:
            self.notice.set(f'无法保存：{exc}')
        except OSError:
            self.notice.set('保存失败。请检查本地目录权限和当前 Windows 账户。')

    def choose_adb(self):
        path = filedialog.askopenfilename(title='选择 adb.exe', filetypes=[('adb.exe', 'adb.exe')])
        if path:
            self.inputs['adb_path'].set(path)

    def _background(self, action):
        if self.busy:
            self.notice.set('正在执行上一个测试。')
            return
        self.busy = True
        self.notice.set('正在测试…')

        def run():
            try:
                result = action()
            except (OSError, ValueError):
                result = '测试失败，无法读取配置或凭据。'
            self.tasks.put(result)

        threading.Thread(target=run, name='gui-network-test', daemon=True).start()

    def test_adb(self):
        try:
            cfg = self._device_settings()
            cfg.validate()
            if not cfg.adb_path or not cfg.endpoint:
                raise ValueError('请先填写 adb.exe 路径和设备 IP:端口')
        except ValueError as exc:
            self.notice.set(str(exc))
            return
        self._background(lambda: f'ADB 测试：{ADB[AdbClient(cfg.adb_path, cfg.endpoint).connect()]}')

    def test_mail(self):
        try:
            cfg = self._smtp_settings()
            cfg.validate()
            if not cfg.enabled:
                raise ValueError('请先填写 SMTP 配置')
        except ValueError as exc:
            self.notice.set(str(exc))
            return
        secret = self.inputs['password'].get()

        def send():
            password = secret or self.credentials.get(cfg.credential_key)
            message = text_message(cfg, '叫号监控测试邮件', '这是一封由界面主动发起的连接测试邮件。')
            return f'测试邮件：{send_message(message, cfg, password or "").label}'

        self._background(send)

    def start_worker(self):
        if self.worker and self.worker.poll() is None:
            self.notice.set('后台已启动。')
            return
        if getattr(sys, 'frozen', False):
            command = [str(Path(sys.executable).with_name('CallMonitorWorker.exe'))]
        else:
            command = [sys.executable, '-m', 'call_monitor', 'worker']
        try:
            self.worker = subprocess.Popen([*command, '--data-dir', str(self.data_dir)],
                                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL,
                                           creationflags=subprocess.CREATE_NO_WINDOW)
            self.notice.set('已请求启动后台。')
        except OSError:
            self.notice.set('后台启动失败，请检查目录内的后台入口。')

    def open_data(self):
        try:
            os.startfile(self.data_dir)
        except OSError:
            self.notice.set('无法打开数据目录。')

    def refresh(self):
        try:
            self.render(self.store.read_snapshot())
        except (sqlite3.Error, OSError, ValueError):
            self.render(StatusSnapshot(collector='config_error', detail='无法读取后台状态'))
        try:
            self.notice.set(self.tasks.get_nowait())
            self.busy = False
        except queue.Empty:
            pass
        if self.worker and self.worker.poll() is not None:
            if self.worker.returncode not in (0, 2):
                self.notice.set(f'后台退出，退出码 {self.worker.returncode}。')
            self.worker = None
        self.root.after(1000, self.refresh)

    def render(self, snapshot):
        stale = not snapshot.heartbeat or (datetime.now().astimezone() - datetime.fromisoformat(
            snapshot.heartbeat)).total_seconds() > HEARTBEAT_TIMEOUT
        configured = bool(snapshot.device and snapshot.package)
        state = _COLLECTOR.get(snapshot.collector, '未知')
        if stale and snapshot.heartbeat and snapshot.collector != 'stopped':
            state = '已停止（心跳过期）'
        elif snapshot.collector == 'stopped' and not configured and not self.saved_config.adb_ready:
            state = '待配置'
        live = not stale and snapshot.collector != 'stopped'
        reachable = live and snapshot.adb == 'online'
        gap = (f'{snapshot.gap_since} 起，尚未恢复' if snapshot.gap_since else
               f'{snapshot.last_gap_start} → {snapshot.last_gap_end}' if snapshot.last_gap_end else '')
        values = {'target': ' · '.join(part for part in (snapshot.device, snapshot.package) if part),
                  'collector': f'{state} · {snapshot.detail}' if live and snapshot.detail else state,
                  'adb': ADB.get(snapshot.adb if live else 'unknown', '未知'),
                  'process': PROCESS.get(snapshot.process if reachable else 'unknown', '未知'),
                  'foreground': FOREGROUND.get(snapshot.foreground if reachable else 'unknown', '未知'),
                  'observed_at': snapshot.observed_at if live else '', 'last_log': snapshot.last_log,
                  'last_crash': snapshot.last_crash, 'mail_result': snapshot.mail_result, 'gap': gap}
        for key, value in values.items():
            self.outputs[key].set(value or '—')


def launch_gui(config_path: Path, data_dir: Path, *, smoke=False) -> int:
    if smoke and config_path.exists():
        raise ValueError('GUI smoke requires an unconfigured data directory')
    root = tk.Tk()
    view = MonitorWindow(root, config_path, data_dir)
    if smoke:
        result = 1

        def check():
            nonlocal result
            try:
                assert root.winfo_viewable()
                assert view.outputs['collector'].get() == '待配置'
                assert view.outputs['adb'].get() == '未知'
                for tab in (1, 2, 3, 0):
                    view.tabs.select(tab)
                    root.update_idletasks()
                    assert root.nametowidget(view.tabs.tabs()[tab]).winfo_viewable()
                atomic_write(data_dir / 'gui-smoke.txt', 'GUI SMOKE OK: 待配置 | 未知\n'.encode('utf-8'))
                result = 0
            finally:
                root.destroy()

        root.after(700, check)
        root.mainloop()
        return result
    root.mainloop()
    return 0
