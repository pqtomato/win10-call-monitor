# -*- mode: python ; coding: utf-8 -*-
import os
import platform
import struct
from pathlib import Path

if os.name != 'nt' or struct.calcsize('P') != 8 or platform.machine().upper() != 'AMD64':
    raise RuntimeError('Build this distribution with Windows x64 Python')

packaging = Path(SPECPATH)
source = packaging.parent / 'src'
readme = packaging.parent / 'README.md'

gui = Analysis([str(packaging / 'gui_entry.py')], pathex=[str(source)], binaries=[], datas=[],
               hiddenimports=[], hookspath=[], runtime_hooks=[], excludes=[], noarchive=False)
worker = Analysis([str(packaging / 'worker_entry.py')], pathex=[str(source)], binaries=[], datas=[],
                  hiddenimports=[], hookspath=[], runtime_hooks=[], excludes=['tkinter'], noarchive=False)

gui_exe = EXE(PYZ(gui.pure), gui.scripts, [], exclude_binaries=True, name='CallMonitor',
              console=False, upx=False, contents_directory='_internal')
worker_exe = EXE(PYZ(worker.pure), worker.scripts, [], exclude_binaries=True, name='CallMonitorWorker',
                 console=True, upx=False, contents_directory='_internal')

bundle = COLLECT(gui_exe, worker_exe, gui.binaries, worker.binaries, gui.datas, worker.datas,
                 strip=False, upx=False, name='Win10CallMonitor')

# Keep the operator guide next to the executables, outside _internal.
from shutil import copy2
copy2(readme, Path(DISTPATH) / 'Win10CallMonitor' / 'README.md')
