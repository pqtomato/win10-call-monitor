"""Windows DPAPI, current-user scope with UI forbidden for scheduled runs."""

import ctypes
import hashlib
from ctypes import wintypes
from pathlib import Path

from .config import atomic_write


class _Blob(ctypes.Structure):
    _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]


def _dpapi(payload: bytes, context: bytes, *, protect: bool) -> bytes:
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    local_free = ctypes.WinDLL('kernel32', use_last_error=True).LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p
    source_buffer = ctypes.create_string_buffer(payload)
    entropy_buffer = ctypes.create_string_buffer(context)
    source = _Blob(len(payload), ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    entropy = _Blob(len(context), ctypes.cast(entropy_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    output = _Blob()
    transform = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    transform.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob),
                          ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    transform.restype = wintypes.BOOL
    try:
        if not transform(ctypes.byref(source), None, ctypes.byref(entropy), None, None, 1,
                         ctypes.byref(output)):
            raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.string_at(output.data, output.size)
    finally:
        ctypes.memset(source_buffer, 0, len(source_buffer))
        if output.data:
            ctypes.memset(output.data, 0, output.size)
            local_free(output.data)


class CredentialStore:
    def __init__(self, directory: Path):
        self.directory = directory

    def _identity(self, key: str) -> tuple[Path, bytes]:
        digest = hashlib.sha256(('Win10CallMonitor:' + key).encode('utf-8')).digest()
        return self.directory / f'{digest.hex()}.dpapi', digest

    def get(self, key: str) -> str | None:
        path, context = self._identity(key)
        try:
            ciphertext = path.read_bytes()
        except FileNotFoundError:
            return None
        return _dpapi(ciphertext, context, protect=False).decode('utf-8')

    def put(self, key: str, secret: str) -> None:
        path, context = self._identity(key)
        if secret:
            atomic_write(path, _dpapi(secret.encode('utf-8'), context, protect=True))
        else:
            path.unlink(missing_ok=True)
