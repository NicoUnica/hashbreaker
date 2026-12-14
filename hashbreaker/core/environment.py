from __future__ import annotations

import os
import platform
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..i18n import tr
from .config import data_directory

try:
    import psutil
except ImportError:
    psutil = None


@dataclass(frozen=True)
class HostMetrics:
    uptime: str
    cpu_percent: str
    memory_percent: str


def collect_metrics(started_at: float, include_system: bool = True) -> HostMetrics:
    elapsed = max(0, int(time.monotonic() - started_at))
    hours, remainder = divmod(elapsed, 3600)
    minutes, seconds = divmod(remainder, 60)
    if not include_system or psutil is None:
        cpu = memory = tr("N/D")
    else:
        try:
            cpu = f"{psutil.cpu_percent(interval=None):.0f}%"
        except (OSError, psutil.Error):
            cpu = tr("N/D")
        try:
            memory = f"{psutil.virtual_memory().percent:.0f}%"
        except (OSError, psutil.Error):
            memory = tr("N/D")
    return HostMetrics(
        uptime=f"{hours:02}:{minutes:02}:{seconds:02}",
        cpu_percent=cpu,
        memory_percent=memory,
    )


@dataclass(frozen=True)
class EnvironmentReport:
    operating_system: str
    architecture: str
    python_version: str
    opencl_hint: str
    local_data_directory: str


def _opencl_loader() -> Path:
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    return windir / "System32" / "OpenCL.dll"


def inspect_environment() -> EnvironmentReport:
    if platform.system() == "Windows":
        opencl_loader = _opencl_loader()
        opencl_hint = "OpenCL.dll disponible; el motor comprobará GPU y controlador al iniciar." if opencl_loader.is_file() else "No se encontró OpenCL.dll; instala o actualiza el controlador de la GPU."
    else:
        opencl_hint = "El backend OpenCL de HashBreaker está preparado para Windows."
    return EnvironmentReport(
        operating_system=f"{platform.system()} {platform.release()}",
        architecture=platform.machine(),
        python_version=sys.version.split()[0],
        opencl_hint=opencl_hint,
        local_data_directory=str(data_directory()),
    )


def detect_opencl_gpu(*, check_cancelled: Callable[[], None] | None = None) -> str | None:
    """Isolate driver discovery and limit its runtime."""
    if os.name != "nt":
        return None
    try:
        with subprocess.Popen(
            [sys.executable, "-B", "-E", "-X", "utf8", "-m", "hashbreaker.core.environment"],
            cwd=Path(__file__).resolve().parents[2],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            creationflags=subprocess.CREATE_NO_WINDOW,
        ) as probe:
            deadline = time.monotonic() + 5
            try:
                while (remaining := deadline - time.monotonic()) > 0:
                    if check_cancelled is not None:
                        check_cancelled()
                    try:
                        output, _ = probe.communicate(timeout=min(remaining, 0.1))
                    except subprocess.TimeoutExpired:
                        continue
                    return (output.strip() or None) if probe.returncode == 0 else None
            finally:
                if probe.poll() is None:
                    probe.kill()
    except OSError:
        return None
    return None


def _read_opencl_gpu() -> str | None:
    """Query OpenCL without creating a compute context."""
    import ctypes as ct

    load_library_search_system32 = 0x00000800
    try:
        loader = ct.WinDLL("OpenCL.dll", winmode=load_library_search_system32)
        get_platforms = loader.clGetPlatformIDs
        get_devices = loader.clGetDeviceIDs
        get_info = loader.clGetDeviceInfo
    except (OSError, AttributeError):
        return None

    handle = ct.c_void_p
    uint = ct.c_uint32
    get_platforms.argtypes = [uint, ct.POINTER(handle), ct.POINTER(uint)]
    get_devices.argtypes = [handle, ct.c_uint64, uint, ct.POINTER(handle), ct.POINTER(uint)]
    get_info.argtypes = [handle, uint, ct.c_size_t, ct.c_void_p, ct.POINTER(ct.c_size_t)]
    count = uint()
    if get_platforms(0, None, ct.byref(count)) != 0 or count.value == 0:
        return None
    platforms = (handle * count.value)()
    if get_platforms(count.value, platforms, None) != 0:
        return None

    gpu_device_type = 1 << 2
    device_name = 0x102B
    for platform_id in platforms:
        device = handle()
        if get_devices(platform_id, gpu_device_type, 1, ct.byref(device), None) != 0:
            continue
        size = ct.c_size_t()
        if get_info(device, device_name, 0, None, ct.byref(size)) == 0 and 0 < size.value <= 4096:
            name = ct.create_string_buffer(size.value)
            if get_info(device, device_name, size.value, name, None) == 0:
                return name.value.decode("utf-8", errors="replace").strip() or "OpenCL GPU"
        return "OpenCL GPU"
    return None


if __name__ == "__main__":
    print(_read_opencl_gpu() or "")
