from __future__ import annotations

import json
import math
import os
import signal
import subprocess
import sys
import time
from collections import deque
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event, Thread
from typing import Any, Callable

from .sessions import SessionState

from ..i18n import tr, use_saved_language


_PROTOCOL_VERSION = "1"
_SHUTDOWN_SECONDS = 5
_EVENT_LIMIT = 1024 * 1024


class NativeCancelled(RuntimeError):
    """Cancellation ended without a checkpoint."""


def binary_path() -> Path:
    return Path(__file__).resolve().parents[2] / "engine" / "hashbreaker-core.exe"


def engine_problem() -> str | None:
    executable = binary_path()
    try:
        built = executable.stat().st_mtime_ns
        engine_dir = executable.parent
        sources = [*engine_dir.glob("*.cpp"), *engine_dir.glob("*.hpp"), engine_dir / "build.cmd"]
        if any(source.stat().st_mtime_ns > built for source in sources):
            return "El motor C++ necesita recompilarse. Ejecuta setup.cmd."
        if not (engine_dir / "kernels" / "hashbreaker.cl").is_file():
            return "Falta el archivo de kernels OpenCL en engine\\kernels."
        version = subprocess.run(
            [str(executable), "--protocol-version"], stdin=subprocess.DEVNULL, capture_output=True,
            timeout=3, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return "El motor C++ está ausente o es incompatible. Ejecuta setup.cmd."
    if version.stdout.strip() != _PROTOCOL_VERSION.encode("ascii"):
        return "La versión del motor C++ no coincide con HashBreaker. Ejecuta setup.cmd."
    return None


def _session_command(session: SessionState, target_file: Path) -> list[str]:
    options = session.attack_options
    command = [
        str(binary_path()), "--mode", session.mode_name, "--attack", session.attack_name,
        "--backend", session.backend, "--hashfile", str(target_file), "--skip", str(session.next_index),
    ]
    if session.attack_name in ("wordlist", "hybrid-prefix", "hybrid-suffix"):
        command.extend(("--wordlist", str(options["wordlist"])))
        if options.get("rules"):
            command.extend(("--rules", str(options["rules"])))
        if session.attack_name != "wordlist":
            command.extend(("--mask", str(options["mask"])))
    elif session.attack_name == "mask":
        command.extend(("--mask", str(options["mask"])))
    elif session.attack_name == "combinator":
        command.extend(("--left", str(options["left"]), "--right", str(options["right"])))
        if options.get("reverse"):
            command.append("--reverse")
    for code, charset in options.get("custom", {}).items():
        command.extend((f"--custom{code}", str(charset)))
    return command


def _read_event(line: bytes) -> dict[str, Any]:
    try:
        event = json.loads(line.decode("utf-8"))
    except (ValueError, UnicodeError) as error:
        raise RuntimeError(tr("El motor devolvió un evento que no se pudo leer.")) from error
    if not isinstance(event, dict):
        raise RuntimeError(tr("El motor devolvió un evento que no se pudo leer."))
    kind = event.get("type")
    text_fields = {
        "backend": ("name",), "error": ("message",), "match": ("target", "candidate"),
        "progress": ("backend",), "done": ("state",),
    }
    if not isinstance(kind, str) or kind not in text_fields or any(
        not isinstance(event.get(key), str) for key in text_fields[kind]
    ):
        raise RuntimeError(tr("El motor devolvió un tipo de evento desconocido o inválido."))
    integer_fields = ("tested", "total", "remaining", "threads") if kind == "progress" else (
        ("tested",) if kind == "done" else ()
    )
    if any(type(event.get(key)) is not int or not 0 <= event[key] < 2**64 for key in integer_fields):
        raise RuntimeError(tr("El motor devolvió valores de progreso inválidos."))
    for key in (("rate",) if kind == "progress" else ("elapsed",) if "elapsed" in event else ()):
        value = event.get(key)
        if type(value) not in (int, float) or not 0 <= value <= sys.float_info.max or not math.isfinite(value):
            raise RuntimeError(tr("El motor devolvió una medición inválida."))
    if kind == "done" and event["state"] not in {"complete", "paused", "exhausted"}:
        raise RuntimeError(tr("El motor devolvió un estado final inválido."))
    return event


def _run(
    command: list[str],
    on_event: Callable[[dict[str, Any]], None],
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> int:
    executable = Path(command[0])
    if not executable.is_file():
        raise FileNotFoundError(tr("No está compilado el motor C++. Ejecuta engine\\build.cmd desde un x64 Native Tools Command Prompt de Visual Studio."))
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=flags,
    )
    lines: Queue[bytes | Exception | None] = Queue(maxsize=256)
    diagnostic_tail: deque[bytes] = deque(maxlen=4)
    closing = Event()

    def enqueue(item: bytes | Exception | None) -> None:
        while not closing.is_set():
            try:
                lines.put(item, timeout=0.1)
                return
            except Full:
                continue

    def read_output() -> None:
        assert process.stdout is not None
        try:
            with process.stdout as stream:
                while not closing.is_set() and (line := stream.readline(_EVENT_LIMIT + 1)):
                    if len(line) > _EVENT_LIMIT:
                        raise RuntimeError(tr("Un evento del motor supera el tamaño permitido."))
                    enqueue(line)
        except Exception as error:
            enqueue(error)
        finally:
            enqueue(None)

    def drain_diagnostics() -> None:
        assert process.stderr is not None
        with process.stderr as stream:
            while chunk := stream.read1(4096):
                diagnostic_tail.append(chunk)

    output = Thread(target=read_output, name="hashbreaker-output", daemon=True)
    diagnostics = Thread(target=drain_diagnostics, name="hashbreaker-diagnostics", daemon=True)
    output.start()
    diagnostics.start()

    got_done = False
    failure = None
    cancel_deadline = None
    exit_deadline = None
    try:
        while True:
            if cancel_deadline is not None and time.monotonic() >= cancel_deadline:
                raise NativeCancelled(tr("El motor no confirmó el cierre. Se conservó el último avance confirmado."))
            if exit_deadline is not None and time.monotonic() >= exit_deadline:
                raise RuntimeError(tr("El motor informó el final, pero mantuvo abierta la comunicación."))
            try:
                if not got_done and cancel_deadline is None and cancel_requested is not None and cancel_requested():
                    raise KeyboardInterrupt
                line = lines.get(timeout=0.1)
            except Empty:
                continue
            except KeyboardInterrupt:
                if cancel_deadline is not None:
                    raise NativeCancelled(tr("Se interrumpió la espera de cierre del motor.")) from None
                cancel_deadline = time.monotonic() + _SHUTDOWN_SECONDS
                try:
                    process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
                except (OSError, ValueError) as error:
                    raise NativeCancelled(tr("El motor no pudo recibir la solicitud de pausa.")) from error
                continue
            if line is None:
                break
            if isinstance(line, Exception):
                raise line
            if not line.strip():
                continue
            if got_done:
                raise RuntimeError(tr("El motor siguió enviando eventos después de terminar."))
            event = _read_event(line)
            if event["type"] == "error":
                failure = event["message"]
            if event["type"] == "done":
                got_done = True
                exit_deadline = time.monotonic() + _SHUTDOWN_SECONDS
            on_event(event)
        try:
            return_code = process.wait(timeout=_SHUTDOWN_SECONDS)
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(tr("El motor cerró la comunicación sin terminar.")) from error
        diagnostics.join(timeout=0.5)
        stderr = b"".join(diagnostic_tail).decode("utf-8", errors="replace").strip()
        if failure or return_code:
            if failure is None and cancel_deadline is not None:
                raise NativeCancelled(tr("El motor cerró sin confirmar la pausa."))
            raise RuntimeError(failure or stderr or tr("El motor nativo terminó con código {code}").format(code=return_code))
        if not got_done:
            if cancel_deadline is not None:
                raise NativeCancelled(tr("El motor cerró sin confirmar la pausa."))
            raise RuntimeError(stderr or tr("El motor nativo terminó sin evento final"))
        return return_code
    finally:
        closing.set()
        if process.poll() is None:
            try:
                process.kill()
                process.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                pass
        output.join(timeout=0.5)
        diagnostics.join(timeout=0.5)


def run_session(
    session: SessionState,
    target_file: Path,
    on_event: Callable[[dict[str, Any]], None],
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> int:
    if problem := engine_problem():
        raise RuntimeError(tr(problem))
    return _run(_session_command(session, target_file), on_event, cancel_requested=cancel_requested)


def run_benchmark(
    mode_name: str,
    backend: str,
    count: int,
    on_event: Callable[[dict[str, Any]], None],
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> int:
    if problem := engine_problem():
        raise RuntimeError(tr(problem))
    command = [str(binary_path()), "--mode", mode_name, "--backend", backend, "--benchmark", "--count", str(count)]
    return _run(command, on_event, cancel_requested=cancel_requested)


if __name__ == "__main__":
    use_saved_language()
    problem = engine_problem()
    if problem:
        print(tr(problem))
        raise SystemExit(1)
