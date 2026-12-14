from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Callable

from .local_storage import exclusive_access
from .native_backend import NativeCancelled, run_session
from .sessions import SessionState, load_session, session_path, verify_input_stamps

from ..i18n import tr


@dataclass(frozen=True)
class SessionOutcome:
    session: SessionState
    elapsed: float
    message: str | None = None
    cleanup_warning: str | None = None


def execute_session(
    job: SessionState | str,
    on_event: Callable[[dict[str, Any]], None],
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> SessionOutcome:
    path = session_path(job) if isinstance(job, str) else job.path
    with exclusive_access(path):
        session = load_session(job) if isinstance(job, str) else job
        pending = [line for line in session.target_lines if line not in session.cracked]
        if not pending:
            session.state = "complete"
            session.save()
            return SessionOutcome(session, 0)

        started = time.monotonic()
        try:
            stamps = session.verify_inputs(cancel_requested=cancel_requested)
        except KeyboardInterrupt:
            session.state = "paused"
            session.save()
            return SessionOutcome(session, time.monotonic() - started, tr("Se conservó el último avance confirmado."))
        confirmed = session.next_index
        pending_targets = set(pending)
        finished: dict[str, Any] | None = None
        session.state = "running"
        session.save()

        def checkpoint() -> None:
            verify_input_stamps(stamps)
            session.save()

        def handle_event(event: dict[str, Any]) -> None:
            nonlocal confirmed, finished
            kind = event["type"]
            if kind == "match":
                target = event["target"]
                if target not in pending_targets:
                    raise RuntimeError(tr("El motor informó un resultado que no corresponde a esta sesión."))
                session.cracked[target] = event["candidate"]
                checkpoint()
            elif kind == "done":
                finished = event
            elif kind == "progress":
                session.next_index = max(session.next_index, event["tested"])
                if session.next_index - confirmed >= 10_000:
                    checkpoint()
                    confirmed = session.next_index
            on_event(event)

        message = None
        cleanup_warning = None
        target_file = None
        try:
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", prefix=session.session_id + "-",
                suffix=".targets.tmp", dir=path.parent, delete=False,
            ) as stream:
                target_file = Path(stream.name)
                stream.write("\n".join(pending) + "\n")
            if cancel_requested is not None and cancel_requested():
                raise NativeCancelled(tr("Se conservó el último avance confirmado."))
            run_session(session, target_file, handle_event, cancel_requested=cancel_requested)
            if finished is None:
                raise RuntimeError(tr("El motor cerró sin confirmar cómo terminó el trabajo."))
            if finished["state"] == "complete" and pending_targets.difference(session.cracked):
                raise RuntimeError(tr("El motor indicó que terminó, pero faltaban resultados."))
            session.state = finished["state"]
            session.next_index = max(session.next_index, finished["tested"])
        except (NativeCancelled, KeyboardInterrupt) as error:
            session.state = "paused"
            message = str(error) or tr("Se conservó el último avance confirmado.")
        except (RuntimeError, ValueError, OSError) as error:
            session.state = "error"
            message = str(error)
        finally:
            if target_file is not None:
                try:
                    target_file.unlink(missing_ok=True)
                except OSError:
                    cleanup_warning = tr("No se pudo retirar el archivo temporal {filename}.").format(filename=target_file.name)

        if stamps:
            try:
                verify_input_stamps(stamps)
            except (OSError, ValueError):
                raise ValueError(tr("Las entradas cambiaron. Se mantuvo la última sesión guardada.")) from None
        session.save()
        return SessionOutcome(session, time.monotonic() - started, message, cleanup_warning)
