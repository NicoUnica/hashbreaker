from datetime import datetime
from typing import Sequence

from ..i18n import tr, choose, display_number

from rich import box
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..core.hashing import MODES
from ..core.sessions import SessionSummary
from .components import rounded_panel


SESSION_LABELS = {
    "new": "Nueva", "running": "Marcada en curso", "complete": "Completa",
    "exhausted": "Terminada", "paused": "Pausada", "error": "Error",
}
JOB_LABELS = {
    "wordlist": "Lista de palabras",
    "mask": "Patrón por posiciones",
    "combinator": "Combinación",
    "hybrid-suffix": "Lista + sufijo",
    "hybrid-prefix": "Prefijo + lista",
}


def session_page_size(width: int, height: int) -> int:
    # Reserve space for headers, alerts and input.
    lines_per_row = 1 if width >= 80 else 2
    return max(1, min(20, (height - 11) // lines_per_row))


def session_page(
    rows: Sequence[SessionSummary], *, offset: int, count: int, prefix: str, damaged: int, width: int,
) -> Panel:
    detailed = width >= 80
    table = Table(box=box.SIMPLE_HEAD, padding=(0, 1), pad_edge=False, expand=True)
    table.add_column("ID" if detailed else tr("ID / estado"), width=12, no_wrap=True)
    if detailed:
        table.add_column(tr("Formato / trabajo"), min_width=17, ratio=1, no_wrap=True)
        table.add_column(tr("Estado"), width=10, no_wrap=True)
        table.add_column(tr("Probados"), width=9, justify="right", no_wrap=True)
        table.add_column(tr("Actualizada"), width=16, no_wrap=True)
    else:
        table.add_column(tr("Formato / trabajo"), ratio=1, no_wrap=True)

    for session in rows:
        state = tr("Registrada" if session.state == "running" else SESSION_LABELS[session.state])
        mode = tr(MODES[session.mode_name].label)
        job = tr(JOB_LABELS[session.attack_name])
        if detailed:
            updated = datetime.fromisoformat(session.updated_at).astimezone()
            table.add_row(
                Text(session.session_id, style="accent"),
                Text(f"{mode} / {job}"),
                state,
                display_number(session.next_index),
                updated.strftime("%d/%m/%Y %H:%M"),
            )
        else:
            table.add_row(
                Text.assemble((session.session_id, "accent"), "\n", state),
                Text(f"{mode}\n{job}"),
            )

    if rows:
        first = offset + 1
        last = offset + len(rows)
        visible = f"{first}-{last}" if first != last else str(first)
        listing = choose(f"{visible} de {count}", f"{visible} of {count}")
        if prefix:
            listing += f" · ID: {prefix}"
        contents = [Text(listing, no_wrap=True, overflow="ellipsis"), table]
    else:
        contents = [Text(tr("No hay coincidencias.") if prefix else tr("No hay sesiones guardadas."))]
    if damaged:
        alert = tr("1 sesión ilegible") if damaged == 1 else choose(f"{damaged} sesiones ilegibles", f"{damaged} unreadable sessions")
        contents.append(Text(alert, style="warn"))
    return rounded_panel(tr("SESIONES"), Group(*contents))
