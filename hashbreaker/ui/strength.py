from rich import box
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..i18n import tr, choose

from ..core.audit import (
    MAX_ANALYZED_LENGTH,
    MIN_LENGTH_SINGLE_FACTOR,
    MIN_LENGTH_WITH_MFA,
    AuditResult,
    format_estimated_time,
)
from .components import MAGENTA, rounded_panel

ESTIMATE_NOTE = "Tiempos orientativos según el escenario. Sin consulta de filtraciones en línea."


def _recommendation(result: AuditResult, minimum_length: int) -> Text:
    if result.needs_change:
        return Text(tr("Conviene cambiarla"), style="bad")
    if result.length < minimum_length:
        return Text(tr("Conviene aumentar la longitud"), style="warn")
    if result.score is None:
        return Text(tr("Evaluación parcial"), style="warn")
    return Text(tr("Buena resistencia estimada. Úsala solo en una cuenta."), style="good")


def result_panel(result: AuditResult, minimum_length: int) -> Panel:
    summary = Table.grid(padding=(0, 1))
    summary.add_column(style="muted", overflow="fold")
    summary.add_column(overflow="fold")
    summary.add_row(tr("Recomendación"), _recommendation(result, minimum_length))
    summary.add_row(tr("Nivel estimado"), _strength_level(result))
    if result.length > MAX_ANALYZED_LENGTH:
        summary.add_row(tr("Alcance"), tr("Entrada larga. Se revisan señales básicas sin asignar puntuación."))
    summary.add_row(tr("En línea · 100/h"), format_estimated_time(result.online_seconds))
    summary.add_row(tr("Fuera de línea · 10.000/s"), format_estimated_time(result.estimated_seconds))
    unit = choose("carácter", "character") if result.length == 1 else choose("caracteres", "characters")
    summary.add_row(tr("Longitud"), f"{result.length} {unit}")
    summary.add_row(tr("NIST · factor único"), _length_note(result, MIN_LENGTH_SINGLE_FACTOR))
    summary.add_row(tr("NIST · con MFA"), _length_note(result, MIN_LENGTH_WITH_MFA))
    if minimum_length != MIN_LENGTH_SINGLE_FACTOR:
        summary.add_row(tr("Mínimo local"), _length_note(result, minimum_length))
    summary.add_row(tr("Composición"), ", ".join(map(tr, result.character_groups)) or tr("Sin grupos reconocidos"))
    summary.add_row(tr("Caracteres en patrones"), _pattern_coverage(result))
    summary.add_row(tr("Señales"), _finding_labels(result))

    tips: list[str] = []
    if result.length < minimum_length:
        tips.append(choose(f"Aumenta la longitud a {minimum_length} caracteres o más.", f"Use at least {minimum_length} characters."))
    tips.extend(tr(finding.advice) for finding in result.findings[:2])
    if result.score is not None and result.score < 3 and not result.findings:
        tips.append(tr("Revisa si incluye datos personales, frases conocidas o palabras asociadas a la cuenta."))
    tips.append(tr("Usa una contraseña distinta por cuenta y activa MFA cuando esté disponible."))
    return rounded_panel(tr("ANÁLISIS DE ROBUSTEZ"), Group(
        summary,
        Text(tr("\nQué mejorar"), style="bold white"),
        Text("\n".join(f"• {tip}" for tip in tips)),
        Text(tr(ESTIMATE_NOTE), style="muted"),
    ))

def _strength_level(result: AuditResult) -> Text:
    if result.score is None:
        return Text(choose(f"Sin estimación (el modelo admite hasta {MAX_ANALYZED_LENGTH} caracteres)", f"No estimate (the model supports up to {MAX_ANALYZED_LENGTH} characters)"), style="muted")
    style = ("bad", "bad", "warn", "good", "good")[result.score]
    filled = result.score
    return Text.assemble(
        ("■" * filled, style), ("□" * (4 - filled), "muted"),
        (f"  {result.score}/4 · {tr(result.rating)}", style),
    )

def _length_note(result: AuditResult, minimum: int) -> Text:
    if result.length >= minimum:
        return Text(choose(f"Alcanza el mínimo de {minimum}", f"Meets the minimum of {minimum}"), style="good")
    if minimum - result.length == 1:
        return Text(choose(f"Falta 1 para llegar a {minimum}", f"Add 1 to reach {minimum}"), style="warn")
    return Text(choose(f"Faltan {minimum - result.length} para llegar a {minimum}", f"Add {minimum - result.length} to reach {minimum}"), style="warn")

def _finding_labels(result: AuditResult) -> str:
    if result.findings:
        return " · ".join(tr(finding.label) for finding in result.findings)
    return tr("Sin señales en las comprobaciones realizadas")

def _pattern_coverage(result: AuditResult) -> str:
    if result.pattern_characters is None:
        return tr("Sin estimación")
    return choose(f"{result.pattern_characters} de {result.length}", f"{result.pattern_characters} of {result.length}")

class _Comparison:
    def __init__(self):
        self.rows = []

    def add_row(self, label, first, second):
        self.rows.append((label, first, second))

    def __rich_console__(self, console, options):
        if options.max_width < 55:
            for label, first, second in self.rows:
                yield Text(label, style="muted")
                yield Text.assemble(("A  ", "accent"), first)
                yield Text.assemble(("B  ", "accent"), second)
            return
        table = Table(box=box.ROUNDED, border_style=MAGENTA, expand=True)
        table.add_column(tr("Indicador"), style="muted")
        table.add_column(tr("A · Primera"), ratio=1, overflow="fold")
        table.add_column(tr("B · Alternativa"), ratio=1, overflow="fold")
        for row in self.rows:
            table.add_row(*row)
        yield table


def comparison_panel(first: AuditResult, second: AuditResult, minimum_length: int) -> Panel:
    table = _Comparison()
    table.add_row(tr("Recomendación"), _recommendation(first, minimum_length), _recommendation(second, minimum_length))
    table.add_row(tr("Nivel estimado"), _strength_level(first), _strength_level(second))
    table.add_row(
        tr("En línea · 100/h"),
        format_estimated_time(first.online_seconds),
        format_estimated_time(second.online_seconds),
    )
    table.add_row(
        tr("Fuera de línea · 10.000/s"),
        format_estimated_time(first.estimated_seconds),
        format_estimated_time(second.estimated_seconds),
    )
    table.add_row(tr("Longitud"), str(first.length), str(second.length))
    for label, minimum in ((tr("Factor único"), MIN_LENGTH_SINGLE_FACTOR), (tr("Con MFA"), MIN_LENGTH_WITH_MFA)):
        table.add_row(label, _length_note(first, minimum), _length_note(second, minimum))
    table.add_row(tr("Caracteres en patrones"), _pattern_coverage(first), _pattern_coverage(second))
    table.add_row(tr("Señales"), _finding_labels(first), _finding_labels(second))
    if first.score is None or second.score is None:
        conclusion = tr("La comparación de nivel requiere una estimación para ambas.")
    elif first.score == second.score:
        conclusion = tr("Mismo nivel estimado.")
    else:
        higher = "A" if first.score > second.score else "B"
        conclusion = choose(f"{higher} tiene el nivel estimado más alto.", f"{higher} has the higher estimated strength.")
    return rounded_panel(
        tr("COMPARACIÓN DE ROBUSTEZ"),
        Group(table, Text(conclusion, style="accent"), Text(tr(ESTIMATE_NOTE), style="muted")),
    )

