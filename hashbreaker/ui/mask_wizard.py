from __future__ import annotations

from typing import TYPE_CHECKING

from rich.align import Align
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table
from rich.text import Text

from ..core.patterns import PATTERN_CLASSES, compile_pattern
from ..i18n import choose, display_number, tr
from .components import heading

if TYPE_CHECKING:
    from rich.console import Console


def run_mask_wizard(console: Console) -> tuple[str, dict] | None:
    console.print(Align.center(heading(tr("Asistente de máscaras"), console)))
    console.print()
    console.print(tr("Este asistente te ayudará a crear una máscara para tu ataque."))
    console.print(tr("Responde las preguntas sobre la contraseña que buscas.\n"))
    
    starts_upper = Confirm.ask(tr("¿Empieza con letra mayúscula?"), default=False, console=console)
    ends_numbers = Confirm.ask(tr("¿Termina con números?"), default=False, console=console)
    
    num_digits = 0
    if ends_numbers:
        num_digits = IntPrompt.ask(
            tr("¿Cuántos dígitos al final?"),
            default=2,
            console=console
        )
        if num_digits < 1 or num_digits > 10:
            console.print(tr("[warn]Valor no válido. Se usará 2.[/warn]"))
            num_digits = 2
    
    has_symbols = Confirm.ask(tr("¿Contiene símbolos especiales?"), default=False, console=console)
    
    min_length = IntPrompt.ask(tr("Longitud mínima"), default=8, console=console)
    max_length = IntPrompt.ask(tr("Longitud máxima"), default=12, console=console)
    
    if min_length < 1:
        min_length = 1
    if max_length < min_length:
        max_length = min_length
    if max_length > 20:
        console.print(tr("[warn]La longitud se ha limitado a 20.[/warn]"))
        max_length = 20
    
    mask_parts = []
    
    if starts_upper:
        mask_parts.append("?+")
    else:
        mask_parts.append("?_")
    
    middle_length = min_length - len(mask_parts) - num_digits
    if middle_length < 0:
        middle_length = 0
    
    if has_symbols:
        for _ in range(middle_length):
            mask_parts.append("?-")
    else:
        for _ in range(middle_length):
            mask_parts.append("?_")
    
    for _ in range(num_digits):
        mask_parts.append("?#")
    
    suggested_mask = "".join(mask_parts)
    
    try:
        compiled = compile_pattern(suggested_mask, min_length)
        
        keyspace = 1
        for char in suggested_mask:
            if char == "?":
                continue
            if char in PATTERN_CLASSES:
                _, count, _ = PATTERN_CLASSES[char]
                if keyspace > 10**15 // count:
                    keyspace = 10**20
                    break
                keyspace *= count
        
        if keyspace < 1_000:
            keyspace_str = str(keyspace)
        elif keyspace < 1_000_000:
            keyspace_str = f"{keyspace/1_000:.1f}K"
        elif keyspace < 1_000_000_000:
            keyspace_str = f"{keyspace/1_000_000:.1f}M"
        elif keyspace < 1_000_000_000_000:
            keyspace_str = f"{keyspace/1_000_000_000:.1f}B"
        elif keyspace < 10**15:
            keyspace_str = f"{keyspace/10**12:.1f}T"
        else:
            import math
            exponent = int(math.log10(keyspace))
            keyspace_str = f"10^{exponent}"
        
    except ValueError as e:
        console.print(f"[warn]{e}[/warn]")
        return None
    
    console.print()
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column(style="muted")
    table.add_column(style="white")
    
    table.add_row(tr("Máscara sugerida"), f"[accent]{suggested_mask}[/accent]")
    table.add_row(tr("Longitud"), f"{min_length}" + (f"-{max_length}" if max_length > min_length else ""))
    table.add_row(tr("Combinaciones estimadas"), keyspace_str)
    
    if keyspace < 1_000_000_000:
        eta_seconds = keyspace / 100_000_000
        if eta_seconds < 1:
            eta_str = "< 1 " + tr("segundo")
        elif eta_seconds < 60:
            eta_str = f"~{int(eta_seconds)} " + (tr("segundo") if int(eta_seconds) == 1 else tr("segundos"))
        elif eta_seconds < 3600:
            eta_str = f"~{int(eta_seconds/60)} " + (tr("minuto") if int(eta_seconds/60) == 1 else tr("minutos"))
        else:
            eta_str = "~" + display_number(eta_seconds/3600, ".1f") + " " + (tr("hora") if round(eta_seconds/3600, 1) == 1 else tr("horas"))
        table.add_row(tr("Tiempo estimado"), eta_str + " " + tr("(CPU típica: 100M/s)"))
    
    console.print(table)
    console.print()
    
    action = Prompt.ask(
        tr("¿Usar esta máscara?"),
        choices=["s", "e", "n"],
        default="s",
        console=console,
        show_choices=True
    )
    
    if action == "n":
        return None
    
    if action == "e":
        edited = Prompt.ask(tr("Edita la máscara"), default=suggested_mask, console=console)
        try:
            compiled = compile_pattern(edited, min_length)
            suggested_mask = edited
        except ValueError as e:
            console.print(f"[warn]{e}[/warn]")
            return None
    
    custom = {}
    
    return (suggested_mask, custom)
