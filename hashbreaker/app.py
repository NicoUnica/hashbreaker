from __future__ import annotations

import getpass
import math
import os
import re
import subprocess
import sys
import time
import warnings
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from copy import copy
from pathlib import Path
from statistics import median
from threading import Timer
from typing import Any, Literal

from . import __version__
from .i18n import choose, display_number, set_language, tr, use_saved_language

from rich import box
from rich.align import Align
from rich.console import Console, Group, RenderableType
from rich.control import Control
from rich.live import Live
from rich.panel import Panel
from rich.prompt import Prompt
from rich.rule import Rule
from rich.spinner import Spinner
from rich.status import Status
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from .core.audit import AuditResult, inspect_password
from .core.benchmark import OPERATIONS_PER_ROUND, ROUNDS, compare_devices
from .core.checksums import FileChangedError, hash_file, parse_checksum
from .core.config import Settings, load_settings
from .core.environment import collect_metrics, detect_opencl_gpu, inspect_environment
from .core.hashing import MODES, HashTarget, parse_target, target_label
from .core.native_backend import engine_problem
from .core.patterns import MAX_PATTERN_POSITIONS, PATTERN_CLASSES, compile_pattern
from .core.session_runner import execute_session
from .core.sessions import SessionState, list_sessions, migrate_saved_sessions
from .core.store import append_history
from .terminal import ConsoleInputError, EscapeRequest, ReturnToMenu, TerminalConsole, windows_virtual_terminal
from .ui.components import MAGENTA, heading as render_heading, rounded_panel as _rounded
from .ui.sessions import JOB_LABELS, SESSION_LABELS, session_page, session_page_size
from .ui.reports import read_report
from .ui.preferences import edit_settings
from .ui.strength import comparison_panel, result_panel


LOADING_SPINNER = "arc"
LOADING_DELAY = 0.25
MIN_COLUMNS = 26
MIN_ROWS = 11
THEME = Theme({
    "title": f"bold {MAGENTA}",
    "accent": MAGENTA,
    "muted": "dim white",
    "good": "bold #67d9a3",
    "warn": "bold #ffd166",
    "bad": "bold #ff7188",
})
console = TerminalConsole(theme=THEME, style="white", highlight=False)


def _format_remaining(seconds: float | None, *, unstable: bool, compatible: bool) -> str:
    if seconds is None or not math.isfinite(seconds) or seconds <= 0:
        return choose("Calculando", "Calculating") + ("..." if compatible else "…")
    prefix = "~ " if compatible else "≈ "
    if unstable and seconds < 60:
        return "< 1 min"
    if seconds < 1:
        return "< 1 s"
    value = int(seconds + 0.5)
    if value < 60:
        return f"{prefix}{value} s"
    if unstable or value >= 3600:
        value = ((value + 30) // 60) * 60
        if value < 3600:
            return f"{prefix}{value // 60} min"
    if value >= 86400:
        days, hours = divmod((value + 1800) // 3600, 24)
        return f"{prefix}{days} d {hours} h"
    if value >= 3600:
        hours, minutes = divmod(value // 60, 60)
        return f"{prefix}{hours} h {minutes} min"
    minutes, seconds_left = divmod(value, 60)
    return f"{prefix}{minutes} min {seconds_left} s"


@contextmanager
def _terminal_display(force_compatible: bool) -> Iterator[None]:
    global console

    original = console
    stream = original.file
    with windows_virtual_terminal(stream) as virtual_terminal:
        if virtual_terminal is None and not force_compatible:
            yield
            return

        build = sys.getwindowsversion().build if virtual_terminal is not None else 0
        compatible = force_compatible or virtual_terminal is False or original.options.ascii_only
        colors: Literal["auto", "standard", "truecolor", "windows"] = "auto"
        if virtual_terminal:
            colors = "standard" if compatible or build < 15063 else "truecolor"
        elif virtual_terminal is False:
            colors = "windows"
        console = TerminalConsole(
            file=stream,
            theme=THEME,
            style="white",
            highlight=False,
            color_system=colors,
            legacy_windows=None if virtual_terminal is None else not virtual_terminal,
            compatible_display=compatible,
        )
        try:
            yield
        finally:
            console = original


def _loading_spinner() -> str:
    return "line" if getattr(console, "compatible_display", False) else LOADING_SPINNER


def _interactive_terminal() -> bool:
    return console.is_terminal and console.file.isatty() and sys.stdin is not None and sys.stdin.isatty()


def _too_small() -> bool:
    width, height = console.size
    return width < MIN_COLUMNS or height < MIN_ROWS


def _compact_layout() -> bool:
    width, height = console.size
    return width < 62 or height < 21


def _resize_notice() -> Group:
    width, height = console.size
    minimum = f"{MIN_COLUMNS}x{MIN_ROWS}"
    if height < 4 or width < 18:
        return Group(Text(minimum, style="warn", no_wrap=True, overflow="crop"))
    return Group(
        Text(choose("Amplía la ventana", "Enlarge window"), style="warn", justify="center"),
        Text(choose("Mínimo ", "Minimum ") + minimum, justify="center"),
        Text(choose("Actual ", "Current ") + f"{width}x{height}", justify="center"),
    )


def _clear_screen() -> None:
    console.redraw_screen = None
    if not _interactive_terminal():
        return
    if os.name == "nt" and (console.legacy_windows or console.is_dumb_terminal):
        # Legacy Windows consoles need an explicit clear.
        subprocess.run([os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", "cls"], check=False)
    else:
        console.clear()


def _section_header(content: RenderableType | None = None) -> Text | None:
    while isinstance(content, Group) and content.renderables:
        content = content.renderables[0]
    title = content.title if isinstance(content, (Panel, Rule, Table)) else None
    if isinstance(title, Text):
        title = title.plain
    title = title or console.section_title
    if not title:
        return None
    if _compact_layout():
        return Text(title.upper(), style="bold white", justify="center", overflow="fold")
    return render_heading(title, console)


def _without_title(content: RenderableType) -> RenderableType:
    """Preserve the original for redraws."""
    if isinstance(content, Group) and content.renderables:
        first, *rest = content.renderables
        return Group(_without_title(first), *rest, fit=content.fit)
    if isinstance(content, (Panel, Rule, Table)) and content.title:
        content = copy(content)
        content.title = "" if isinstance(content, Rule) else None
        if isinstance(content, Panel) and _compact_layout():
            content.padding = (0, 1)
    return content


def _screen_content(content: RenderableType) -> RenderableType:
    header = _section_header(content)
    if not header:
        return content
    spacer = [] if _compact_layout() else [Text("")]
    return Group(Align.center(header), *spacer, _without_title(content))


def _show_screen(content: RenderableType) -> None:
    def redraw() -> None:
        with console:
            _clear_screen()
            console.print(_screen_content(content))

    redraw()
    console.redraw_screen = redraw


@contextmanager
def _loading(title: str, message: str) -> Iterator[Status | None]:
    """Show a loading screen only for slow operations."""
    if not _interactive_terminal():
        yield None
        return

    status = (
        None if console.is_dumb_terminal
        else console.status(message, spinner=_loading_spinner(), spinner_style="accent")
    )

    def show() -> None:
        heading = Rule(Text(title, style="title"), style=MAGENTA)
        if status is None:
            _show_screen(Group(heading, Text(message)))
        else:
            _show_screen(heading)
            status.start()

    timer = Timer(LOADING_DELAY, show)
    timer.start()
    try:
        yield status
    finally:
        timer.cancel()
        # Finish pending callbacks before redrawing.
        timer.join()
        if status is not None:
            status.stop()


def _literal_line(value: str, style: str = "") -> Text:
    return Text("".join(char if char.isprintable() else f"\\u{ord(char):04x}" for char in value), style=style)


def _ask_on_screen(title: str, question: str, **options: Any) -> str:
    _show_screen(Rule(Text(title, style="title"), style=MAGENTA))
    return Prompt.ask(question, console=console, **options)


class HashBreakerApp:
    def __init__(self) -> None:
        self.started_at = time.monotonic()
        self.engine_notice = engine_problem()
        self.menu_notice = ""
        try:
            self.settings = load_settings()
        except (OSError, ValueError):
            self.settings = Settings()
            self.menu_notice = "No se pudo cargar settings.json. Se usan los valores predeterminados. Revisa el formato y los permisos del archivo."
        set_language(self.settings.language)
        self.menu_notice = tr(self.menu_notice)
        self._set_actions()

    def _set_actions(self) -> None:
        self.actions = {
            "1": ("Recuperar hashes locales", "Local hash recovery", self.recover_hashes, choose("HASHES", "HASHES")),
            "2": ("Medir rendimiento", "Benchmark", self.run_benchmark, choose("RENDIMIENTO", "BENCHMARK")),
            "3": ("Revisar una contraseña", "Check password strength", self.review_password, choose("SEGURIDAD", "STRENGTH")),
            "4": ("Verificar un archivo con su hash", "Verify a file checksum", self.verify_file, choose("ARCHIVOS", "FILES")),
            "5": ("Sesiones guardadas", "Saved sessions", self.show_sessions, choose("SESIONES", "SESSIONS")),
            "6": ("Idioma y privacidad", "Language and privacy", self.choose_language, choose("AJUSTES", "SETTINGS")),
        }

    def choose_language(self) -> None:
        self.menu_notice = edit_settings(self.settings, console, _show_screen)
        self._set_actions()

    def dashboard(self) -> Group:
        if _too_small():
            return _resize_notice()
        width, height = console.size
        notices = []
        if self.engine_notice:
            notices.append(_literal_line(tr(self.engine_notice), "warn"))
        if self.menu_notice:
            notices.append(Text(self.menu_notice, style="accent"))
        if width < 44 or height < 16:
            labels = (
                choose("Hashes locales", "Local hashes"),
                choose("Rendimiento", "Benchmark"),
                choose("Contraseñas", "Password strength"),
                choose("Verificar archivo", "Verify file"),
                choose("Sesiones", "Sessions"),
                choose("Ajustes", "Settings"),
                choose("Salir", "Exit"),
            )
            rows = [Text("HASHBREAKER", style="title", justify="center")]
            for key, label in zip((*self.actions, "0"), labels):
                rows.append(Text.assemble((f" {key}  ", "accent"), label))
            for notice in notices[:height - 10]:
                notice.truncate(width - 1, overflow="ellipsis")
                rows.append(notice)
            return Group(*rows)
        compact = _compact_layout()
        stats = collect_metrics(self.started_at, self.settings.show_system_metrics)
        heading = Align.center(Text("HASHBREAKER", style="bold white") if compact else render_heading("HASHBREAKER", console))

        cpu = stats.cpu_percent if self.settings.show_system_metrics else choose("Oculto", "Hidden")
        memory = stats.memory_percent if self.settings.show_system_metrics else choose("Oculta", "Hidden")
        gap = 1 if compact else 3
        metrics = Table.grid(padding=(0, gap))
        width = 9
        for size in (max(width, len(stats.uptime)), width, width):
            metrics.add_column(justify="center", width=size, no_wrap=True)
        metrics.add_row(choose("TIEMPO", "TIME"), "CPU", "RAM", style="title")
        metrics.add_row(stats.uptime, cpu, memory, style="bold white")

        menu = Table.grid(expand=True, padding=(0, 1))
        menu.add_column(width=2 if compact else 8, justify="right")
        menu.add_column()
        for key, (es, en, _, _) in self.actions.items():
            label = choose(es, en)
            menu.add_row(f"[accent]{key}[/accent]", label)
        menu.add_row("[accent]0[/accent]", choose("Salir", "Exit"))
        menu_panel = _rounded(choose("MENÚ PRINCIPAL", "MAIN MENU"), menu)
        if compact:
            menu_panel.padding = (0, 1)
        # Reserve two lines for input and cursor.
        free_lines = height - (12 if compact else 17) - 2
        if notices:
            lines_per_notice = max(1, free_lines // len(notices))
            for notice in notices:
                lines = notice.wrap(console, max(1, console.width - 1))
                if len(lines) > lines_per_notice:
                    notice.truncate(console.width - 1, overflow="ellipsis")
        spacer = [] if compact else [Text("")]
        return Group(heading, *spacer, Align.center(metrics), menu_panel, *notices)

    def read_menu_choice(self) -> str:
        if console.has_keyboard():
            # Redraw from the origin after text reflows.
            previous_size = None
            next_tick = 0.0
            basic = console.is_dumb_terminal or console.legacy_windows
            while True:
                size = console.size
                now = time.monotonic()
                resized = size != previous_size
                if resized or (not basic and now >= next_tick):
                    with console:
                        if resized and previous_size is not None:
                            _clear_screen()
                        elif not basic:
                            console.control(Control.home())
                        console.print(self.dashboard())
                        if basic and not _too_small():
                            console.print(tr("Elige una opción › "), end="")
                    previous_size = size
                    next_tick = now + 1
                if console.keyboard.ready():
                    key = console.keyboard.read()
                    if key == "0" or (not _too_small() and key in self.actions):
                        return key
                    if key == "\x03":
                        raise KeyboardInterrupt
                time.sleep(0.05)
        while True:
            try:
                console.print(self.dashboard())
                return console.input(tr("Elige una opción › ")).strip()
            except ReturnToMenu:
                _clear_screen()

    def run(self) -> None:
        while True:
            _clear_screen()
            choice = self.read_menu_choice()
            self.menu_notice = ""
            if choice in ("0", "00"):
                return
            entry = self.actions.get(choice)
            try:
                if entry is None:
                    self.menu_notice = choose("Elige un número del menú.", "Choose a number from the menu.")
                else:
                    console.section_title = entry[3]
                    entry[2]()
            except ReturnToMenu as cancelled:
                self.menu_notice = str(cancelled)
            except KeyboardInterrupt:
                continue
            finally:
                console.section_title = ""
                console.redraw_screen = None

    @staticmethod
    def _pause(destination: str = "al menú") -> None:
        console.input(choose(f"\n[muted]Enter para volver {destination}[/muted]", f"\n[muted]Press Enter to return {tr(destination)}[/muted]"))

    @staticmethod
    def notice(title: str, message: str, style: str = "accent") -> None:
        _show_screen(_rounded(title, Text(message, style=style)))
        console.input(tr("[muted]Enter para continuar[/muted]"))

    def review_password(self) -> None:
        result = self._evaluate_password(tr("REVISIÓN DE CONTRASEÑA"))
        if result is None:
            return

        report: RenderableType = result_panel(result, self.settings.minimum_length)
        console.check_escape()
        saved = False
        while True:
            options = tr("C para comparar · Pulsa Enter para volver")
            if not saved:
                options = tr("G para guardar el resumen · ") + options
            choice = read_report(console, report, options, _clear_screen)
            if not choice:
                return
            if choice == "g" and not saved:
                try:
                    append_history(result.safe_record())
                except (OSError, ValueError):
                    notice = Text(tr("No se pudo guardar en strength-history.json. Puedes seguir viendo el informe."), style="warn")
                else:
                    saved = True
                    notice = Text(tr("Resumen guardado en strength-history.json."), style="good")
                report = Group(notice, result_panel(result, self.settings.minimum_length))
                continue
            if choice != "c":
                continue
            alternative = self._evaluate_password(tr("CONTRASEÑA B"))
            if alternative is not None:
                comparison = comparison_panel(result, alternative, self.settings.minimum_length)
                read_report(console, comparison, tr("Pulsa Enter para volver"), _clear_screen)

    def _evaluate_password(self, title: str) -> AuditResult | None:
        if sys.stdin is None or not sys.stdin.isatty():
            self.notice(tr("Entrada oculta no disponible"), tr("Abre HashBreaker en una consola interactiva."), "warn")
            return None

        _show_screen(_rounded(title, choose("Entrada oculta. Sin guardado automático.", "Hidden input. No automatic saving.")))
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                prompt = choose("Contraseña › ", "Password › ") if _compact_layout() else tr("Contraseña (Enter cancela · Esc vuelve) › ")
                if console.has_keyboard():
                    secret = console.input(prompt, password=True)
                else:
                    secret = getpass.getpass(prompt)
        except (EOFError, KeyboardInterrupt):
            return None
        except getpass.GetPassWarning:
            self.notice(tr("Entrada oculta no disponible"), tr("Abre HashBreaker en una consola interactiva."), "warn")
            return None
        except ConsoleInputError as error:
            self.notice(tr("Entrada incompleta"), str(error), "warn")
            return None
        if not secret:
            return None
        with _loading(title, tr("Analizando la contraseña…")):
            result = inspect_password(secret)
            console.check_escape()
            return result

    @staticmethod
    def _file_notice(title: str, message: str, style: str) -> None:
        read_report(console, _rounded(title, Text(message, style=style)),
                    tr("Pulsa Enter para volver"), _clear_screen)

    def verify_file(self) -> None:
        entry = _ask_on_screen(
            tr("VERIFICAR ARCHIVO"), tr("Hash publicado del archivo (pulsa Enter para volver)"),
            default="", show_default=False,
        )
        if not entry:
            return
        try:
            expected, algorithm = parse_checksum(entry)
        except ValueError as error:
            self._file_notice(tr("Hash no válido"), str(error), "warn")
            return

        filename = _ask_on_screen(
            choose(f"ARCHIVO · {algorithm.label}", f"FILE · {algorithm.label}"), tr("Ruta del archivo (pulsa Enter para volver)"),
            default="", show_default=False,
        ).strip().strip('"')
        if not filename:
            return
        try:
            with _loading(tr("VERIFICAR ARCHIVO"), choose(f"Calculando {algorithm.label}…", f"Calculating {algorithm.label}…")):
                actual = hash_file(Path(filename).expanduser(), algorithm, check_cancelled=console.check_escape)
                console.check_escape()
        except (OSError, RuntimeError, ValueError) as error:
            if isinstance(error, FileNotFoundError):
                message = tr("No se encontró el archivo. Comprueba la ruta.")
            elif isinstance(error, PermissionError):
                message = tr("No se pudo leer el archivo. Comprueba los permisos y que la ruta no sea una carpeta.")
            elif isinstance(error, FileChangedError):
                message = str(error)
            else:
                message = tr("Comprueba la ruta del archivo y los permisos de lectura.")
            self._file_notice(tr("No se pudo verificar el archivo"), message, "warn")
            return

        if actual == expected:
            self._file_notice(tr("Coincide"), f"{algorithm.label} · {Path(filename).name}", "good")
        else:
            details = choose(
                f"Hash {algorithm.label} esperado\n{expected}\n\nHash {algorithm.label} calculado\n{actual}",
                f"Expected {algorithm.label} checksum\n{expected}\n\nActual {algorithm.label} checksum\n{actual}",
            )
            self._file_notice(tr("El hash no coincide"), details, "warn")

    def _select_mode(self) -> str | None:
        table = Table(box=box.ROUNDED, border_style=MAGENTA, expand=True)
        table.add_column("#", style="accent", justify="right")
        table.add_column(tr("Formato"), style="white")
        table.add_column(tr("Descripción"), style="muted")
        mode_rows = list(MODES.values())
        for index, mode in enumerate(mode_rows, start=1):
            table.add_row(str(index), tr(mode.label), tr(mode.description))
        _show_screen(_rounded(tr("FORMATOS DISPONIBLES"), table))
        answer = console.input(tr("Número de formato (Enter cancela) › ")).strip()
        if not answer:
            return None
        try:
            number = int(answer)
        except ValueError:
            number = 0
        if not 1 <= number <= len(mode_rows):
            raise ValueError(tr("El número de formato no es válido"))
        return mode_rows[number - 1].name

    @staticmethod
    def _read_target_lines(value: str) -> list[str]:
        candidate = Path(value.strip().strip('"'))
        try:
            is_file = candidate.is_file()
        except OSError:
            is_file = False
        if is_file:
            if candidate.stat().st_size > 128 * 1024 * 1024:
                raise ValueError(tr("El archivo de hashes supera el límite de 128 MiB."))
            with candidate.open("r", encoding="utf-8-sig") as handle:
                lines = []
                for line in handle:
                    value = line.strip()
                    if not value:
                        continue
                    if len(lines) >= 1_000_000 or len(value) > 16_384:
                        raise ValueError(tr("El archivo supera el límite de 1,000,000 hashes o de longitud por línea."))
                    lines.append(value)
        else:
            lines = [line.strip() for line in value.splitlines() if line.strip()]
        if not lines:
            raise ValueError(tr("No encontré hashes en esa entrada"))
        if len(lines) > 1:
            console.print(f"[accent]✓[/accent] {display_number(len(lines))} " + tr("hashes cargados para ataque simultáneo"))
        return lines

    @staticmethod
    def _custom_charsets(mask: str) -> dict[str, str] | None:
        needed = sorted({match[1] for match in re.finditer(r"\\.|\?([1-4])", mask) if match[1]})
        custom: dict[str, str] = {}
        for code in needed:
            custom[code] = _ask_on_screen(
                tr("CONJUNTO DE CARACTERES"),
                tr("Caracteres para ?{code} (Enter cancela)").format(code=code),
            )
            if not custom[code]:
                return None
            if not all(c.isprintable() or c.isspace() for c in custom[code]):
                raise ValueError(tr("El conjunto ?{code} contiene caracteres no imprimibles.").format(code=code))
        return custom

    def _select_pattern(self, title: str) -> tuple[str, dict[str, str]] | None:
        question = tr("¿Cuántos caracteres? (1–{maximum} · W asistente · A avanzado · Enter cancela)").format(
            maximum=MAX_PATTERN_POSITIONS,
        )
        error = ""
        while True:
            heading = Rule(Text(title, style="title"), style=MAGENTA)
            _show_screen(Group(heading, Text(error, style="warn")) if error else heading)
            answer = console.input(f"{question} › ").strip()
            if not answer:
                return None
            if answer.casefold() == "a":
                mask = _ask_on_screen(title, tr("Patrón avanzado (Enter cancela)"))
                if not mask:
                    return None
                custom = self._custom_charsets(mask)
                return (mask, custom) if custom is not None else None
            
            if answer.lower() == "w":
                from .ui.mask_wizard import run_mask_wizard
                result = run_mask_wizard(console)
                if result:
                    return result
                continue
            
            try:
                length = int(answer)
                if 1 <= length <= MAX_PATTERN_POSITIONS:
                    break
            except ValueError:
                pass
            error = tr("Escribe un número entre 1 y {maximum}.").format(maximum=MAX_PATTERN_POSITIONS)

        legend = Table.grid(padding=(0, 1))
        legend.add_column(style="accent")
        legend.add_column()
        for symbol, (_, _, label) in PATTERN_CLASSES.items():
            legend.add_row(symbol, tr(label))
        help_text = Text(tr("Escribe los caracteres que conoces. En h-la, el guion ocupa una posición."))
        literal_hint = Text(tr(r"Usa \ antes de un símbolo de la tabla para escribirlo literalmente. Ejemplo: \-."), style="muted")
        error = ""
        while True:
            body = [help_text, legend, literal_hint]
            if error:
                body.append(Text(error, style="warn"))
            _show_screen(_rounded(tr("{title} · {length} POSICIONES").format(title=title, length=length), Group(*body)))
            pattern = console.input(tr("Patrón (Enter para todo desconocido · Esc vuelve) › "))
            try:
                return compile_pattern(pattern, length), {}
            except ValueError as invalid:
                error = str(invalid)

    def _select_attack(self) -> tuple[str, dict[str, Any]] | None:
        table = Table.grid(padding=(0, 1))
        table.add_column(style="accent", width=4, justify="right")
        table.add_column(style="white")
        for number, name, description in (
            ("1", JOB_LABELS["wordlist"], tr("Cada línea de un archivo, opcionalmente transformada por reglas")),
            ("2", JOB_LABELS["mask"], tr("Indica la longitud y los caracteres que conoces")),
            ("3", JOB_LABELS["combinator"], tr("Une cada palabra de dos listas")),
            ("4", JOB_LABELS["hybrid-suffix"], tr("Añade un patrón después de cada palabra")),
            ("5", JOB_LABELS["hybrid-prefix"], tr("Añade un patrón antes de cada palabra")),
        ):
            table.add_row(number, f"{tr(name)} — {description}")
        _show_screen(_rounded(tr("TIPO DE ATAQUE"), table))
        choice = console.input(tr("Número (Enter cancela) › ")).strip()
        if not choice:
            return None
        options: dict[str, Any] = {}
        if choice in ("1", "4", "5"):
            wordlist = _ask_on_screen(
                tr("LISTA DE PALABRAS"), tr("Ruta del archivo de palabras (Enter cancela)"),
            ).strip().strip('"')
            if not wordlist:
                return None
            if not Path(wordlist).is_file():
                raise ValueError(tr("No encuentro el archivo de palabras"))
            options["wordlist"] = wordlist

        if choice == "1":
            rules = _ask_on_screen(tr("REGLAS"), tr("Ruta de reglas (Enter para ninguna)"), default="").strip().strip('"')
            if rules and not Path(rules).is_file():
                raise ValueError(tr("No encuentro el archivo de reglas"))
            return "wordlist", {**options, "rules": rules or None}
        if choice == "3":
            left = _ask_on_screen(tr("PRIMERA LISTA"), tr("Ruta de la primera lista (Enter cancela)")).strip().strip('"')
            if not left:
                return None
            right = _ask_on_screen(tr("SEGUNDA LISTA"), tr("Ruta de la segunda lista (Enter cancela)")).strip().strip('"')
            if not right:
                return None
            if not Path(left).is_file() or not Path(right).is_file():
                raise ValueError(tr("No encuentro uno de los dos archivos"))
            yes = choose("s", "y")
            reverse = _ask_on_screen(
                tr("ORDEN DE LAS LISTAS"), tr("¿Orden inverso (segunda + primera)?"),
                choices=[yes, "n"], default="n",
            ) == yes
            return "combinator", {"left": left, "right": right, "reverse": reverse}
        masks = {
            "2": ("mask", tr("PATRÓN POR POSICIONES")),
            "4": ("hybrid-suffix", tr("PATRÓN DEL SUFIJO")),
            "5": ("hybrid-prefix", tr("PATRÓN DEL PREFIJO")),
        }
        if choice in masks:
            name, title = masks[choice]
            pattern = self._select_pattern(title)
            if pattern is None:
                return None
            mask, custom = pattern
            return name, {**options, "mask": mask, "custom": custom}
        raise ValueError(tr("El tipo de ataque debe estar entre 1 y 5"))

    def _select_backend(self, mode_name: str) -> str | None:
        gpu_mode = mode_name in {"md5", "ntlm", "sha1", "sha256", "sha256-prefix", "sha256-suffix", "sha384", "sha512"}
        gpu = None
        if gpu_mode:
            with _loading(tr("DISPOSITIVO DE CÁLCULO"), tr("Comprobando GPU OpenCL…")):
                gpu = detect_opencl_gpu(check_cancelled=console.check_escape)
                console.check_escape()

        recommended = "1" if gpu else "3"
        if gpu:
            reason = choose(f"GPU OpenCL · {gpu}", f"OpenCL GPU · {gpu}")
        elif gpu_mode:
            reason = tr("GPU OpenCL sin confirmar.")
        else:
            reason = tr("{mode} usa CPU.").format(mode=tr(MODES[mode_name].label))

        options = {"1": ("auto", tr("Automático · OpenCL con respaldo en CPU"))}
        if gpu_mode:
            if mode_name in {"sha256-prefix", "sha256-suffix"}:
                gpu_limit = tr("candidato + sal ≤ 55 bytes")
            else:
                max_bytes = 55 if mode_name in {"md5", "ntlm", "sha1", "sha256"} else 111
                gpu_limit = tr("máximo {maximum} bytes").format(maximum=max_bytes)
            options["2"] = ("gpu", tr("Solo GPU · {limit}").format(limit=gpu_limit))
        options["3"] = ("cpu", tr("Solo CPU · Windows CNG"))

        choices = [*options, "0"]
        if gpu_mode:
            choices.append("m")
        measurement: tuple[dict[str, float], str | None] | None = None
        while True:
            rates, leader = measurement if measurement is not None else ({}, None)
            table = Table.grid(padding=(0, 1))
            table.add_column(style="accent", width=4, justify="right")
            table.add_column(style="white")
            for number, (backend, label) in options.items():
                description = Text(label)
                device = backend.upper()
                if device in rates:
                    description.append(f"  ·  {display_number(rates[device], ',.0f')} op/s")
                if device == leader:
                    description.append(tr("  ·  Más rápida"), style="good")
                elif measurement is None and number == recommended:
                    description.append(tr("  ·  Recomendada por compatibilidad"), style="good")
                table.add_row(number, description)
            if gpu_mode:
                table.add_row("M", tr("Medir CPU y GPU"))
            table.add_row("0", tr("Volver al menú"))

            body: list[RenderableType] = [Text(reason, style="muted")]
            if measurement is not None:
                summary = tr("Medición SHA-256")
                if len(rates) != 2:
                    summary += tr(" · comparación incompleta")
                elif leader is None:
                    summary += tr(" · sin ganador claro")
                body.append(Text(summary, style="muted"))
            body.append(table)
            _show_screen(_rounded(tr("DISPOSITIVO DE CÁLCULO"), Group(*body)))
            default = recommended if measurement is None else ""
            choice = Prompt.ask(
                tr("Dispositivo (Enter acepta la opción marcada)") if default else tr("Número de dispositivo"),
                choices=choices, default=default, show_default=bool(default), case_sensitive=False, console=console,
            ).casefold()
            if choice == "m":
                measurement = self.run_benchmark(destination="a la selección de dispositivo")
            elif choice == "0":
                return None
            elif choice:
                return options[choice][0]

    def recover_hashes(self) -> None:
        try:
            from .core.checkpoint import checkpoint_exists, load_checkpoint, format_checkpoint_summary, checkpoint_to_session
            
            checkpoint_data = None
            if checkpoint_exists():
                checkpoint_data = load_checkpoint()
                if checkpoint_data:
                    summary = format_checkpoint_summary(checkpoint_data)
                    console.print(f"\n[accent]⚠[/accent] {tr('Se encontró un punto de control')}:")
                    console.print(f"  {summary}\n")
                    
                    if Confirm.ask(tr("¿Continuar desde el punto de control?"), default=True, console=console):
                        mode_name = checkpoint_data["mode"]
                        entered = _ask_on_screen(tr(MODES[mode_name].label), tr("Hash o ruta de archivo con hashes (Enter cancela)"))
                        if not entered.strip():
                            return
                        target_lines = self._read_target_lines(entered)
                        unique_targets: dict[str, HashTarget] = {}
                        for line in target_lines:
                            target = parse_target(line, mode_name)
                            unique_targets[target_label(target)] = target
                        
                        checkpoint_target_count = checkpoint_data.get("target_count", 0)
                        if checkpoint_target_count > 0 and len(unique_targets) != checkpoint_target_count:
                            console.print(tr("Hashes en el archivo: {actual}. Hashes esperados: {expected}.").format(
                                actual=display_number(len(unique_targets)), expected=display_number(checkpoint_target_count),
                            ), style="warn")
                            console.print(f"[muted]{tr('El punto de control no es compatible con este archivo de hashes.')}[/muted]")
                            from .core.checkpoint import delete_checkpoint
                            delete_checkpoint()
                            return
                        
                        session = checkpoint_to_session(checkpoint_data)
                        if session:
                            session.target_lines = list(unique_targets)
                            self._execute_session(session)
                            return
            
            mode_name = self._select_mode()
            if mode_name is None:
                return
            entered = _ask_on_screen(tr(MODES[mode_name].label), tr("Hash o ruta de archivo con hashes (Enter cancela)"))
            if not entered.strip():
                return
            target_lines = self._read_target_lines(entered)
            unique_targets: dict[str, HashTarget] = {}
            for line in target_lines:
                target = parse_target(line, mode_name)
                unique_targets[target_label(target)] = target
            attack = self._select_attack()
            if attack is None:
                return
            backend = self._select_backend(mode_name)
            if backend is None:
                return
            attack_name, options = attack
            session = SessionState(mode_name, attack_name, options, list(unique_targets), backend=backend)
            self._execute_session(session)
        except (OSError, ValueError, KeyError, RuntimeError) as error:
            self.notice(tr("No se pudo preparar el trabajo"), str(error), "warn")

    def _execute_session(self, job: SessionState | str) -> None:
        started = time.monotonic()
        escape = EscapeRequest(console)
        working_hint = tr("Esc para pausar")
        validating = Spinner(_loading_spinner(), tr("Validando archivos…"), style="accent")
        status_panel = _rounded(tr("TRABAJO EN CURSO"), validating, working_hint)
        _clear_screen()
        interactive = _interactive_terminal()
        display = Live(_screen_content(status_panel), console=console, refresh_per_second=4, transient=True) if interactive else nullcontext()
        with display as live:
            def handle_event(event: dict[str, Any]) -> None:
                if live is None:
                    return
                kind = event["type"]
                if kind == "backend":
                    preparing = Spinner(_loading_spinner(), _literal_line(event["name"]), style="accent")
                    live.update(_screen_content(_rounded(tr("TRABAJO EN CURSO"), preparing, working_hint)))
                    return
                if kind == "progress":
                    tested = event["tested"]
                    total = event["total"]
                    rate = event["rate"]
                    rate_avg = event.get("rate_avg", rate)
                    eta_seconds = event.get("eta", 0)
                    remaining_hashes = event["remaining"]
                    threads = event["threads"]
                    elapsed = time.monotonic() - started
                    
                    unstable = abs(rate - rate_avg) > rate_avg * 0.1
                    
                    width = 28
                    fraction = min(tested / total, 1.0) if total else 0.0
                    filled = round(width * fraction)
                    bar = "━" * filled + "─" * (width - filled)
                    body = Table.grid(padding=(0, 1))
                    body.add_column(style="muted")
                    body.add_column(style="white")
                    body.add_row(tr("Dispositivo"), _literal_line(event["backend"]))
                    body.add_row(tr("Progreso"), f"{bar} {display_number(fraction, '.1%')}" if total else choose(f"{display_number(tested)} candidatos", f"{display_number(tested)} candidates"))
                    body.add_row(tr("Probados"), display_number(tested) + (f" / {display_number(total)}" if total else ""))
                    body.add_row(tr("Velocidad"), display_number(rate_avg, ",.0f") + choose(" candidatos/s", " candidates/s"))
                    if total:
                        body.add_row(tr("Tiempo restante"), _format_remaining(
                            eta_seconds, unstable=unstable,
                            compatible=getattr(console, "compatible_display", False),
                        ))
                    if threads:
                        body.add_row(tr("Hilos CPU"), str(threads))
                    body.add_row(tr("Hashes pendientes"), str(remaining_hashes))
                    body.add_row(tr("Tiempo transcurrido"), f"{display_number(elapsed, '.1f')} s")
                    live.update(_screen_content(_rounded(tr("TRABAJO EN CURSO"), body, working_hint)))

            outcome = execute_session(job, handle_event, cancel_requested=escape)
        session = outcome.session
        pause_message = choose(f"Sesión {session.session_id} pausada.", f"Session {session.session_id} paused.") if session.state == "paused" else ""
        if outcome.cleanup_warning:
            pause_message = f"{pause_message} {outcome.cleanup_warning}".strip()
        escape.return_if_requested(pause_message)
        summary = (
            choose(
                f"Sesión {session.session_id} · {display_number(session.next_index)} candidatos · ",
                f"Session {session.session_id} · {display_number(session.next_index)} candidates · ",
            ) + f"{display_number(outcome.elapsed, '.1f')} s · {tr(SESSION_LABELS[session.state])}"
        )
        body = [Text(summary, style="muted"), Text(choose(f"Resultados guardados: {display_number(len(session.cracked))}", f"Saved results: {display_number(len(session.cracked))}"))]
        if outcome.message:
            message = outcome.message if _interactive_terminal() else tr("Consulta el aviso de la sesión en una consola.")
            body.append(_literal_line(message, "warn"))
        if outcome.cleanup_warning:
            body.append(_literal_line(outcome.cleanup_warning, "warn"))
        subtitle = tr("Resultados guardados con cifrado") if session.cracked else None
        panel = _rounded(tr("RESULTADOS"), Group(*body), subtitle)
        _show_screen(panel)
        if not _interactive_terminal():
            return
        if not session.cracked or not console.is_alt_screen:
            self._pause()
            return

        results = list(session.cracked.items())
        prompt = tr("Número de resultado para revelar (1–{count}, Enter vuelve) > ").format(count=len(results))
        while True:
            choice = console.input(prompt).strip()
            if not choice:
                return
            if len(choice) > len(str(len(results))) or not choice.isascii() or not choice.isdecimal():
                continue
            index = int(choice)
            if not 1 <= index <= len(results):
                continue
            target, plaintext = results[index - 1]
            try:
                _show_screen(_rounded(tr("RESULTADO"), Group(_literal_line(target), _literal_line(plaintext))))
                console.input(tr("Enter para ocultar > "))
            finally:
                _show_screen(panel)

    def show_sessions(self) -> None:
        with _loading(tr("SESIONES"), tr("Leyendo sesiones…")):
            sessions, damaged = list_sessions(check_cancelled=console.check_escape)
            console.check_escape()
        offset = 0
        query = ""
        matches = sessions
        while True:
            width, height = console.size
            if header := _section_header():
                height -= header.plain.count("\n") + 2
            page_size = session_page_size(width, height)
            rows = matches[offset:offset + page_size]
            _show_screen(session_page(
                rows, offset=offset, count=len(matches), prefix=query, damaged=len(damaged), width=width,
            ))
            if not sessions:
                self._pause()
                return
            choice = Prompt.ask(
                tr("ID · S siguiente · A atrás · B buscar · Enter vuelve"),
                default="", show_default=False, console=console,
            ).strip().lower()
            match choice:
                case "":
                    return
                case "s" | "n":
                    if offset + page_size < len(matches):
                        offset += page_size
                case "a" | "p":
                    offset = max(0, offset - page_size)
                case "b" | "f":
                    query = Prompt.ask(tr("Prefijo ID (Enter muestra todas)"), default="", console=console).strip().lower()
                    matches = [session for session in sessions if session.session_id.startswith(query)]
                    offset = 0
                case _:
                    session_id = choice
                    break
        try:
            self._execute_session(session_id)
        except (OSError, ValueError, KeyError, RuntimeError) as error:
            self.notice(tr("No se pudo reanudar"), str(error), "warn")

    def run_benchmark(self, *, destination: str = "al menú") -> tuple[dict[str, float], str | None]:
        escape = EscapeRequest(console)
        with _loading(tr("PRUEBA DE RENDIMIENTO"), tr("Preparando la prueba…")) as loading:
            def progress(round_number: int, label: str, event: dict[str, Any]) -> None:
                if loading is None:
                    return
                phase = choose(f"{label} · Ronda {round_number}/{ROUNDS}", f"{label} · Round {round_number}/{ROUNDS}")
                kind = event["type"]
                if kind == "preparing":
                    loading.update(choose(f"{phase} · Preparando…", f"{phase} · Preparing…"))
                elif kind == "backend":
                    loading.update(choose(f"{phase} · Midiendo…", f"{phase} · Measuring…"))

            comparison = compare_devices(progress, cancel_requested=escape)
        escape.return_if_requested(tr("Medición pausada.") if comparison.paused else "")

        completed, leader = comparison.rates_and_leader()
        table = Table(box=box.SIMPLE_HEAD, border_style=MAGENTA, expand=True, show_edge=False)
        table.add_column(tr("Dispositivo"), overflow="fold")
        table.add_column(tr("Mediana op/s"), justify="right", no_wrap=True)
        table.add_column(tr("Tiempo mediano"), justify="right", no_wrap=True)
        for label, result in comparison.devices.items():
            device = Text(label, style="accent")
            if result.error:
                if result.error.startswith("OpenCL kernel compilation failed:"):
                    error = tr("El controlador OpenCL no pudo compilar el programa")
                else:
                    error = choose(next((line for line in result.error.splitlines() if line.strip()), "Medición no disponible"), "Measurement unavailable")
                device.append(" · ").append_text(_literal_line(error, "warn"))
                table.add_row(device, "—", "—")
            elif label in completed:
                device.append(" · ").append_text(_literal_line(result.device, "white"))
                table.add_row(device, display_number(completed[label], ",.0f"), f"{display_number(median(result.elapsed), '.3f')} s")
            else:
                device.append(choose(f" · {len(result.rates)} de {ROUNDS} rondas", f" · {len(result.rates)} of {ROUNDS} rounds"), style="muted")
                table.add_row(device, "—", "—")

        if comparison.paused:
            conclusion = tr("Medición pausada.")
        elif leader:
            ratio = completed[leader] / min(completed.values())
            conclusion = choose(f"{leader} hizo un {(ratio - 1) * 100:.0f} % más de operaciones por segundo.", f"{leader} performed {(ratio - 1) * 100:.0f}% more operations per second.")
        elif len(completed) == 2:
            fastest = max(completed, key=completed.__getitem__)
            if completed["CPU"] == completed["GPU"]:
                conclusion = tr("CPU y GPU empataron en la mediana.")
            else:
                conclusion = choose(
                    f"{fastest} obtuvo la mediana más alta. La prueba no dio un ganador claro.",
                    f"{fastest} had the higher median. The benchmark had no clear winner.",
                )
        elif completed:
            conclusion = choose(f"Medición disponible para {next(iter(completed))}.", f"Measurement available for {next(iter(completed))}.")
        else:
            conclusion = tr("Ningún dispositivo completó la medición.")
        _show_screen(_rounded(
            tr("RENDIMIENTO SHA-256 · CPU Y GPU"),
            Group(
                table,
                Text(conclusion, style="accent"),
                Text(choose(f"{ROUNDS} rondas sintéticas · {display_number(OPERATIONS_PER_ROUND)} operaciones por ronda", f"{ROUNDS} synthetic rounds · {display_number(OPERATIONS_PER_ROUND)} operations per round"), style="muted"),
            ),
        ))
        self._pause(destination)
        return completed, leader

def show_diagnostics() -> None:
    report = inspect_environment()
    table = Table(title=tr("Diagnóstico HashBreaker"), box=box.ROUNDED, border_style=MAGENTA)
    table.add_column(tr("Componente"), style="accent")
    table.add_column(tr("Estado"))
    for label, value in (
        (tr("Sistema"), f"{report.operating_system} · {report.architecture}"),
        ("HashBreaker", __version__),
        ("Python", report.python_version),
        (tr("Motor C++"), tr(problem) if (problem := engine_problem()) else tr("Protocolo compatible y ejecutable al día")),
        ("OpenCL", tr(report.opencl_hint)),
        (tr("Carpeta de datos"), report.local_data_directory),
    ):
        table.add_row(label, Text(choose("Sin datos", "Unavailable") if value in ("", "-", "—") else value))
    console.print(_screen_content(table))


def main() -> None:
    """Preserve the legacy entry point."""
    from .__main__ import main as run_cli

    run_cli()


def run_application(*, compatible: bool, diagnose: bool) -> None:
    use_saved_language()
    with _terminal_display(compatible):
        if diagnose:
            show_diagnostics()
        else:
            _run_menu()


def _private_screen_available() -> bool:
    return _interactive_terminal() and not console.is_dumb_terminal and not console.legacy_windows


def _run_menu() -> None:
    screen = (
        console.screen(hide_cursor=False)
        if _private_screen_available() else nullcontext()
    )
    try:
        with screen:
            with _loading("HASHBREAKER", tr("Preparando el menú…")):
                app = HashBreakerApp()
                notices = [app.menu_notice] if app.menu_notice else []
                try:
                    updated, pending = migrate_saved_sessions()
                except OSError:
                    notices.append(tr("No se pudo revisar la carpeta de sesiones."))
                else:
                    if updated:
                        notices.append(tr("1 sesión actualizada.") if updated == 1 else choose(f"{updated} sesiones actualizadas.", f"{updated} sessions updated."))
                    if pending:
                        notices.append(tr("1 sesión pendiente.") if pending == 1 else choose(f"{pending} sesiones pendientes.", f"{pending} sessions pending."))
                app.menu_notice = " ".join(notices)
            app.run()
    except EOFError:
        return
    except ConsoleInputError as error:
        console.print(Text(str(error), style="warn"))
    except KeyboardInterrupt:
        console.print(tr("\n[muted]Cierre solicitado por teclado.[/muted]"))
