from __future__ import annotations

import os
import sys
import time
import unicodedata
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from functools import cached_property
from typing import TextIO

from .i18n import tr

from rich.console import Console, ConsoleDimensions, ConsoleOptions, RenderableType
from rich.live import Live
from rich.segment import Segment
from rich.text import Text


_ASCII_DECORATIONS = str.maketrans({
    "·": "|", "•": "*", "›": ">", "–": "-", "—": "-", "…": ".",
    "■": "#", "□": "-", "━": "=", "─": "-", "≤": "<=", "≥": ">=",
    "≈": "~", "¿": "", "¡": "",
})


@contextmanager
def windows_virtual_terminal(stream: TextIO) -> Iterator[bool | None]:
    """Restore the original console mode on exit."""
    if os.name != "nt" or not stream.isatty():
        yield None
        return

    import ctypes as ct
    import msvcrt
    from ctypes import wintypes as w

    try:
        handle = msvcrt.get_osfhandle(stream.fileno())
    except (AttributeError, OSError, ValueError):
        yield None
        return
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    get_mode = kernel.GetConsoleMode
    get_mode.argtypes = [w.HANDLE, ct.POINTER(w.DWORD)]
    set_mode = kernel.SetConsoleMode
    set_mode.argtypes = [w.HANDLE, w.DWORD]
    original = w.DWORD()
    if not get_mode(handle, ct.byref(original)):
        yield None
        return

    enable_processed_output = 0x0001
    enable_virtual_terminal = 0x0004
    desired = original.value | enable_processed_output | enable_virtual_terminal
    changed = desired != original.value and bool(set_mode(handle, desired))
    try:
        yield changed or bool(original.value & enable_virtual_terminal)
    finally:
        if changed:
            set_mode(handle, original.value)


class ReturnToMenu(Exception):
    """Return to the menu without exiting."""


class ConsoleInputError(RuntimeError):
    """The console returned incomplete input."""


class _WindowsKeyboard:
    def __init__(self) -> None:
        import ctypes as ct
        import msvcrt
        from ctypes import wintypes as w

        class Key(ct.Structure):
            _fields_ = [
                ("down", w.BOOL), ("repeat", w.WORD), ("virtual_key", w.WORD),
                ("scan", w.WORD), ("character", w.WCHAR), ("control_state", w.DWORD),
            ]

        class Event(ct.Union):
            _fields_ = [("key", Key), ("storage", ct.c_byte * 16)]

        class Record(ct.Structure):
            _fields_ = [("kind", w.WORD), ("event", Event)]

        self.pending: deque[str] = deque()
        self._handle = msvcrt.get_osfhandle(sys.stdin.fileno())
        self._records = (Record * 64)()
        self._count = w.DWORD()
        self._count_ptr = ct.byref(self._count)
        kernel = ct.WinDLL("kernel32", use_last_error=True)
        self._available = kernel.GetNumberOfConsoleInputEvents
        self._available.argtypes = [w.HANDLE, ct.POINTER(w.DWORD)]
        self._read = kernel.ReadConsoleInputW
        self._read.argtypes = [w.HANDLE, ct.POINTER(Record), w.DWORD, ct.POINTER(w.DWORD)]

    def fill(self) -> None:
        if not self._available(self._handle, self._count_ptr):
            raise ConsoleInputError(tr("Se perdió el acceso al teclado de la consola."))
        if not self._count.value:
            return
        size = min(self._count.value, len(self._records))
        if not self._read(self._handle, self._records, size, self._count_ptr):
            raise ConsoleInputError(tr("No se pudieron leer las teclas de la consola."))
        navigation = {0x1B: "\x1b", 0x23: "end", 0x24: "home", 0x25: "left", 0x27: "right", 0x2E: "delete"}
        for record in self._records[:self._count.value]:
            if record.kind != 1 or not record.event.key.down:
                continue
            key = record.event.key
            value = navigation.get(key.virtual_key, key.character)
            if value and value != "\x00":
                self.pending.extend([value] * key.repeat)

    def ready(self) -> bool:
        if not self.pending:
            self.fill()
        return bool(self.pending)

    def read(self) -> str:
        while not self.ready():
            time.sleep(0.02)
        return self.pending.popleft()


class TerminalConsole(Console):
    def __init__(self, *, compatible_display: bool = False, **options) -> None:
        super().__init__(**options)
        self.compatible_display = compatible_display
        self.section_title = ""
        self.redraw_screen: Callable[[], None] | None = None

    @property
    def size(self) -> ConsoleDimensions:
        # COLUMNS and LINES can be stale after resizing.
        if os.name == "nt" and self.is_terminal and self._width is None and self._height is None:
            try:
                width, height = os.get_terminal_size(self.file.fileno())
            except (AttributeError, OSError, ValueError):
                pass
            else:
                if width > 1 and height > 0:
                    return ConsoleDimensions(width - int(self.legacy_windows), height)
        return super().size

    @property
    def options(self) -> ConsoleOptions:
        options = super().options
        return replace(options, encoding="ascii") if self.compatible_display else options

    def render(self, renderable: RenderableType, options: ConsoleOptions | None = None) -> Iterator[Segment]:
        for segment in super().render(renderable, options):
            if not self.compatible_display or segment.control or segment.text.isascii():
                yield segment
                continue
            text = unicodedata.normalize("NFKD", segment.text.translate(_ASCII_DECORATIONS))
            plain = "".join(char for char in text if not unicodedata.combining(char))
            yield Segment(plain.encode("ascii", "replace").decode("ascii"), segment.style)

    @cached_property
    def keyboard(self) -> _WindowsKeyboard:
        return _WindowsKeyboard()

    def has_keyboard(self) -> bool:
        return os.name == "nt" and self.is_terminal and self.file.isatty() and sys.stdin is not None and sys.stdin.isatty()

    def escape_pressed(self) -> bool:
        if not self.has_keyboard():
            return False
        self.keyboard.fill()
        requested = "\x1b" in self.keyboard.pending
        self.keyboard.pending.clear()
        return requested

    def check_escape(self) -> None:
        if self.escape_pressed():
            raise ReturnToMenu

    def input(
        self,
        prompt: str | Text = "",
        *,
        markup: bool = True,
        emoji: bool = True,
        password: bool = False,
        stream: TextIO | None = None,
    ) -> str:
        if stream is not None or not self.has_keyboard():
            return super().input(prompt, markup=markup, emoji=emoji, password=password, stream=stream)

        label = self.render_str(prompt, markup=markup, emoji=emoji) if isinstance(prompt, str) else prompt
        value: list[str] = []
        cursor = 0
        if password:
            self.print(label, end="")
        elif self.is_dumb_terminal:
            self.print(label)

        display = (
            nullcontext() if password or self.is_dumb_terminal
            else Live(console=self, auto_refresh=False, transient=True, redirect_stdout=False, redirect_stderr=False)
        )
        with display as live:
            needs_prompt = True
            previous_size = self.size
            redraw = self.redraw_screen
            while True:
                ready = self.keyboard.ready()
                if redraw is not None:
                    size = self.size
                    if size != previous_size:
                        if live is not None:
                            live.stop()
                        redraw()
                        self.redraw_screen = redraw
                        if live is not None:
                            live.start()
                        else:
                            self.print(label, end="" if password else "\n")
                        previous_size = size
                        needs_prompt = True
                if not password and needs_prompt and not ready:
                    visible = "".join(value).encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
                    if live is not None:
                        before, after = visible[:cursor], visible[cursor:]
                        frame = Text.assemble(label, before, (after[:1] or " ", "reverse"), after[1:])
                        live.update(frame, refresh=True)
                    else:
                        frame = Text(visible)
                        frame.truncate(max(1, self.width - 1), overflow="ellipsis", pad=True)
                        self.print("\r", frame, sep="", end="", soft_wrap=True)
                    needs_prompt = False
                if not ready:
                    time.sleep(0.03)
                    continue
                key = self.keyboard.read()
                needs_prompt = True
                match key:
                    case "\x1b":
                        raise ReturnToMenu
                    case "\x03":
                        raise KeyboardInterrupt
                    case "\x1a":
                        raise EOFError
                    case "\r" | "\n":
                        if live is None:
                            self.line()
                        entered = "".join(value)
                        try:
                            entered.encode("utf-8")
                        except UnicodeEncodeError:
                            raise ConsoleInputError(tr("La entrada contiene un carácter Unicode incompleto.")) from None
                        return entered
                    case "\x08":
                        if cursor:
                            cursor -= 1
                            del value[cursor]
                    case "delete" if cursor < len(value):
                        del value[cursor]
                    case "left":
                        cursor = max(0, cursor - 1)
                    case "right":
                        cursor = min(len(value), cursor + 1)
                    case "home":
                        cursor = 0
                    case "end":
                        cursor = len(value)
                    case _ if len(key) == 1 and (password or key.isprintable() or "\ud800" <= key <= "\udfff"):
                        if 0 < cursor and "\ud800" <= value[cursor - 1] <= "\udbff" and "\udc00" <= key <= "\udfff":
                            pair = value[cursor - 1] + key
                            value[cursor - 1] = pair.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
                        else:
                            value.insert(cursor, key)
                            cursor += 1


class EscapeRequest:
    """Keep Escape pending until the worker pauses."""

    def __init__(self, console: TerminalConsole) -> None:
        self.console = console
        self.requested = False

    def __call__(self) -> bool:
        self.requested = self.requested or self.console.escape_pressed()
        return self.requested

    def return_if_requested(self, message: str = "") -> None:
        if self():
            raise ReturnToMenu(message)
