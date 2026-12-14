"""Paginate reports by terminal cell width."""
from collections.abc import Callable

from rich.console import Group, RenderableType
from rich.panel import Panel
from rich.segment import Segment, Segments
from rich.text import Text

from ..i18n import choose
from ..terminal import TerminalConsole


def _compact(content: RenderableType) -> RenderableType:
    if isinstance(content, Group):
        return Group(*(_compact(item) for item in content.renderables))
    if isinstance(content, Panel):
        return Group(content.title or Text(""), content.renderable)
    return content


def report_page(console: TerminalConsole, content: RenderableType, options: str, index: int):
    width, height = console.size
    if width < 26 or height < 11:
        return Text(choose("Amplía la ventana", "Enlarge window"), style="warn"), 0, 0
    footer = Text(options, style="muted")
    footer_rows = len(console.render_lines(footer, pad=False))
    lines = console.render_lines(content, pad=False)
    if len(lines) + footer_rows + 2 > height or width < 60:
        lines = console.render_lines(_compact(content), pad=False)
    room = max(1, height - footer_rows - 2)
    if len(lines) > room:
        room = max(1, room - 1)
    count = max(1, (len(lines) + room - 1) // room)
    index = min(max(0, index), count - 1)
    visible = lines[index * room:(index + 1) * room]
    items = [Segments([*line, Segment.line()]) for line in visible]
    if count > 1:
        items.append(Text(f"{index+1}/{count}  " + choose("P atrás · N más", "P prev · N next"), style="accent"))
    return Group(*items, footer), index, count


def read_report(console: TerminalConsole, content: RenderableType, options: str,
                clear: Callable[[], None]) -> str:
    index = count = 0

    def redraw() -> None:
        nonlocal index, count
        frame, index, count = report_page(console, content, options, index)
        clear()
        console.print(frame)
        console.redraw_screen = redraw

    try:
        while True:
            redraw()
            choice = console.input("> ").strip().casefold()
            if choice == "n" and count:
                index = min(index + 1, count - 1)
            elif choice == "p":
                index = max(0, index - 1)
            elif not choice or count:
                return choice
    finally:
        console.redraw_screen = None
