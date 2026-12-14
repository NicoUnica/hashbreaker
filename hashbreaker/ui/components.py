import unicodedata

from rich import box
from rich.console import Console, RenderableType
from rich.panel import Panel
from rich.text import Text

MAGENTA = "#e45ad5"


def rounded_panel(title: str, body: RenderableType, subtitle: str | None = None) -> Panel:
    return Panel(
        body,
        title=Text(title, style="title"),
        subtitle=f"[muted]{subtitle}[/muted]" if subtitle else None,
        border_style=MAGENTA,
        box=box.ROUNDED,
        padding=(1, 2),
    )


_GLYPHS = {
    " ": (" ", " ", " "),
    "A": ("▄▀▀▄", "█▀▀█", "█  █"),
    "B": ("█▀▀▄", "█▀▀▄", "█▄▄▀"),
    "C": ("▄▀▀▀", "█   ", "▀▄▄▄"),
    "D": ("█▀▀▄", "█  █", "█▄▄▀"),
    "E": ("█▀▀▀", "█▀▀ ", "█▄▄▄"),
    "F": ("█▀▀▀", "█▀▀ ", "█   "),
    "G": ("▄▀▀▀", "█ ▀█", "▀▄▄▀"),
    "H": ("█  █", "█▀▀█", "█  █"),
    "I": ("▀█▀", " █ ", "▄█▄"),
    "J": (" ▀▀█", "   █", "▀▄▄▀"),
    "K": ("█ ▄▀", "█▀▄ ", "█  █"),
    "L": ("█   ", "█   ", "█▄▄▄"),
    "M": ("█▄ ▄█", "█ ▀ █", "█   █"),
    "N": ("█▄  █", "█ ▀▄█", "█   █"),
    "O": ("▄▀▀▄", "█  █", "▀▄▄▀"),
    "P": ("█▀▀▄", "█▄▄▀", "█   "),
    "Q": ("▄▀▀▄ ", "█  █ ", "▀▄▄▀▄"),
    "R": ("█▀▀▄", "█▀█ ", "█  █"),
    "S": ("█▀▀▀", "▀▀▀█", "▄▄▄█"),
    "T": ("▀▀█▀▀", "  █  ", "  █  "),
    "U": ("█  █", "█  █", "▀▄▄▀"),
    "V": ("█   █", "▀▄ ▄▀", "  ▀  "),
    "W": ("█   █", "█ ▄ █", "█▀ ▀█"),
    "X": ("▀▄ ▄▀", "  █  ", "▄▀ ▀▄"),
    "Y": ("▀▄ ▄▀", "  █  ", "  █  "),
    "Z": ("▀▀▀█", " ▄▀ ", "█▄▄▄"),
    "0": ("▄▀▀▄", "█  █", "▀▄▄▀"),
    "1": ("▄█ ", " █ ", "▄█▄"),
    "2": ("▀▀▀▄", "▄▀▀ ", "█▄▄▄"),
    "3": ("▀▀▀▄", " ▀▀█", "▄▄▄▀"),
    "4": ("█  █", "▀▀▀█", "   █"),
    "5": ("█▀▀▀", "▀▀▀▄", "▄▄▄▀"),
    "6": ("▄▀▀▀", "█▀▀▄", "▀▄▄▀"),
    "7": ("▀▀▀█", "  █ ", " █  "),
    "8": ("▄▀▀▄", "█▀▀█", "▀▄▄▀"),
    "9": ("▄▀▀▄", "▀▄▄█", "▄▄▄▀"),
    "-": ("   ", "▀▀▀", "   "),
    "·": (" ", "▪", " "),
}


def _banner(title: str) -> list[str]:
    letters = [unicodedata.normalize("NFD", c) for c in title]
    if not letters or any(len(c) != 1 or c not in _GLYPHS for c in letters):
        return []
    glyphs = [_GLYPHS[c[0]] for c in letters]
    rows = [" ".join(parts) for parts in zip(*glyphs)]
    return rows


def heading(title: str, console: Console) -> Text:
    title = title.strip().upper()
    if console.height >= 18 and not console.options.ascii_only:
        rows = _banner(title)
        if rows and len(rows[0]) <= console.width:
            return Text("\n".join(rows), style="bold white", no_wrap=True)
        if rows and console.height >= 26:
            splits = [(title[:i], title[i+1:]) for i, char in enumerate(title) if char == " "]
            for left, right in sorted(splits, key=lambda pair: abs(len(pair[0]) - len(pair[1]))):
                top, bottom = _banner(left), _banner(right)
                if top and bottom and max(len(top[0]), len(bottom[0])) <= console.width:
                    block_width = max(len(top[0]), len(bottom[0]))
                    lines = [line.center(block_width) for line in (*top, "", *bottom)]
                    return Text("\n".join(lines), style="bold white", no_wrap=True)
    spaced = " ".join(title) if title.isascii() else title
    return Text(spaced if len(spaced) <= console.width else title, style="bold white", justify="center", overflow="fold")
