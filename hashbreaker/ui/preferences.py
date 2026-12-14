from collections.abc import Callable

from rich.text import Text

from ..core.config import Settings, save_language, save_metrics
from ..core.store import clear_history
from ..i18n import choose, set_language
from ..terminal import TerminalConsole


def edit_settings(settings: Settings, console: TerminalConsole, show: Callable[[Text], None]) -> str:
    metrics = (choose("Ocultar métricas", "Hide metrics") if settings.show_system_metrics
               else choose("Mostrar métricas", "Show metrics"))
    lines = [
        "1  Español" + (" *" if settings.language == "es" else ""),
        "2  English" + (" *" if settings.language == "en" else ""),
        "3  " + metrics,
        "4  " + choose("Borrar historial", "Clear history"),
        "0  " + choose("Volver", "Back"),
    ]
    while True:
        show(Text("\n".join(lines)))
        choice = console.input("> ").strip()
        if choice in ("", "0"):
            return ""
        if choice in ("1", "2"):
            settings.language = "es" if choice == "1" else "en"
            set_language(settings.language)
            try:
                save_language(settings.language)
            except (OSError, ValueError):
                return choose("Idioma cambiado solo para esta sesión.", "Language changed for this session only.")
            return ""
        if choice == "3":
            settings.show_system_metrics = not settings.show_system_metrics
            try:
                save_metrics(settings.show_system_metrics)
            except (OSError, ValueError):
                return choose("Métricas cambiadas solo para esta sesión.", "Metrics changed for this session only.")
            return ""
        if choice == "4":
            show(Text(choose(
                "Se borrará el historial de robustez. Se conservan las sesiones. Escribe BORRAR para confirmar.",
                "Strength history will be removed. Sessions stay intact. Type DELETE to confirm.",
            )))
            if console.input("> ").strip() != choose("BORRAR", "DELETE"):
                return choose("Borrado cancelado.", "Deletion cancelled.")
            try:
                clear_history()
            except OSError:
                return choose("No se pudo borrar el historial.", "Could not clear history.")
            return choose("Historial eliminado.", "History cleared.")
