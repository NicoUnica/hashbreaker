import os
import subprocess
import sys
from pathlib import Path

from hashbreaker.i18n import tr, choose, use_saved_language


def _startup_error(message: str) -> int:
    if sys.stderr is not None:
        print(message, file=sys.stderr)
    if len(sys.argv) == 1 and sys.stdin is not None and sys.stdin.isatty():
        try:
            input(tr("Pulsa Enter para cerrar…"))
        except (EOFError, KeyboardInterrupt):
            pass
    return 1


def main() -> int:
    use_saved_language()
    if os.name == "nt":
        entry_point = Path(__file__).resolve()
        environment = entry_point.parent / ".venv"
        interpreter = environment / "Scripts" / "python.exe"
        needs_console = sys.stdin is None or sys.stdout is None
        if needs_console and not interpreter.is_file():
            interpreter = Path(sys.executable).with_name("python.exe")

        if interpreter.is_file() and (needs_console or Path(sys.prefix).resolve() != environment.resolve()):
            flags = subprocess.CREATE_NEW_CONSOLE if needs_console else 0
            try:
                with subprocess.Popen([str(interpreter), str(entry_point), *sys.argv[1:]], creationflags=flags) as child:
                    while True:
                        try:
                            return child.wait()
                        except KeyboardInterrupt:
                            # Let the child handle Ctrl+C.
                            continue
            except OSError as error:
                return _startup_error(choose(
                    f"No se pudo iniciar el entorno de HashBreaker. Ejecuta setup.cmd.\n{error}",
                    f"Could not start the HashBreaker environment. Run setup.cmd.\n{error}",
                ))

    try:
        from hashbreaker.__main__ import main as run_app
        run_app()
    except ModuleNotFoundError as error:
        if error.name not in {"rich", "psutil", "zxcvbn"}:
            raise
        return _startup_error(choose(
            f"Falta {error.name}. Abre setup.cmd para preparar las dependencias.",
            f"Missing dependency: {error.name}. Run setup.cmd to install the dependencies.",
        ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
