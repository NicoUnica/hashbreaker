import argparse

from . import __version__
from .i18n import choose, tr, use_saved_language


class HelpFormatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, prefix or choose("uso: ", "usage: "))


def main() -> None:
    use_saved_language()
    parser = argparse.ArgumentParser(add_help=False, formatter_class=HelpFormatter, description=tr("HashBreaker: auditoría local en Windows"))
    options = parser.add_argument_group(choose("opciones", "options"))
    options.add_argument("-h", "--help", action="help", help=choose("mostrar esta ayuda y salir", "show this help and exit"))
    options.add_argument("--version", action="version", version=f"HashBreaker {__version__}", help=choose("mostrar la versión", "show version"))
    options.add_argument("--diagnose", action="store_true", help=tr("mostrar diagnóstico local del equipo y salir"))
    options.add_argument("--compatible", action="store_true", help=tr("usar caracteres simples y colores básicos"))
    parser.usage = "%(prog)s [-h] [--version] [--diagnose] [--compatible]"
    args = parser.parse_args()

    from .app import run_application

    run_application(compatible=args.compatible, diagnose=args.diagnose)


if __name__ == "__main__":
    main()
