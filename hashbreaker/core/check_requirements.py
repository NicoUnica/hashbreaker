from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


def main() -> int:
    requirements = Path(__file__).resolve().parents[2] / "requirements.txt"
    for line in requirements.read_text(encoding="utf-8").splitlines():
        if not (line := line.strip()) or line.startswith("#"):
            continue
        name, expected = line.split("==", 1)
        try:
            if version(name) != expected:
                return 1
        except PackageNotFoundError:
            return 1
    try:
        import psutil
        import rich
        import zxcvbn
    except ImportError:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
