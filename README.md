# HashBreaker

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB.svg)](https://www.python.org/)
[![C++17](https://img.shields.io/badge/C++-17-00599C.svg)](https://isocpp.org/)
[![Windows x64](https://img.shields.io/badge/Windows-x64-0078D4.svg)](https://www.microsoft.com/windows)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Password auditing tool for Windows with GPU acceleration. Check password strength, verify file checksums (SHA-256/384/512), and perform local hash recovery with session management.

**English** · [Español](README.es.md)

## Features

- Password strength analysis with zxcvbn
- File checksum verification (SHA-256/384/512)
- OpenCL GPU acceleration for hash recovery
- Session management for long-running audits
- Bilingual interface (English/Spanish)
- Multiple attack modes: wordlist, mask, combinator, hybrid

## Installation

```cmd
setup.cmd
```

Auto-installs Python dependencies and builds the C++ engine.

Manual install:
```bash
pip install -r requirements.txt
python -m hashbreaker
```

## Usage

```bash
python -m hashbreaker
```

Options:
```bash
python -m hashbreaker --help          # Show help
python -m hashbreaker --version       # Show version
python -m hashbreaker --diagnose      # System diagnostics
python -m hashbreaker --compatible    # Legacy terminal mode
```

## Hash Recovery

Supported formats: MD5, SHA-1, SHA-256, SHA-512, NTLM, bcrypt, and more.

### Attack Modes

| Mode | Description |
|------|-------------|
| Wordlist | Dictionary attack with optional rules |
| Mask | Pattern-based brute-force |
| Combinator | Combine words from two lists |
| Hybrid | Wordlist + mask prefix/suffix |

### Mask Syntax

| Symbol | Set | Example |
|--------|-----|---------|
| `?_` | Lowercase (a-z) | a, b, z |
| `?+` | Uppercase (A-Z) | A, B, Z |
| `?#` | Digits (0-9) | 0, 5, 9 |
| `?*` | Symbols | !, @, # |
| `?-` | Alphanumeric | a, Z, 5 |
| `?~` | Spanish chars | ñ, á, Ü |

Example: `Pass?#?#` generates Pass00 through Pass99.

## Build the C++ engine

```cmd
cd engine
build.cmd
```

Requires Visual Studio Build Tools and OpenCL SDK.

## Configuration

Settings stored in `%LOCALAPPDATA%\HashBreaker\settings.json`:

```json
{
  "minimum_length": 15,
  "show_system_metrics": true,
  "language": "en"
}
```

Use `HASHBREAKER_HOME` environment variable to change data directory.

## Privacy

- Hidden password input, never displayed on screen
- Local storage only, no network requests
- Optional history saving (excludes passwords)
- Keep `%LOCALAPPDATA%\HashBreaker` private

## Requirements

- Windows 10/11 (x64)
- Python 3.10+
- 4 GB RAM minimum
- OpenCL-compatible GPU (optional)

## Legal

Educational and authorized use only. Unauthorized access to computer systems is illegal. Always obtain explicit permission before testing systems you don't own.

## License

MIT License - see [LICENSE](LICENSE) file.
<img width="1917" height="1020" alt="image" src="https://github.com/user-attachments/assets/55ccebc5-9fc9-4597-a3dd-39384db58136" />
