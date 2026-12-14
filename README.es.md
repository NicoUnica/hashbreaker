# HashBreaker

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB.svg)](https://www.python.org/)
[![C++17](https://img.shields.io/badge/C++-17-00599C.svg)](https://isocpp.org/)
[![Windows x64](https://img.shields.io/badge/Windows-x64-0078D4.svg)](https://www.microsoft.com/windows)
[![Licencia: MIT](https://img.shields.io/badge/Licencia-MIT-green.svg)](LICENSE)

Herramienta de auditoría de contraseñas para Windows con aceleración GPU. Verifica fortaleza de contraseñas, checksums de archivos (SHA-256/384/512) y recuperación local de hashes con gestión de sesiones.

[English](README.md) · **Español**

## Características

- Análisis de fortaleza de contraseñas con zxcvbn
- Verificación de checksums de archivos (SHA-256/384/512)
- Aceleración GPU con OpenCL para recuperación de hashes
- Gestión de sesiones para auditorías largas
- Interfaz bilingüe (inglés/español)
- Múltiples modos de ataque: diccionario, máscara, combinador, híbrido

## Instalación

```cmd
setup.cmd
```

Instala automáticamente las dependencias de Python y construye el motor C++.

Instalación manual:
```bash
pip install -r requirements.txt
python -m hashbreaker
```

## Uso

```bash
python -m hashbreaker
```

Opciones:
```bash
python -m hashbreaker --help          # Mostrar ayuda
python -m hashbreaker --version       # Mostrar versión
python -m hashbreaker --diagnose      # Diagnóstico del sistema
python -m hashbreaker --compatible    # Modo terminal legado
```

## Recuperación de Hashes

Formatos soportados: MD5, SHA-1, SHA-256, SHA-512, NTLM, bcrypt y más.

### Modos de Ataque

| Modo | Descripción |
|------|-------------|
| Wordlist | Ataque de diccionario con reglas opcionales |
| Mask | Fuerza bruta basada en patrones |
| Combinator | Combina palabras de dos listas |
| Hybrid | Lista de palabras + prefijo/sufijo de máscara |

### Sintaxis de Máscaras

| Símbolo | Conjunto | Ejemplo |
|---------|----------|---------|
| `?_` | Minúsculas (a-z) | a, b, z |
| `?+` | Mayúsculas (A-Z) | A, B, Z |
| `?#` | Dígitos (0-9) | 0, 5, 9 |
| `?*` | Símbolos | !, @, # |
| `?-` | Alfanuméricos | a, Z, 5 |
| `?~` | Caracteres españoles | ñ, á, Ü |

Ejemplo: `Pass?#?#` genera Pass00 hasta Pass99.

## Construcción del Motor C++

```cmd
cd engine
build.cmd
```

Requiere Visual Studio Build Tools y OpenCL SDK.

## Configuración

Ajustes almacenados en `%LOCALAPPDATA%\HashBreaker\settings.json`:

```json
{
  "minimum_length": 15,
  "show_system_metrics": true,
  "language": "es"
}
```

Usa la variable de entorno `HASHBREAKER_HOME` para cambiar el directorio de datos.

## Privacidad

- Entrada oculta de contraseñas, nunca se muestra en pantalla
- Solo almacenamiento local, sin solicitudes de red
- Guardado de historial opcional (excluye contraseñas)
- Mantén `%LOCALAPPDATA%\HashBreaker` privado

## Requisitos

- Windows 10/11 (x64)
- Python 3.10+
- 4 GB RAM mínimo
- GPU compatible con OpenCL (opcional)

## Legalidad

Solo uso educativo y autorizado. El acceso no autorizado a sistemas informáticos es ilegal. Siempre obtén permiso explícito antes de probar sistemas que no poseas.

## Licencia

Licencia MIT - ver archivo [LICENSE](LICENSE).
<img width="1917" height="1020" alt="image" src="https://github.com/user-attachments/assets/2503b5c8-a22a-4505-a738-2f02cc5bb131" />
