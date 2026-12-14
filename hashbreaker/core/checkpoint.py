from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from ..i18n import display_number, tr

if TYPE_CHECKING:
    from .sessions import SessionState


CHECKPOINT_FILE = Path(".hashbreaker.checkpoint")


def checkpoint_exists() -> bool:
    return CHECKPOINT_FILE.exists()


def load_checkpoint() -> dict | None:
    if not checkpoint_exists():
        return None
    
    try:
        data = json.loads(CHECKPOINT_FILE.read_text(encoding="utf-8"))
        
        required = ["tested", "mode", "attack"]
        if not all(key in data for key in required):
            return None
        
        return data
    except (OSError, ValueError, KeyError):
        return None


def delete_checkpoint() -> None:
    try:
        if checkpoint_exists():
            CHECKPOINT_FILE.unlink()
    except OSError:
        pass


def checkpoint_to_session(data: dict) -> SessionState | None:
    from .sessions import SessionState
    
    try:
        options = {}
        if "wordlist" in data:
            options["wordlist"] = data["wordlist"]
        if "mask" in data:
            options["mask"] = data["mask"]
        if "rules" in data:
            options["rules"] = data["rules"]
        if "left" in data:
            options["left"] = data["left"]
        if "right" in data:
            options["right"] = data["right"]
        if "reverse" in data:
            options["reverse"] = data["reverse"]
        if "custom" in data:
            options["custom"] = data["custom"]
        
        # The checkpoint omits hash values.
        
        session = SessionState(
            mode_name=data["mode"],
            attack_name=data["attack"],
            attack_options=options,
            target_lines=[],
            backend=data.get("backend", "auto"),
            next_index=data["tested"],
        )
        
        return session
    except (KeyError, ValueError):
        return None


def format_checkpoint_summary(data: dict) -> str:
    tested = data.get("tested", 0)
    mode = data.get("mode", tr("Desconocido"))
    attack = data.get("attack", tr("Desconocido"))
    
    return tr("Punto de control: {tested} candidatos · {mode} · {attack}").format(
        tested=display_number(tested),
        mode=mode,
        attack=attack
    )
