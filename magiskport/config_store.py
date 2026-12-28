from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List


@dataclass
class RecentSession:
    source_root: str
    target_root: str
    output_dir: str
    verdict: str
    score: int
    total_deps: int
    created_at: str


@dataclass
class UserSettings:
    last_source_root: str = ""
    last_target_root: str = ""
    last_output_dir: str = ""
    extraction_mode: str = "EXHAUSTIVE_SAFE"
    recent_sessions: List[RecentSession] = field(default_factory=list)


def get_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".config")
    cfg_dir = base / "magiskport"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    return cfg_dir / "settings.json"


def load_settings() -> UserSettings:
    path = get_config_path()
    if not path.is_file():
        return UserSettings(last_output_dir=str(Path.home() / "MagiskPort_Exports"))
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        sessions = [
            RecentSession(**s)
            for s in raw.get("recent_sessions", [])
            if isinstance(s, dict) and "source_root" in s
        ]
        return UserSettings(
            last_source_root=str(raw.get("last_source_root", "")),
            last_target_root=str(raw.get("last_target_root", "")),
            last_output_dir=str(raw.get("last_output_dir", str(Path.home() / "MagiskPort_Exports"))),
            extraction_mode=str(raw.get("extraction_mode", "EXHAUSTIVE_SAFE")),
            recent_sessions=sessions[:12],
        )
    except Exception:
        return UserSettings(last_output_dir=str(Path.home() / "MagiskPort_Exports"))


def save_settings(settings: UserSettings) -> None:
    path = get_config_path()
    data = asdict(settings)
    data["recent_sessions"] = data["recent_sessions"][:12]
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
