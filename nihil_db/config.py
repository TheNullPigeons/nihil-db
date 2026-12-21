from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_HOME = Path.home() / ".nihil-db"


@dataclass(slots=True)
class AppConfig:
    db_path: Path
    current_workspace: str | None = None


def _fallback_home() -> Path:
    return Path.cwd() / ".nihil-db"


def home_dir() -> Path:
    # Point NIHIL_DB_HOME at a shared path to collaborate on the same database.
    env_home = os.environ.get("NIHIL_DB_HOME")
    if env_home:
        return Path(env_home).expanduser()
    return DEFAULT_HOME


_ensured_home: Path | None = None


def ensure_home() -> Path:
    # Writability doesn't change mid-process and this runs on nearly every
    # read/write path, so resolve and verify once per process.
    global _ensured_home
    if _ensured_home is not None:
        return _ensured_home
    target = home_dir()
    try:
        target.mkdir(parents=True, exist_ok=True)
        probe = target / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        _ensured_home = target
    except OSError:
        fallback = _fallback_home()
        fallback.mkdir(parents=True, exist_ok=True)
        _ensured_home = fallback
    return _ensured_home


def default_db_path() -> Path:
    return ensure_home() / "nihil-db.db"


def config_path() -> Path:
    return ensure_home() / "config.json"


def load_config() -> AppConfig:
    cfg_path = config_path()
    default_db = default_db_path()
    if not cfg_path.exists():
        cfg = AppConfig(db_path=default_db)
        save_config(cfg)
        return cfg

    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        # Corrupt config (crash mid-write by an older version): start over rather than break every command.
        cfg = AppConfig(db_path=default_db)
        save_config(cfg)
        return cfg
    except PermissionError:
        fallback_cfg = _fallback_home() / "config.json"
        if not fallback_cfg.exists():
            cfg = AppConfig(db_path=_fallback_home() / "nihil-db.db")
            save_config(cfg)
            return cfg
        raw = json.loads(fallback_cfg.read_text(encoding="utf-8"))
    return AppConfig(
        db_path=Path(raw.get("db_path", str(default_db))),
        current_workspace=raw.get("current_workspace"),
    )


def _atomic_write(path: Path, text: str) -> None:
    # Teammates may share this file: readers see the old or the new config, never half of one.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def save_config(config: AppConfig) -> None:
    cfg_path = config_path()
    payload = {
        "db_path": str(config.db_path),
        "current_workspace": config.current_workspace,
    }
    try:
        _atomic_write(cfg_path, json.dumps(payload, indent=2))
    except PermissionError:
        fallback_cfg = _fallback_home() / "config.json"
        fallback_cfg.parent.mkdir(parents=True, exist_ok=True)
        fallback_cfg.write_text(json.dumps(payload, indent=2), encoding="utf-8")
