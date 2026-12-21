"""Configuration management for CVEHUNTER.

Loads YAML defaults, optional user config file, and environment variables (.env).
API secrets are read from environment variables only and never persisted to SQLite.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

from app import __app_name__, __version__

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _default_data_dir() -> Path:
    env_home = os.getenv("CVEHUNTER_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()
    if os.name == "nt":
        base = Path(os.getenv("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return (base / "cvehunter").resolve()
    xdg_data = os.getenv("XDG_DATA_HOME")
    base = Path(xdg_data) if xdg_data else (Path.home() / ".local" / "share")
    return (base / "cvehunter").resolve()


def _default_config_dir() -> Path:
    env_home = os.getenv("CVEHUNTER_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve() / "config"
    if os.name == "nt":
        base = Path(os.getenv("APPDATA") or (Path.home() / "AppData" / "Roaming"))
        return (base / "cvehunter").resolve()
    xdg_cfg = os.getenv("XDG_CONFIG_HOME")
    base = Path(xdg_cfg) if xdg_cfg else (Path.home() / ".config")
    return (base / "cvehunter").resolve()


@dataclass
class NVDConfig:
    base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    timeout_seconds: float = 25.0
    max_retries: int = 3
    rate_limit_unauthenticated: int = 5
    rate_limit_authenticated: int = 50


@dataclass
class CISAKEVConfig:
    feed_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    mirror_url: str = (
        "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
    )
    timeout_seconds: float = 30.0


@dataclass
class MitreConfig:
    base_url: str = "https://cveawg.mitre.org/api/cve"
    timeout_seconds: float = 20.0


@dataclass
class GitHubConfig:
    api_url: str = "https://api.github.com"
    timeout_seconds: float = 20.0


@dataclass
class AppConfig:
    name: str = __app_name__
    version: str = __version__
    theme: str = "dark_navy"
    safe_lab_mode: bool = True

    data_dir: Path = field(default_factory=_default_data_dir)
    config_dir: Path = field(default_factory=_default_config_dir)
    db_path: Path | None = None
    cache_ttl_seconds: int = 3600

    nvd: NVDConfig = field(default_factory=NVDConfig)
    cisa_kev: CISAKEVConfig = field(default_factory=CISAKEVConfig)
    mitre: MitreConfig = field(default_factory=MitreConfig)
    github: GitHubConfig = field(default_factory=GitHubConfig)

    poll_interval_minutes: int = 60
    api_host: str = "127.0.0.1"
    api_port: int = 8765

    log_level: str = "INFO"
    log_max_bytes: int = 5_242_880
    log_backup_count: int = 3

    # Optional in-memory runtime API keys (loaded from env / .env, never stored in SQLite)
    nvd_api_key: str | None = field(default=None, repr=False)
    github_token: str | None = field(default=None, repr=False)

    def ensure_directories(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)

    @property
    def resolved_db_path(self) -> Path:
        if self.db_path is not None:
            return self.db_path.expanduser().resolve()
        return (self.data_dir / "cvehunter.db").resolve()

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def log_file(self) -> Path:
        return self.logs_dir / "cvehunter.log"

    @property
    def backups_dir(self) -> Path:
        return self.data_dir / "backups"

    @property
    def exports_dir(self) -> Path:
        return self.data_dir / "exports"

    @property
    def env_file(self) -> Path:
        return self.config_dir / ".env"


def _deep_get(data: dict[str, Any], *keys: str, default: Any = None) -> Any:
    current: Any = data
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return default
        current = current[key]
    return current if current is not None else default


def load_config(config_path: Path | str | None = None) -> AppConfig:
    """Load CVEHUNTER configuration from YAML files and environment variables."""
    # Load .env from project root and user config dir (non-overriding so shell env wins).
    user_cfg_dir = _default_config_dir()
    if (user_cfg_dir / ".env").is_file():
        load_dotenv(user_cfg_dir / ".env", override=False)
    if (PROJECT_ROOT / ".env").is_file():
        load_dotenv(PROJECT_ROOT / ".env", override=False)

    candidates: list[Path] = []
    if config_path:
        candidates.append(Path(config_path).expanduser())
    env_cfg = os.getenv("CVEHUNTER_CONFIG")
    if env_cfg:
        candidates.append(Path(env_cfg).expanduser())
    candidates.append(user_cfg_dir / "config.yaml")
    candidates.append(PROJECT_ROOT / "config.yaml")

    raw: dict[str, Any] = {}
    for candidate in candidates:
        if candidate.is_file():
            try:
                loaded = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
                if isinstance(loaded, dict):
                    raw = loaded
                    break
            except Exception:
                continue

    cfg = AppConfig(
        name=str(_deep_get(raw, "app", "name", default=__app_name__)),
        version=str(_deep_get(raw, "app", "version", default=__version__)),
        theme=str(_deep_get(raw, "app", "theme", default="dark_navy")),
        safe_lab_mode=bool(_deep_get(raw, "app", "safe_lab_mode", default=True)),
        cache_ttl_seconds=int(_deep_get(raw, "database", "cache_ttl_seconds", default=3600)),
        nvd=NVDConfig(
            base_url=str(
                _deep_get(
                    raw,
                    "apis",
                    "nvd",
                    "base_url",
                    default="https://services.nvd.nist.gov/rest/json/cves/2.0",
                )
            ),
            timeout_seconds=float(_deep_get(raw, "apis", "nvd", "timeout_seconds", default=25.0)),
            max_retries=int(_deep_get(raw, "apis", "nvd", "max_retries", default=3)),
            rate_limit_unauthenticated=int(
                _deep_get(raw, "apis", "nvd", "rate_limit_unauthenticated", default=5)
            ),
            rate_limit_authenticated=int(
                _deep_get(raw, "apis", "nvd", "rate_limit_authenticated", default=50)
            ),
        ),
        cisa_kev=CISAKEVConfig(
            feed_url=str(
                _deep_get(
                    raw,
                    "apis",
                    "cisa_kev",
                    "feed_url",
                    default="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                )
            ),
            mirror_url=str(
                _deep_get(
                    raw,
                    "apis",
                    "cisa_kev",
                    "mirror_url",
                    default="https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
                )
            ),
            timeout_seconds=float(_deep_get(raw, "apis", "cisa_kev", "timeout_seconds", default=30.0)),
        ),
        mitre=MitreConfig(
            base_url=str(
                _deep_get(
                    raw,
                    "apis",
                    "mitre",
                    "base_url",
                    default="https://cveawg.mitre.org/api/cve",
                )
            ),
            timeout_seconds=float(_deep_get(raw, "apis", "mitre", "timeout_seconds", default=20.0)),
        ),
        github=GitHubConfig(
            api_url=str(
                _deep_get(raw, "apis", "github", "api_url", default="https://api.github.com")
            ),
            timeout_seconds=float(_deep_get(raw, "apis", "github", "timeout_seconds", default=20.0)),
        ),
        poll_interval_minutes=int(_deep_get(raw, "watchlist", "poll_interval_minutes", default=60)),
        api_host=str(_deep_get(raw, "local_api", "host", default="127.0.0.1")),
        api_port=int(_deep_get(raw, "local_api", "port", default=8765)),
        log_level=str(os.getenv("CVEHUNTER_LOG_LEVEL") or _deep_get(raw, "logging", "level", default="INFO")).upper(),
        log_max_bytes=int(_deep_get(raw, "logging", "max_bytes", default=5_242_880)),
        log_backup_count=int(_deep_get(raw, "logging", "backup_count", default=3)),
        nvd_api_key=(os.getenv("NVD_API_KEY") or "").strip() or None,
        github_token=(os.getenv("GITHUB_TOKEN") or "").strip() or None,
    )

    yaml_db_path = str(_deep_get(raw, "database", "path", default="") or "").strip()
    env_db_path = (os.getenv("CVEHUNTER_DB_PATH") or "").strip()
    if env_db_path:
        cfg.db_path = Path(env_db_path)
    elif yaml_db_path:
        cfg.db_path = Path(yaml_db_path)

    return cfg


def save_api_key_to_env_file(cfg: AppConfig, key_name: str, value: str) -> Path:
    """Persist an API key to the user config .env file with restrictive permissions.

    Only allowed key names may be written; keys are never written to SQLite.
    """
    allowed = {"NVD_API_KEY", "GITHUB_TOKEN"}
    if key_name not in allowed:
        raise ValueError(f"Unsupported secret key name: {key_name}")
    cfg.ensure_directories()
    env_path = cfg.env_file
    lines: list[str] = []
    found = False
    clean_val = value.replace("\n", "").replace("\r", "").strip()
    if env_path.is_file():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith(f"{key_name}=") or stripped.startswith(f"export {key_name}="):
                lines.append(f"{key_name}={clean_val}")
                found = True
            else:
                lines.append(line)
    if not found:
        lines.append(f"{key_name}={clean_val}")
    env_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    try:
        os.chmod(env_path, 0o600)
    except OSError:
        pass
    if key_name == "NVD_API_KEY":
        cfg.nvd_api_key = clean_val or None
    elif key_name == "GITHUB_TOKEN":
        cfg.github_token = clean_val or None
    return env_path
