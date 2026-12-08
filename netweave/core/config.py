"""Centralized configuration.

Settings come from three layers, later layers win:

1. Built in defaults (safe: loopback only, no public targets, AI optional).
2. A TOML file: ``$NETWEAVE_CONFIG`` if set, otherwise
   ``$XDG_CONFIG_HOME/netweave/config.toml`` (usually ``~/.config/netweave/config.toml``).
3. A small set of environment variables, documented in ``ENV_OVERRIDES``.

Nothing else reads environment variables or configuration files.
"""

from __future__ import annotations

import ipaddress
import os
import tomllib
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from netweave.core.exceptions import ConfigError

ScanProfileName = Literal["quick", "standard", "full"]

#: Environment variable name -> (section, key)
ENV_OVERRIDES: dict[str, tuple[str, str]] = {
    "NETWEAVE_DATA_DIR": ("general", "data_dir"),
    "NETWEAVE_LOG_LEVEL": ("general", "log_level"),
    "NETWEAVE_OLLAMA_URL": ("ai", "ollama_url"),
    "NETWEAVE_NMAP_PATH": ("scan", "nmap_path"),
}


STARTER_CONFIG = """\
# NetWeave configuration
# Location: ~/.config/netweave/config.toml (or set NETWEAVE_CONFIG=/path/to/file)
# Every setting is optional. Values shown are the defaults.

[general]
# Where the database, evidence, reports and logs are kept.
# data_dir = "~/.local/share/netweave"
log_level = "INFO"
# Public internet addresses are refused unless this is true.
# Only enable it if you have written authorization for the targets.
allow_public_targets = false

[scan]
nmap_path = "nmap"
# quick, standard or full
default_profile = "standard"
# Per host Nmap timeout in seconds; the whole scan gets 30 seconds more.
timeout_seconds = 900
# Largest number of addresses a single scan may cover.
max_targets = 256
# Nmap OS fingerprinting needs root. Without root it is skipped with a warning.
os_detection = false

[ai]
enabled = true
ollama_url = "http://127.0.0.1:11434"
# Scan data stays on this machine unless you explicitly allow a remote Ollama.
allow_remote_ollama = false
timeout_seconds = 120
max_retries = 1
temperature = 0.1
max_output_tokens = 1024
max_models_per_review = 5

# The council. Models that are not installed are skipped.
[[ai.council]]
model = "qwen2.5-coder:7b"
role = "Battle Mage"
weight = 3

[[ai.council]]
model = "llama3.2"
role = "Scout"
weight = 2

[[ai.council]]
model = "mistral"
role = "Duelist"
weight = 2

[dashboard]
host = "127.0.0.1"
port = 8765
# Binding to anything other than loopback requires allow_remote = true.
allow_remote = false
# Extra Host header values to accept (for example a name in /etc/hosts).
allowed_hosts = []

[jobs]
max_concurrent = 2
max_queued = 20

[limits]
max_import_bytes = 52428800
max_services_in_prompt = 150
max_script_output_chars = 4000
"""


def _default_data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "netweave"


def default_config_path() -> Path:
    explicit = os.environ.get("NETWEAVE_CONFIG")
    if explicit:
        return Path(explicit).expanduser()
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "netweave" / "config.toml"


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class GeneralSettings(_Section):
    data_dir: Path = Field(default_factory=_default_data_dir)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    allow_public_targets: bool = False

    @field_validator("data_dir", mode="before")
    @classmethod
    def _expand(cls, value: Any) -> Any:
        if isinstance(value, str):
            return Path(value).expanduser()
        return value

    @field_validator("log_level", mode="before")
    @classmethod
    def _upper(cls, value: Any) -> Any:
        return value.upper() if isinstance(value, str) else value


class ScanSettings(_Section):
    nmap_path: str = "nmap"
    default_profile: ScanProfileName = "standard"
    timeout_seconds: int = Field(default=900, ge=10, le=86_400)
    max_targets: int = Field(default=256, ge=1, le=65_536)
    os_detection: bool = False


class CouncilMember(_Section):
    model: str = Field(min_length=1, max_length=200)
    role: str = Field(default="Analyst", min_length=1, max_length=60)
    weight: int = Field(default=1, ge=1, le=10)


def _default_council() -> list[CouncilMember]:
    # The original NetWeave council, kept for continuity.
    return [
        CouncilMember(model="qwen2.5-coder:7b", role="Battle Mage", weight=3),
        CouncilMember(model="llama3.2", role="Scout", weight=2),
        CouncilMember(model="mistral", role="Duelist", weight=2),
    ]


class AISettings(_Section):
    enabled: bool = True
    ollama_url: str = "http://127.0.0.1:11434"
    allow_remote_ollama: bool = False
    timeout_seconds: float = Field(default=120.0, ge=1, le=3600)
    max_retries: int = Field(default=1, ge=0, le=5)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_output_tokens: int = Field(default=1024, ge=64, le=8192)
    max_models_per_review: int = Field(default=5, ge=1, le=10)
    council: list[CouncilMember] = Field(default_factory=_default_council)

    @field_validator("ollama_url")
    @classmethod
    def _valid_url(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("ollama_url must look like http://127.0.0.1:11434")
        return value.rstrip("/")

    @model_validator(mode="after")
    def _loopback_unless_allowed(self) -> AISettings:
        if not self.allow_remote_ollama and not is_loopback_host(
            urlsplit(self.ollama_url).hostname
        ):
            raise ValueError(
                "ollama_url points away from this machine; set allow_remote_ollama = true "
                "if you really want scan data to leave the host"
            )
        return self


class DashboardSettings(_Section):
    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65_535)
    allow_remote: bool = False
    allowed_hosts: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _loopback_unless_allowed(self) -> DashboardSettings:
        if not self.allow_remote and not is_loopback_host(self.host):
            raise ValueError(
                "dashboard.host is not a loopback address; set dashboard.allow_remote = true "
                "to expose the dashboard on the network (not recommended)"
            )
        return self

    def effective_allowed_hosts(self) -> set[str]:
        hosts = {"127.0.0.1", "localhost", "::1", self.host}
        hosts.update(self.allowed_hosts)
        return {h.strip("[]").lower() for h in hosts}


class JobSettings(_Section):
    max_concurrent: int = Field(default=2, ge=1, le=16)
    max_queued: int = Field(default=20, ge=1, le=1000)


class LimitSettings(_Section):
    max_import_bytes: int = Field(default=50 * 1024 * 1024, ge=1024, le=1024 * 1024 * 1024)
    max_services_in_prompt: int = Field(default=150, ge=1, le=2000)
    max_script_output_chars: int = Field(default=4000, ge=100, le=100_000)


class Settings(_Section):
    general: GeneralSettings = Field(default_factory=GeneralSettings)
    scan: ScanSettings = Field(default_factory=ScanSettings)
    ai: AISettings = Field(default_factory=AISettings)
    dashboard: DashboardSettings = Field(default_factory=DashboardSettings)
    jobs: JobSettings = Field(default_factory=JobSettings)
    limits: LimitSettings = Field(default_factory=LimitSettings)

    # Where the settings came from, for the Settings view. Not user configurable.
    source: str = Field(default="defaults", exclude=True)

    @property
    def data_dir(self) -> Path:
        return self.general.data_dir

    @property
    def database_path(self) -> Path:
        return self.data_dir / "netweave.db"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def tmp_dir(self) -> Path:
        return self.data_dir / "tmp"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    def redacted_dict(self) -> dict[str, Any]:
        """Settings as a plain dict for display. Contains no secrets today,
        but routed through one function so that stays true."""
        data = self.model_dump(mode="json")
        data["general"]["data_dir"] = str(self.data_dir)
        return data


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    host = host.strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_settings(
    path: Path | None = None,
    *,
    environ: dict[str, str] | None = None,
    overrides: dict[str, Any] | None = None,
) -> Settings:
    """Load settings from file and environment.

    ``path`` None means the default location; a missing default file is fine,
    but an explicitly named file that does not exist is an error.
    """
    env = os.environ if environ is None else environ
    explicit = path is not None or "NETWEAVE_CONFIG" in env
    config_path = path if path is not None else default_config_path()

    raw: dict[str, Any] = {}
    source = "defaults"
    if config_path.exists():
        try:
            raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(
                f"Could not read configuration file {config_path}: {exc}",
                hint="Compare it with config.example.toml",
            ) from exc
        source = str(config_path)
    elif explicit:
        raise ConfigError(f"Configuration file {config_path} does not exist")

    env_layer: dict[str, Any] = {}
    for var, (section, key) in ENV_OVERRIDES.items():
        if var in env and env[var] != "":
            env_layer.setdefault(section, {})[key] = env[var]
    if env_layer:
        source = f"{source} + environment"

    merged = _merge(_merge(raw, env_layer), overrides or {})
    try:
        settings = Settings.model_validate(merged)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()
        )
        raise ConfigError(f"Invalid configuration: {problems}") from exc
    return settings.model_copy(update={"source": source})
