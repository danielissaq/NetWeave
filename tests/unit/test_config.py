from __future__ import annotations

from pathlib import Path

import pytest

from netweave.core.config import STARTER_CONFIG, Settings, is_loopback_host, load_settings
from netweave.core.exceptions import ConfigError

REPO = Path(__file__).resolve().parents[2]


def test_defaults_are_safe() -> None:
    settings = load_settings()
    assert settings.dashboard.host == "127.0.0.1"
    assert settings.dashboard.allow_remote is False
    assert settings.general.allow_public_targets is False
    assert settings.ai.ollama_url == "http://127.0.0.1:11434"
    assert settings.scan.os_detection is False
    assert settings.source == "defaults"


def test_file_and_environment_layers(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('[scan]\ndefault_profile = "quick"\n[general]\nlog_level = "debug"\n')
    settings = load_settings(config, environ={"NETWEAVE_DATA_DIR": str(tmp_path / "d")})
    assert settings.scan.default_profile == "quick"
    assert settings.general.log_level == "DEBUG"
    assert settings.data_dir == tmp_path / "d"
    assert "environment" in settings.source


def test_missing_explicit_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="does not exist"):
        load_settings(tmp_path / "nope.toml")


def test_invalid_toml_is_reported(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text("[scan\n")
    with pytest.raises(ConfigError, match="Could not read"):
        load_settings(config)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ('[scan]\ndefault_profile = "insane"\n', "default_profile"),
        ("[scan]\ntimeout_seconds = 1\n", "timeout_seconds"),
        ('[ai]\nollama_url = "http://10.0.0.5:11434"\n', "allow_remote_ollama"),
        ('[dashboard]\nhost = "0.0.0.0"\n', "allow_remote"),
        ("[unknown]\nx = 1\n", "unknown"),
        ('[ai]\nollama_url = "ftp://x"\n', "ollama_url"),
    ],
)
def test_invalid_values_are_rejected(tmp_path: Path, content: str, message: str) -> None:
    config = tmp_path / "config.toml"
    config.write_text(content)
    with pytest.raises(ConfigError, match=message):
        load_settings(config)


def test_remote_exposure_needs_explicit_opt_in(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[dashboard]\nhost = "0.0.0.0"\nallow_remote = true\n'
        '[ai]\nollama_url = "http://10.0.0.5:11434"\nallow_remote_ollama = true\n'
    )
    settings = load_settings(config)
    assert settings.dashboard.host == "0.0.0.0"
    assert "0.0.0.0" in settings.dashboard.effective_allowed_hosts()


def test_starter_config_matches_defaults(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(STARTER_CONFIG)
    loaded = load_settings(config)
    defaults = Settings()
    assert loaded.model_dump(exclude={"general": {"data_dir"}}) == defaults.model_dump(
        exclude={"general": {"data_dir"}}
    )


def test_example_config_in_repository_is_the_starter_config() -> None:
    assert (REPO / "config.example.toml").read_text() == STARTER_CONFIG


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("localhost", True),
        ("::1", True),
        ("[::1]", True),
        ("10.0.0.1", False),
        ("example.com", False),
        ("", False),
        (None, False),
    ],
)
def test_is_loopback_host(host: str | None, expected: bool) -> None:
    assert is_loopback_host(host) is expected
