# Copyright (c) Meta Platforms, Inc. and affiliates.

from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from dacite import WrongTypeError
import pytest

from threatexchange.utils import dataclass_json


class Mode(Enum):
    ACTIVE = "active"


@dataclass
class Config:
    enabled: bool
    mode: Mode
    labels: set[str]
    limits: tuple[int, int]


@dataclass
class BytesConfig:
    payload: bytes


@pytest.fixture
def saved_config(tmp_path: Path) -> tuple[Path, Config]:
    path = tmp_path / "config.json"
    config = Config(True, Mode.ACTIVE, {"example"}, (1, 2))
    dataclass_json.dataclass_dump_file(path, config)
    return path, config


def test_dump_file_preserves_config_on_wrong_type(
    saved_config: tuple[Path, Config],
) -> None:
    path, config = saved_config
    original = path.read_bytes()
    setattr(config, "enabled", "false")

    with pytest.raises(WrongTypeError):
        dataclass_json.dataclass_dump_file(path, config)

    assert path.read_bytes() == original


def test_dump_file_preserves_config_on_json_encoding_error(
    saved_config: tuple[Path, Config],
) -> None:
    path, _ = saved_config
    original = path.read_bytes()

    with pytest.raises(TypeError):
        dataclass_json.dataclass_dump_file(path, BytesConfig(b"not JSON"))

    assert path.read_bytes() == original


def test_dump_file_round_trip(saved_config: tuple[Path, Config]) -> None:
    path, config = saved_config
    config.enabled = False

    dataclass_json.dataclass_dump_file(path, config)

    assert path.read_text() == dataclass_json.dataclass_dumps(config)
    assert dataclass_json.dataclass_load_file(path, Config) == config
