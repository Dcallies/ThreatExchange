# Copyright (c) Meta Platforms, Inc. and affiliates.

import json

import pytest
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.exchanges.clients.ncmec.hash_api import NCMECEnvironment


@pytest.fixture
def cli(
    te_cli: ThreatExchangeCLIE2eHelper,
) -> ThreatExchangeCLIE2eHelper:
    te_cli.COMMON_CALL_ARGS = ("config", "collab")
    return te_cli


def test_required_argument(cli: ThreatExchangeCLIE2eHelper) -> None:
    name = "A config name"
    cli.assert_cli_usage_error(("edit", "ncmec", "-C", name))
    cli.cli_call(
        "edit", "ncmec", "-C", name, f"--environment={NCMECEnvironment.test_NGO.name}"
    )
    cli.assert_cli_output((), expected_output=f"ncmec {name}")  # Defaults to list
    cli.assert_cli_output(("list",), expected_output=f"ncmec {name}")


@pytest.mark.parametrize(
    "field",
    ["environment", "name", "enabled"],
    ids=["missing-environment", "missing-name", "wrong-enabled-type"],
)
def test_list_skips_invalid_collab(cli, tmp_path, caplog, field):
    cli.cli_call(
        "edit",
        "ncmec",
        "-C",
        "healthy",
        f"--environment={NCMECEnvironment.test_NGO.name}",
    )
    healthy_path = tmp_path / "collab_configs" / "healthy.json"
    healthy_bytes = healthy_path.read_bytes()
    broken = json.loads(healthy_bytes)
    broken["name"] = "broken"
    if field == "enabled":
        broken[field] = "true"
    else:
        del broken[field]
    broken_path = healthy_path.with_name("broken.json")
    broken_bytes = json.dumps(broken).encode()
    broken_path.write_bytes(broken_bytes)
    caplog.clear()

    cli.assert_cli_output(("list",), expected_output="ncmec healthy")

    assert f"Failed to parse collab config: {broken_path}" in caplog.messages
    assert healthy_path.read_bytes() == healthy_bytes
    assert broken_path.read_bytes() == broken_bytes


def test_editing_collab(cli: ThreatExchangeCLIE2eHelper) -> None:
    name = "collab_name"
    expected = """
{
  "environment": "%s",
  "name": "collab_name",
  "api": "ncmec",
  "enabled": true,
  "only_esp_ids": []
}
    """.strip()
    cli.cli_call(
        "edit",
        "ncmec",
        "-C",
        name,
        f"--environment={NCMECEnvironment.test_NGO.name}",
    )
    cli.assert_cli_output(["print", name], expected % NCMECEnvironment.test_NGO.value)
    cli.cli_call(
        "edit",
        "ncmec",
        name,
        f"--environment={NCMECEnvironment.test_Exploitative.name}",
    )

    cli.assert_cli_output(
        ["print", name], expected % NCMECEnvironment.test_Exploitative.value
    )


def test_complex_types(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.cli_call(
        "tx",
        "config",
        "extensions",
        "add",
        "threatexchange.cli.tests.fake_extension",
    )
    cli.cli_call(
        "edit",
        "fake",
        "fake",
        "--an-int=1",
        "--a-str=a",
        "--an-enum=OPTION_A",
        "--a-list=1,2,3",
        "--a-set=3,2",
        "--create",
    )
    expected = """
{
  "an_int": 1,
  "a_str": "a",
  "a_list": [
    "1",
    "2",
    "3"
  ],
  "a_set": [
    2,
    3
  ],
  "an_enum": "a",
  "name": "fake",
  "api": "fake",
  "enabled": true,
  "optional": null
}
    """.strip()
    cli.assert_cli_output(["print", "fake"], expected)
