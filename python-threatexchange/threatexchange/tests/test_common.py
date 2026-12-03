# Copyright (c) Meta Platforms, Inc. and affiliates.

import argparse
from unittest.mock import Mock

import pytest
import threatexchange.common


@pytest.mark.parametrize("use_kwargs", [False, True])
def test_argparse_choices_valid_conversion(use_kwargs):
    converter = Mock(side_effect=int)
    kwargs = threatexchange.common.argparse_choices_pre_type_kwargs(
        ["1", "2"], converter
    )
    if not use_kwargs:
        kwargs = {
            "type": threatexchange.common.argparse_choices_pre_type(
                ["1", "2"], converter
            )
        }
    parser = argparse.ArgumentParser()
    parser.add_argument("choice", **kwargs)
    assert parser.parse_args(["2"]).choice == 2
    converter.assert_called_once_with("2")


@pytest.mark.parametrize("use_kwargs", [False, True])
def test_argparse_choices_invalid_before_conversion(use_kwargs, capsys):
    converter = Mock(side_effect=int)
    kwargs = threatexchange.common.argparse_choices_pre_type_kwargs(
        ["1", "2"], converter
    )
    if not use_kwargs:
        kwargs = {
            "type": threatexchange.common.argparse_choices_pre_type(
                ["1", "2"], converter
            )
        }
    parser = argparse.ArgumentParser(prog="test")
    parser.add_argument("choice", **kwargs)
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["01"])
    assert exc.value.code == 2
    converter.assert_not_called()
    argument = "{1,2}" if use_kwargs else "choice"
    assert capsys.readouterr().err.endswith(
        f"test: error: argument {argument}: invalid choice: 01 (choose from '1', '2')\n"
    )


def test_argparse_choices_kwargs_help():
    kwargs = threatexchange.common.argparse_choices_pre_type_kwargs(["1", "2"], int)
    assert set(kwargs) == {"type", "metavar"}
    assert kwargs["metavar"] == "{1,2}"
    parser = argparse.ArgumentParser(prog="test", add_help=False)
    parser.add_argument("--choice", help="Select a choice", **kwargs)
    assert parser.format_help() == (
        "usage: test [--choice {1,2}]\n\n"
        "options:\n  --choice {1,2}  Select a choice\n"
    )


def test_camel_case_to_underscore():
    assert threatexchange.common.camel_case_to_underscore("AbcXyz") == "abc_xyz"
