# Copyright (c) Meta Platforms, Inc. and affiliates.

import argparse
from unittest.mock import Mock

import pytest
import requests

from threatexchange.cli.helpers import FlexFilesInputAction


@pytest.mark.parametrize(
    "input_path, final_path, suffix",
    [
        ("photo.jpg", "photo.jpg", ".jpg"),
        ("video.mp4", "video.mp4", ".mp4"),
        ("photo.png?name=.mp4#file.jpg", "photo.png?name=.mp4#file.jpg", ".png"),
        ("photo.jpg", "redirected/video.mov?name=.png#file.jpg", ".mov"),
        ("photo.jpg", "download?name=.png#file.jpg", ""),
        ("folder.jpg/download", "folder.jpg/download", ""),
        ("folder.jpg/", "folder.jpg/", ""),
        ("download", "download." + "x" * 300, ""),
    ],
)
def test_url_download_suffix(monkeypatch, tmp_path, input_path, final_path, suffix):
    response = Mock(spec=requests.Response)
    response.url = f"https://example.com/{final_path}"
    response.content = b"\x00downloaded content\xff"
    get = Mock(return_value=response)
    monkeypatch.setattr("threatexchange.cli.helpers.requests.get", get)
    monkeypatch.setattr("threatexchange.cli.helpers.tempfile.tempdir", str(tmp_path))
    monkeypatch.setattr("sys.argv", ["threatexchange"])
    parser = argparse.ArgumentParser()
    parser.add_argument("files", nargs=argparse.REMAINDER, action=FlexFilesInputAction)

    url = f"https://example.com/{input_path}"
    (path,) = parser.parse_args([url]).files

    assert path.parent == tmp_path
    assert path.suffix == suffix
    assert path.read_bytes() == response.content
    get.assert_called_once_with(url, allow_redirects=True)
    response.raise_for_status.assert_called_once_with()
