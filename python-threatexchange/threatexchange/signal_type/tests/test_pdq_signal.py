# Copyright (c) Meta Platforms, Inc. and affiliates.

import pickle
import typing as t
import weakref

from pathlib import Path

import pytest

from threatexchange.exchanges.impl.file_api import (
    FileCollaborationConfig,
    LocalFileSignalExchangeAPI,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.pdq_index import PDQIndex
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.signal_base import BytesHasher, SignalType
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashValidateCase,
)


class TestPdqSignal(SignalTypeAutoTest):
    TYPE = PdqSignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        canonical = "008102a5" * 8
        return [
            canonical,
            (canonical + "\n", canonical),
            (canonical.upper(), canonical),
            (" \t" + "00 81\t02 A5\n" * 8 + "\r", canonical),
        ]

    def get_compare_hash_cases(self) -> t.Iterable[THashValidateCase]:
        text = "008102a5" * 8
        return [(text, text)]


def test_pdq_value_round_trip() -> None:
    text = "008102a5" * 8
    value = PdqSignal.fromStr(text)

    assert type(value) is PdqSignal
    assert isinstance(value, SignalType)
    assert isinstance(value, BytesHasher)
    assert PdqSignal.get_name() == "pdq"
    assert PdqSignal.get_index_cls() is PDQIndex
    assert str(value) == text
    assert memoryview(value).readonly
    assert memoryview(value).tobytes() == bytes.fromhex(text)
    assert PdqSignal.fromStr(str(value)) == value
    assert hash(PdqSignal.fromStr(text)) == hash(value)
    restored = pickle.loads(pickle.dumps(value))
    assert type(restored) is PdqSignal
    assert restored == value


def test_pdq_index_preserves_file_exchange_rows(tmp_path: Path) -> None:
    canonical = "008102a5" * 8
    spelled = (canonical, canonical.upper(), bytes.fromhex(canonical).hex(" "))
    source = tmp_path / "synthetic-pdq.txt"
    contents = "\n".join(spelled) + "\n"
    source.write_text(contents)
    config = FileCollaborationConfig(
        name="synthetic", filename=str(source), signal_type="pdq"
    )
    exchange = LocalFileSignalExchangeAPI.for_collab(config)
    fetched = next(exchange.fetch_iter([PdqSignal], None)).updates
    entries = exchange.naive_convert_to_signal_type([PdqSignal], config, fetched)[
        PdqSignal
    ]
    assert set(entries) == set(spelled)
    assert all(entries[text] is fetched["pdq", text] for text in spelled)

    index = PdqSignal.get_index_cls().build(entries.items())
    assert len(index) == len(spelled)
    assert [text for text, _ in index.local_id_to_entry] == list(spelled)
    metadata_ids = {id(metadata) for metadata in entries.values()}
    for query in (*spelled, spelled[-1] + "\n"):
        matches = index.query(query)
        assert len(matches) == len(spelled)
        assert {id(match.metadata) for match in matches} == metadata_ids
        assert all(match.similarity_info.distance == 0 for match in matches)
    assert source.read_text() == contents


@pytest.mark.parametrize(
    "text",
    ["", "a" * 63, "a" * 65, "g" * 64, "0 0" + "aa" * 31, "aa" * 31, "aa" * 33],
)
def test_pdq_text_apis_reject_invalid_hex_or_length(text: str) -> None:
    with pytest.raises(ValueError):
        PdqSignal.fromStr(text)
    with pytest.raises(ValueError):
        PdqSignal.validate_signal_str(text)


def test_pdq_value_construction_and_layout() -> None:
    with pytest.raises(ValueError):
        PdqSignal(b"\x00" * 31)
    with pytest.raises(ValueError):
        PdqSignal.fromhex("00")

    value = PdqSignal(b"\x00" * 32)
    assert not hasattr(value, "__dict__")
    with pytest.raises(AttributeError):
        setattr(value, "extra", 1)
    with pytest.raises(TypeError):
        weakref.ref(value)

    # Ordinary unslotted signal classes still get their own dict and weakrefs.
    other = VideoMD5Signal()
    setattr(other, "extra", 1)
    assert vars(other) == {"extra": 1}
    assert weakref.ref(other)() is other


def test_packed_constructor_accepts_bytes_subclass() -> None:
    class PackedBytes(bytes):
        pass

    packed = PackedBytes(b"\x00\x81\x02\xa5" * 8)
    value = PdqSignal(packed=packed)
    assert type(value) is PdqSignal
    assert str(value) == "008102a5" * 8
    with pytest.raises(ValueError):
        PdqSignal(PackedBytes(packed[:-1]))


def test_get_similar_signal_uses_canonical_text() -> None:
    canonical = "008102a5" * 8
    assert PdqSignal.get_similar_signal(canonical + "\n", distance=0) == canonical
