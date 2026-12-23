from __future__ import annotations

import pytest

from verifymcp.proxy import _JsonRejected, parse_json_strict


def test_valid_json_is_parsed() -> None:
    value = parse_json_strict(b'{"a":1,"b":[true,false,null,1.5,"x"],"c":{"d":2}}')
    assert value == {"a": 1, "b": [True, False, None, 1.5, "x"], "c": {"d": 2}}


@pytest.mark.parametrize(
    "payload",
    [
        b'{"a":1,"a":2}',
        b'{"x":{"a":1,"a":2}}',
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'{"x":-Infinity}',
        b'{"x":1e400}',
        b'{"x":-1e400}',
        b"{" * 10000 + b"}" * 10000,
        b'{"x":"\xff"}',
        b'{"x":"\\ud800"}',
        b'{"\\udfff":1}',
        b'{"x":"\\ud83d"}',
        b"not json",
        b"",
    ],
)
def test_invalid_or_ambiguous_json_is_rejected(payload: bytes) -> None:
    with pytest.raises(_JsonRejected):
        parse_json_strict(payload)


def test_valid_surrogate_pair_is_combined() -> None:
    assert parse_json_strict(b'{"emoji":"\\ud83d\\ude00"}') == {"emoji": "😀"}


def test_valid_deep_json_within_python_limits_parses() -> None:
    depth = 100
    payload = ("[" * depth + "1" + "]" * depth).encode()
    value = parse_json_strict(payload)
    current = value
    for _ in range(depth):
        current = current[0]
    assert current == 1
