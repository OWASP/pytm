"""Tests for command line argument parsing."""

import sys

import pytest

from pytm.pytm import get_args


@pytest.mark.parametrize(
    "argv, expected",
    [
        (["0"], [0]),
        (["0,1"], [0, 1]),
        (["0", "1"], [0, 1]),
        (["0,1", "2"], [0, 1, 2]),
        (["0, 1"], [0, 1]),
    ],
)
def test_levels(monkeypatch, argv, expected):
    monkeypatch.setattr(sys, "argv", ["tm.py", "--dfd", "--levels", *argv])

    assert get_args().levels == expected


def test_levels_default(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["tm.py", "--dfd"])

    assert get_args().levels is None


@pytest.mark.parametrize("value", ["a", "0,b", "0,", ""])
def test_levels_rejects_non_integers(monkeypatch, capsys, value):
    monkeypatch.setattr(sys, "argv", ["tm.py", "--levels", value])

    with pytest.raises(SystemExit):
        get_args()

    assert f"invalid level: {value!r}" in capsys.readouterr().err
