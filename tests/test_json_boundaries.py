"""Nested boundaries in JSON input load back, and bad parent names are reported."""

import json

import pytest

from pytm import TM, Actor, Boundary, Dataflow, Server
from pytm.json import loads
from pytm.pytm import to_serializable


@pytest.fixture(autouse=True)
def reset_tm():
    TM.reset()
    yield
    TM.reset()


def test_nested_boundaries_round_trip():
    tm = TM("nested boundaries")
    outer = Boundary("Outer")
    inner = Boundary("Inner", inBoundary=outer)
    Dataflow(Actor("User", inBoundary=outer), Server("Web", inBoundary=inner), "Req")
    assert tm.check()
    output = json.dumps(tm, default=to_serializable)

    TM.reset()
    tm2 = loads(output)

    boundaries = {b.name: b for b in tm2._boundaries}
    assert boundaries["Outer"].inBoundary is None
    assert boundaries["Inner"].inBoundary is boundaries["Outer"]
    assert tm2.check()


def test_unknown_parent_boundary_raises_value_error():
    payload = json.dumps(
        {
            "name": "tm",
            "boundaries": [
                {"name": "Outer"},
                {"name": "Inner", "inBoundary": "Missing"},
            ],
        }
    )

    with pytest.raises(
        ValueError, match="boundary Inner references invalid boundary Missing"
    ):
        loads(payload)
