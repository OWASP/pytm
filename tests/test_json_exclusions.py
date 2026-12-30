"""Threats excluded from a model stay excluded after a JSON round trip."""

import json

import pytest

from pytm import TM, Actor, Dataflow, Server
from pytm.json import loads
from pytm.pytm import to_serializable


@pytest.fixture(autouse=True)
def reset_tm():
    TM.reset()
    yield
    TM.reset()


def test_excluded_threats_round_trip():
    tm = TM("exclusions")
    Dataflow(Actor("User"), Server("Web"), "Request")
    assert tm.check()
    tm.resolve()
    assert "AA01" in {f.threat_id for f in tm.findings}

    TM._threatsExcluded = ["AA01"]
    tm.resolve()
    output = json.dumps(tm, default=to_serializable)

    TM.reset()
    loaded = loads(output)

    assert TM._threatsExcluded == ["AA01"]
    assert loaded.check()
    loaded.resolve()
    assert loaded.findings
    assert "AA01" not in {f.threat_id for f in loaded.findings}


def test_json_without_exclusions_keeps_current_ones():
    TM._threatsExcluded = ["AA01"]

    loads(json.dumps({"name": "tm"}))

    assert TM._threatsExcluded == ["AA01"]
