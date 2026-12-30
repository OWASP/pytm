"""Calling TM.resolve() again must not keep findings of the previous run."""

import json

import pytest

from pytm import TM, Server


@pytest.fixture(autouse=True)
def reset_tm():
    TM.reset()
    yield
    TM.reset()


@pytest.fixture
def threats_file(tmp_path):
    path = tmp_path / "threats.json"
    path.write_text(
        json.dumps(
            [
                {
                    "SID": "T1",
                    "target": ["Server"],
                    "condition": "not target.controls.isHardened",
                }
            ]
        ),
        encoding="utf-8",
    )
    return str(path)


def test_mitigated_finding_is_cleared(threats_file):
    tm = TM("resolve again", threatsFile=threats_file)
    web = Server("Web")
    tm.resolve()
    assert [f.threat_id for f in web.findings] == ["T1"]

    web.controls.isHardened = True
    tm.resolve()

    assert tm.findings == []
    assert web.findings == []


def test_excluded_finding_is_cleared(threats_file):
    tm = TM("resolve again", threatsFile=threats_file)
    web = Server("Web")
    tm.resolve()
    assert [f.threat_id for f in web.findings] == ["T1"]

    TM._threatsExcluded = ["T1"]
    tm.resolve()

    assert web.findings == []
