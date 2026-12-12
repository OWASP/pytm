"""Tests for opt-in unset-omitting JSON serialization (--exclude-unset / dumps)."""

import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

from pytm import (
    TM,
    Actor,
    Assumption,
    Boundary,
    Classification,
    Controls,
    Data,
    Dataflow,
    Datastore,
    DatastoreType,
    Lifetime,
    Server,
    dump,
    dumps,
    loads,
)
from pytm.pytm import to_serializable

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def reset_tm():
    random.seed(0)
    TM.reset()
    yield
    TM.reset()


def test_default_dumps_matches_to_serializable():
    tm = TM("compat", description="legacy json compatibility")
    client = Actor("Client")
    api = Server("API", protocol="HTTPS", port=443)
    Dataflow(client, api, "call")
    assert tm.check()

    expected = json.dumps(tm, default=to_serializable, sort_keys=True)
    actual = dumps(tm, sort_keys=True)
    assert actual == expected


def test_exclude_unset_distinguishes_explicit_false_from_unspecified():
    tm = TM("tristate", description="explicit vs unset")
    client = Actor("Client")
    api = Server("API")
    api.controls.validatesInput = True
    api.controls.checksInputBounds = False  # explicit False
    mongo = Datastore("Mongo", storesPII=True)  # isSQL left unset
    pg = Datastore("Postgres", type=DatastoreType.SQL, isSQL=True, storesPII=True)
    Dataflow(client, api, "request", protocol="HTTPS")
    Dataflow(api, mongo, "write doc")
    Dataflow(api, pg, "write row")
    assert tm.check()

    parsed = json.loads(dumps(tm, exclude_unset=True))
    elems = {e["name"]: e for e in parsed["elements"]}
    flows = {f["name"]: f for f in parsed["flows"]}

    assert elems["API"]["controls"] == {
        "validatesInput": True,
        "checksInputBounds": False,
    }
    assert "isHardened" not in elems["API"]["controls"]
    assert "controls" not in elems["Client"]
    assert "isSQL" not in elems["Mongo"]
    assert elems["Postgres"]["isSQL"] is True
    assert elems["Postgres"]["type"] == "DatastoreType.SQL"

    assert flows["request"]["protocol"] == "HTTPS"
    assert "dstPort" not in flows["request"]
    assert "levels" not in flows["request"]
    assert "controls" not in flows["request"]


def test_exclude_unset_keeps_propagated_endpoint_defaults():
    tm = TM("propagated", description="propagated endpoint values")
    client = Actor("Client")
    lb = Server(
        "LB",
        protocol="HTTPS",
        port=443,
        controls=Controls(isEncrypted=True),
    )
    db = Datastore("DB")
    db.controls.isEncryptedAtRest = True
    record = Data("Record", isStored=True)
    Dataflow(client, lb, "ingress", data=record)
    Dataflow(lb, db, "persist", data=record)
    assert tm.check()

    parsed = json.loads(dumps(tm, exclude_unset=True))
    flows = {f["name"]: f for f in parsed["flows"]}
    data_objs = {d["name"]: d for d in parsed["data"]}

    assert flows["ingress"]["protocol"] == "HTTPS"
    assert flows["ingress"]["dstPort"] == 443
    assert flows["ingress"]["controls"] == {"isEncrypted": True}
    assert "authenticatesDestination" not in flows["ingress"]["controls"]

    assert "protocol" not in flows["persist"]
    assert "dstPort" not in flows["persist"]
    assert "controls" not in flows["persist"]

    assert data_objs["Record"]["isDestEncryptedAtRest"] is True
    assert "isSourceEncryptedAtRest" not in data_objs["Record"]


def test_exclude_unset_keeps_in_place_mutated_collections():
    tm = TM("mutated", description="in-place collection edits")
    tm.assumptions.append(Assumption("model-level note"))
    client = Actor("Client")
    api = Server("API")
    api.sourceFiles.append("src/api.py")
    api.assumptions.append(Assumption("element-level note"))
    api.levels.add(1)
    token = Data("Token", classification=Classification.SECRET)
    client.data.add(token)
    Dataflow(client, api, "call")
    assert tm.check()

    parsed = json.loads(dumps(tm, exclude_unset=True))
    elems = {e["name"]: e for e in parsed["elements"]}
    flows = {f["name"]: f for f in parsed["flows"]}

    assert len(parsed["assumptions"]) == 1
    assert elems["API"]["sourceFiles"] == ["src/api.py"]
    assert len(elems["API"]["assumptions"]) == 1
    assert sorted(elems["API"]["levels"]) == [0, 1]
    assert flows["call"]["data"] == ["Token"]


def test_exclude_unset_keeps_response_links():
    tm = TM("responses", description="bidirectional response links")
    client = Actor("Client")
    api = Server("API")
    req = Dataflow(client, api, "request")
    resp = Dataflow(api, client, "response", responseTo=req)
    req2 = Dataflow(client, api, "request2")
    resp2 = Dataflow(api, client, "response2")
    req2.response = resp2
    assert tm.check()

    assert "response" in req.model_fields_set
    assert "isResponse" in resp.model_fields_set
    assert "isResponse" in resp2.model_fields_set
    assert "responseTo" in resp2.model_fields_set

    raw = dumps(tm, exclude_unset=True)
    parsed = json.loads(raw)
    flows = {f["name"]: f for f in parsed["flows"]}

    assert flows["request"]["response"] == "response"
    assert flows["response"]["isResponse"] is True
    assert flows["response"]["responseTo"] == "request"
    assert flows["request2"]["response"] == "response2"
    assert flows["response2"]["isResponse"] is True
    assert flows["response2"]["responseTo"] == "request2"

    TM.reset()
    tm2 = loads(raw)
    reloaded = {f.name: f for f in tm2._flows}
    assert reloaded["response"].isResponse is True
    assert reloaded["response"].responseTo is reloaded["request"]
    assert reloaded["response2"].isResponse is True
    assert reloaded["response2"].responseTo is reloaded["request2"]


def test_exclude_unset_keeps_full_findings():
    tm = TM("findings", description="findings remain complete")
    client = Actor("Client")
    api = Server("API")
    Dataflow(client, api, "call")
    assert tm.check()
    tm.resolve()

    parsed = json.loads(dumps(tm, exclude_unset=True))
    assert parsed["findings"]
    sample = parsed["findings"][0]
    for required_key in (
        "id",
        "threat_id",
        "target",
        "description",
        "severity",
        "likelihood",
        "mitigations",
    ):
        assert required_key in sample


def test_exclude_unset_round_trip_preserves_fields_set_and_findings(tmp_path):
    tm = TM("roundtrip", description="sparse round trip", isOrdered=True)
    outer = Boundary("VPC")
    inner = Boundary("AppTier", inBoundary=outer)
    client = Actor("Client")
    api = Server("API", inBoundary=inner)
    api.controls.validatesInput = True
    api.controls.checksInputBounds = False
    mongo = Datastore("Mongo", inBoundary=outer, storesPII=True)
    pg = Datastore("Postgres", inBoundary=outer, isSQL=True, storesPII=True)
    cred = Data(
        "Cred",
        classification=Classification.SECRET,
        isCredentials=True,
        credentialsLife=Lifetime.SHORT,
    )
    req = Dataflow(client, api, "login", protocol="HTTPS", data=cred)
    Dataflow(api, client, "token", responseTo=req)
    Dataflow(api, mongo, "store doc")
    Dataflow(api, pg, "store row")

    assert tm.check()
    tm.resolve()
    orig_findings = sorted((f.target, f.threat_id) for f in tm.findings)

    out_file = tmp_path / "sparse.json"
    with out_file.open("w", encoding="utf8") as f:
        dump(tm, f, exclude_unset=True)

    TM.reset()
    tm2 = loads(out_file.read_text(encoding="utf8"))
    assert tm2.check()
    tm2.resolve()

    reloaded_findings = sorted((f.target, f.threat_id) for f in tm2.findings)
    assert reloaded_findings == orig_findings

    elems = {e.name: e for e in tm2._elements}
    assert elems["AppTier"].inBoundary is elems["VPC"]
    assert elems["API"].controls.model_fields_set == {
        "validatesInput",
        "checksInputBounds",
    }
    assert elems["API"].controls.validatesInput is True
    assert elems["API"].controls.checksInputBounds is False
    assert "isHardened" not in elems["API"].controls.model_fields_set
    assert "isSQL" not in elems["Mongo"].model_fields_set
    assert "isSQL" in elems["Postgres"].model_fields_set
    assert elems["Client"].controls.model_fields_set == set()


def test_cli_json_exclude_unset_flag(tmp_path):
    full_path = tmp_path / "full.json"
    sparse_path = tmp_path / "sparse.json"

    subprocess.run(
        [sys.executable, "tm.py", "--json", str(full_path)],
        cwd=REPO_ROOT,
        check=True,
    )
    subprocess.run(
        [sys.executable, "tm.py", "--json", str(sparse_path), "--exclude-unset"],
        cwd=REPO_ROOT,
        check=True,
    )

    full = json.loads(full_path.read_text(encoding="utf8"))
    sparse = json.loads(sparse_path.read_text(encoding="utf8"))

    assert len(sparse["findings"]) == len(full["findings"])
    assert len(sparse["excluded_findings"]) == len(full["excluded_findings"])
    assert sparse_path.stat().st_size < full_path.stat().st_size

    sparse_elems = {e["name"]: e for e in sparse["elements"]}
    full_elems = {e["name"]: e for e in full["elements"]}
    # Every control emitted in sparse output must have fewer keys than full defaults.
    assert len(sparse_elems["Web Server"]["controls"]) < len(
        full_elems["Web Server"]["controls"]
    )
