"""Tests for tri-state (True / False / None) modeled boolean attributes."""

import random

import pytest

from pytm import (
    LLM,
    TM,
    Actor,
    Agent,
    Asset,
    Controls,
    Data,
    Dataflow,
    Datastore,
    Element,
    ExternalEntity,
    Lambda,
    Lifetime,
    Process,
    Server,
    Threat,
)
from pytm.base import set_default
from pytm.pytm import _apply_defaults


@pytest.fixture(autouse=True)
def reset_tm():
    random.seed(0)
    TM.reset()
    yield
    TM.reset()


def _load_threat_library() -> dict[str, Threat]:
    tm = TM("library loader")
    return {t.id: t for t in tm._threats}


class TestTriStateDefaults:
    def test_all_controls_booleans_default_to_none(self):
        controls = Controls()
        bool_fields = [
            name
            for name in Controls.model_fields
            if name not in {"authenticationScheme", "usesEncryptionAlgorithm"}
        ]
        assert len(bool_fields) == 41
        for field_name in bool_fields:
            assert getattr(controls, field_name) is None, field_name

    def test_modeled_element_and_data_booleans_default_to_none(self):
        TM("defaults tm")

        actor = Actor("User")
        assert actor.isAdmin is None

        asset = Asset("Generic Asset")
        assert asset.onAWS is None
        assert asset.handlesResources is None
        assert asset.usesEnvironmentVariables is None

        fn = Lambda("Fn")
        assert fn.onAWS is None
        assert fn.implementsAPI is None

        srv = Server("API")
        assert srv.usesSessionTokens is None
        assert srv.usesCache is None
        assert srv.usesVPN is None
        assert srv.usesXMLParser is None

        ext = ExternalEntity("Partner")
        assert ext.hasPhysicalAccess is None

        agent = Agent("Tool Agent")
        assert agent.usesExternalTools is None
        assert agent.validatesToolLaunchConfig is None

        llm = LLM("Model")
        for attr in (
            "isThirdParty",
            "isSelfHosted",
            "processesPersonalData",
            "retainsUserData",
            "hasAgentCapabilities",
            "hasAccessToSensitiveSystems",
            "executesCode",
            "hasContentFiltering",
            "hasSystemPrompt",
            "processesUntrustedInput",
            "hasRAG",
            "hasFineTuning",
        ):
            assert getattr(llm, attr) is None, attr

        proc = Process("Worker")
        assert proc.implementsCommunicationProtocol is None
        assert proc.tracksExecutionFlow is None
        assert proc.implementsAPI is None
        assert proc.allowsClientSideScripting is None

        ds = Datastore("Cache")
        for attr in (
            "onRDS",
            "storesLogData",
            "storesPII",
            "storesSensitiveData",
            "isSQL",
            "isShared",
            "hasWriteAccess",
        ):
            assert getattr(ds, attr) is None, attr

        datum = Data("Payload")
        for attr in (
            "isPII",
            "isCredentials",
            "isStored",
            "isDestEncryptedAtRest",
            "isSourceEncryptedAtRest",
        ):
            assert getattr(datum, attr) is None, attr

        flow = Dataflow(actor, srv, "req")
        assert flow.implementsCommunicationProtocol is None
        assert flow.usesVPN is None
        assert flow.usesSessionTokens is None

    def test_structural_and_tool_booleans_remain_strict_bools(self):
        tm = TM("structural tm")
        assert tm.isOrdered is False
        assert tm.mergeResponses is False
        assert tm.ignoreUnused is False
        assert tm.colormap is False

        el = Element("E")
        assert el.inScope is True
        assert el.is_drawn is False

        a = Actor("A")
        b = Server("B")
        flow = Dataflow(a, b, "call")
        assert flow.isResponse is False


class TestFailClosedThreats:
    def test_control_threat_fires_on_none_and_false_clears_on_true(self):
        threats = _load_threat_library()
        inp02 = threats["INP02"]  # target.controls.checksInputBounds is not True

        unspecified = Process("Unspecified")
        assert unspecified.controls.checksInputBounds is None
        assert inp02.apply(unspecified) is True

        explicit_false = Process("ExplicitFalse")
        explicit_false.controls.checksInputBounds = False
        assert inp02.apply(explicit_false) is True

        explicit_true = Process("ExplicitTrue")
        explicit_true.controls.checksInputBounds = True
        assert inp02.apply(explicit_true) is False

        ac01 = threats["AC01"]
        srv = Server("API")
        assert ac01.apply(srv) is True
        srv.controls.hasAccessControl = False
        srv.controls.authorizesSource = False
        assert ac01.apply(srv) is True
        srv.controls.hasAccessControl = True
        srv.controls.authorizesSource = True
        assert ac01.apply(srv) is False

    def test_non_control_fail_closed_threats(self):
        threats = _load_threat_library()
        llm01 = threats["LLM01"]
        llm09 = threats["LLM09"]

        llm = LLM("Bot", processesUntrustedInput=True)
        assert llm.hasContentFiltering is None
        assert llm01.apply(llm) is True
        llm.hasContentFiltering = False
        assert llm01.apply(llm) is True
        llm.hasContentFiltering = True
        assert llm01.apply(llm) is False

        agent = Agent("Agent", usesExternalTools=True)
        assert agent.validatesToolLaunchConfig is None
        assert llm09.apply(agent) is True
        agent.validatesToolLaunchConfig = False
        assert llm09.apply(agent) is True
        agent.validatesToolLaunchConfig = True
        assert llm09.apply(agent) is False

    def test_affirmative_capability_triggers_require_true(self):
        threats = _load_threat_library()
        ac02 = threats["AC02"]  # target.isShared is True
        llm03 = threats["LLM03"]
        llm07 = threats["LLM07"]
        llm10 = threats["LLM10"]

        ds = Datastore("DB")
        assert ac02.apply(ds) is False
        ds.isShared = False
        assert ac02.apply(ds) is False
        ds.isShared = True
        assert ac02.apply(ds) is True

        # Self-hosted LLM no longer inherits a contradictory isThirdParty=True default.
        local_llm = LLM(
            "Local LLM",
            isSelfHosted=True,
            processesPersonalData=True,
            retainsUserData=True,
        )
        assert local_llm.isThirdParty is None
        assert llm03.apply(local_llm) is False
        assert llm07.apply(local_llm) is False
        assert llm10.apply(local_llm) is False

        local_llm.hasSystemPrompt = True
        assert llm07.apply(local_llm) is True


class TestPropagationWithNone:
    def test_explicit_none_does_not_block_concrete_default(self):
        TM("prop tm")
        client = Actor("Client")
        api = Server("API")
        api.controls.isEncrypted = True
        flow = Dataflow(client, api, "call")
        flow.controls.isEncrypted = None  # explicitly reset to unspecified

        _apply_defaults(TM._flows, TM._data)

        assert flow.controls.isEncrypted is True

    def test_explicit_none_on_endpoint_does_not_propagate(self):
        TM("prop tm")
        client = Actor("Client")
        api = Server("API")
        api.controls.isEncrypted = None
        flow = Dataflow(client, api, "call")

        _apply_defaults(TM._flows, TM._data)

        assert flow.controls.isEncrypted is None
        assert "isEncrypted" not in flow.controls.model_fields_set

    def test_explicit_false_blocks_default_and_propagates_from_endpoint(self):
        TM("prop tm")
        client = Actor("Client")
        plain = Server("Plain")
        plain.controls.isEncrypted = False
        tls = Server("TLS")
        tls.controls.isEncrypted = True

        f_inherit_false = Dataflow(client, plain, "to plain")
        f_keep_false = Dataflow(client, tls, "plaintext to tls")
        f_keep_false.controls.isEncrypted = False

        _apply_defaults(TM._flows, TM._data)

        assert f_inherit_false.controls.isEncrypted is False
        assert f_keep_false.controls.isEncrypted is False

    def test_set_default_replaces_explicit_none_but_keeps_explicit_false(self):
        c = Controls(isEncrypted=None, isHardened=False)
        set_default(c, "isEncrypted", True)
        set_default(c, "isHardened", True)
        assert c.isEncrypted is True
        assert c.isHardened is False

    def test_data_credentials_enrichment_respects_explicit_false(self):
        TM("cred tm")
        a = Actor("Client")
        b = Server("API")
        d_unset = Data("Token", credentialsLife=Lifetime.SHORT)
        d_explicit_false = Data(
            "Nonce", credentialsLife=Lifetime.SHORT, isCredentials=False
        )
        Dataflow(a, b, "call", data=[d_unset, d_explicit_false])

        _apply_defaults(TM._flows, TM._data)

        assert d_unset.isCredentials is True
        assert d_explicit_false.isCredentials is False


class TestModelExportSemantics:
    def test_exclude_none_distinguishes_confirmed_booleans_from_unspecified(self):
        tm = TM("export tm")
        client = Actor("Client")
        api = Server("API")
        api.controls.validatesInput = True
        api.controls.checksInputBounds = False
        api.controls.isHardened = True
        api.controls.isHardened = None  # reset back to unspecified
        mongo = Datastore("Mongo", storesPII=True)
        flow = Dataflow(client, api, "req")
        assert tm.check()

        dumped_controls = api.controls.model_dump(exclude_none=True, exclude_unset=True)
        assert dumped_controls == {
            "validatesInput": True,
            "checksInputBounds": False,
        }
        assert "isHardened" not in dumped_controls
        assert "isEncrypted" not in dumped_controls

        dumped_mongo = mongo.model_dump(exclude_none=True)
        assert dumped_mongo["storesPII"] is True
        assert dumped_mongo["inScope"] is True
        assert "isSQL" not in dumped_mongo

        dumped_flow = flow.model_dump(exclude_none=True)
        assert dumped_flow["isResponse"] is False
        assert "usesVPN" not in dumped_flow
        assert "isEncrypted" not in dumped_flow["controls"]
