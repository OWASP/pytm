"""Membership and crossings for nested trust boundaries."""

import pytest

from pytm import TM, Boundary, Dataflow, Server


@pytest.fixture(autouse=True)
def reset_tm():
    TM.reset()
    yield
    TM.reset()


def test_inside_includes_ancestors_by_identity_and_type():
    class Network(Boundary):
        pass

    network = Network("Network")
    subnet = Boundary("Subnet", inBoundary=network)
    host = Boundary("Host", inBoundary=subnet)
    app = Server("App", inBoundary=host)
    other = Boundary("Network")

    assert app.inside(host)
    assert app.inside(subnet)
    assert app.inside(other, network)
    assert app.inside(Network)
    assert not app.inside(other)


def test_flow_from_outside_crosses_both_boundaries():
    network = Boundary("Network")
    subnet = Boundary("Subnet", inBoundary=network)
    outside = Server("Outside")
    app = Server("App", inBoundary=subnet)
    request = Dataflow(outside, app, "Request")
    response = Dataflow(app, outside, "Response")

    assert request.crosses(network)
    assert request.crosses(subnet)
    assert request.enters(network)
    assert response.exits(network)


def test_flow_within_network_only_crosses_the_subnet():
    network = Boundary("Network")
    subnet = Boundary("Subnet", inBoundary=network)
    gateway = Server("Gateway", inBoundary=network)
    app = Server("App", inBoundary=subnet)
    flow = Dataflow(gateway, app, "Request")

    assert flow.crosses(subnet)
    assert not flow.crosses(network)


def test_flow_between_sibling_zones_crosses_both_but_not_the_network():
    network = Boundary("Network")
    web = Boundary("Web zone", inBoundary=network)
    data = Boundary("Data zone", inBoundary=network)
    app = Server("App", inBoundary=Boundary("Web subnet", inBoundary=web))
    db = Server("DB", inBoundary=Boundary("DB subnet", inBoundary=data))
    query = Dataflow(app, db, "Query")

    assert query.crosses(web)
    assert query.crosses(data)
    assert not query.crosses(network)
