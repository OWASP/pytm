import pytest

from pytm import TM, Data
from pytm.base import DataSet


@pytest.fixture(autouse=True)
def reset_tm():
    TM.reset()
    yield
    TM.reset()


def _dataset(*names):
    return DataSet([Data(name) for name in names])


def test_copy_preserves_type_and_name_lookup():
    original = _dataset("A", "B")
    clone = original.copy()

    assert isinstance(clone, DataSet)
    assert "A" in clone
    assert "B" in clone


def test_binary_operators_return_dataset_with_name_lookup():
    left = _dataset("A", "B")

    assert isinstance(left | _dataset("C"), DataSet)
    assert "C" in (left | _dataset("C"))
    assert "A" in (left & _dataset("A"))
    assert "A" in (left - _dataset("B"))
    assert "A" in (left ^ _dataset("B", "C"))


def test_named_set_methods_return_dataset_with_name_lookup():
    left = _dataset("A", "B")

    assert "C" in left.union(_dataset("C"))
    assert "A" in left.intersection(_dataset("A"))
    assert "A" in left.difference(_dataset("B"))
    assert "A" in left.symmetric_difference(_dataset("B", "C"))
    for result in (
        left.union(_dataset("C")),
        left.intersection(_dataset("A")),
        left.difference(_dataset("B")),
        left.symmetric_difference(_dataset("B", "C")),
    ):
        assert isinstance(result, DataSet)


def test_in_place_update_keeps_name_index_in_sync():
    dataset = _dataset("A", "B")
    dataset |= _dataset("C")
    assert isinstance(dataset, DataSet)
    assert "C" in dataset

    dataset -= _dataset("A")
    assert "A" not in dataset
    assert "B" in dataset
