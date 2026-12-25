"""Base models and utilities for pytm Pydantic models."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

if TYPE_CHECKING:
    from .data import Data
    from .element import Element
    from .finding import Finding
    from .threat import Threat


def set_default(model: BaseModel, attr: str, value: Any) -> None:
    """Set *attr* of *model* to the default *value*, unless it is already set.

    Used to fill in what a model left out (a dataflow's protocol from its
    sink, for example) without replacing what it set: an attribute given
    to the constructor or assigned since counts as set (pydantic's
    ``model_fields_set``), and so does one this function filled in, so the
    first default wins. Values the attribute doesn't accept are ignored.
    """
    if attr in model.model_fields_set:
        return
    try:
        setattr(model, attr, value)
    except (ValueError, TypeError):
        pass


class DataSet(set):
    """Custom set for Data objects with string lookup capability."""

    __slots__ = ("_names",)

    def __init__(self, values: Iterable[Data] | None = None):
        super().__init__()
        self._names: set[str] = set()
        if values is not None:
            self.update(values)

    def __contains__(self, item: object) -> bool:
        if isinstance(item, str):
            return item in self._names
        return super().__contains__(item)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, set):
            return super().__eq__(other)
        if isinstance(other, str):
            return other in self
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        if isinstance(other, set):
            return super().__ne__(other)
        if isinstance(other, str):
            return other not in self
        return NotImplemented

    def __str__(self) -> str:
        return ", ".join(sorted(self._names))

    def add(self, element: Any) -> None:  # type: ignore[override]
        super().add(element)
        self._register(element)

    def update(self, *others: Iterable[Any]) -> None:  # type: ignore[override]
        for iterable in others:
            for element in iterable:
                super().add(element)
                self._register(element)

    def discard(self, element: Any) -> None:  # type: ignore[override]
        if super().__contains__(element):
            super().discard(element)
            self._unregister(element)

    def remove(self, element: Any) -> None:  # type: ignore[override]
        super().remove(element)
        self._unregister(element)

    def pop(self) -> Any:  # type: ignore[override]
        element = super().pop()
        self._unregister(element)
        return element

    def clear(self) -> None:  # type: ignore[override]
        super().clear()
        self._names.clear()

    def copy(self) -> DataSet:  # type: ignore[override]
        """Return a shallow copy that keeps the name index."""
        return DataSet(self)

    def _resync_names(self) -> None:
        """Rebuild the name index from the current members."""
        self._names = {
            name
            for name in (getattr(element, "name", None) for element in self)
            if isinstance(name, str)
        }

    def __or__(self, other: Any) -> Any:  # type: ignore[override]
        result = super().__or__(other)
        return DataSet(result) if result is not NotImplemented else result

    def __and__(self, other: Any) -> Any:  # type: ignore[override]
        result = super().__and__(other)
        return DataSet(result) if result is not NotImplemented else result

    def __sub__(self, other: Any) -> Any:  # type: ignore[override]
        result = super().__sub__(other)
        return DataSet(result) if result is not NotImplemented else result

    def __xor__(self, other: Any) -> Any:  # type: ignore[override]
        result = super().__xor__(other)
        return DataSet(result) if result is not NotImplemented else result

    def union(self, *others: Iterable[Any]) -> DataSet:  # type: ignore[override]
        return DataSet(super().union(*others))

    def intersection(self, *others: Iterable[Any]) -> DataSet:  # type: ignore[override]
        return DataSet(super().intersection(*others))

    def difference(self, *others: Iterable[Any]) -> DataSet:  # type: ignore[override]
        return DataSet(super().difference(*others))

    def symmetric_difference(self, other: Iterable[Any]) -> DataSet:  # type: ignore[override]
        return DataSet(super().symmetric_difference(other))

    def __ior__(self, other: Any) -> Any:  # type: ignore[override]
        result = super().__ior__(other)
        if result is NotImplemented:
            return result
        self._resync_names()
        return self

    def __iand__(self, other: Any) -> Any:  # type: ignore[override]
        result = super().__iand__(other)
        if result is NotImplemented:
            return result
        self._resync_names()
        return self

    def __isub__(self, other: Any) -> Any:  # type: ignore[override]
        result = super().__isub__(other)
        if result is NotImplemented:
            return result
        self._resync_names()
        return self

    def __ixor__(self, other: Any) -> Any:  # type: ignore[override]
        result = super().__ixor__(other)
        if result is NotImplemented:
            return result
        self._resync_names()
        return self

    def intersection_update(self, *others: Iterable[Any]) -> None:  # type: ignore[override]
        super().intersection_update(*others)
        self._resync_names()

    def difference_update(self, *others: Iterable[Any]) -> None:  # type: ignore[override]
        super().difference_update(*others)
        self._resync_names()

    def symmetric_difference_update(self, other: Iterable[Any]) -> None:  # type: ignore[override]
        super().symmetric_difference_update(other)
        self._resync_names()

    def _register(self, element: Data) -> None:
        name = getattr(element, "name", None)
        if isinstance(name, str):
            self._names.add(name)

    def _unregister(self, element: Data) -> None:
        name = getattr(element, "name", None)
        if isinstance(name, str):
            self._names.discard(name)


class Controls(BaseModel):
    """Controls implemented by/on an Element."""

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    authenticatesDestination: bool = Field(
        default=False,
        description="Verifies the identity of the destination, for example by verifying the authenticity of a digital certificate.",
    )
    authenticatesSource: bool = Field(
        default=False,
        description="Verifies the identity of the source of an interaction. For a Dataflow, this describes authentication of the flow's source; it does not imply authorization.",
    )
    authenticationScheme: str = Field(default="")
    authorizesSource: bool = Field(
        default=False,
        description="Checks whether the source is allowed to perform the interaction, independently of verifying its identity.",
    )
    checksDestinationRevocation: bool = Field(
        default=False,
        description="Correctly checks the revocation status of credentials used to authenticate the destination",
    )
    checksInputBounds: bool = Field(
        default=False,
        description="Enforces size or range limits on input, such as input length bounds. This is more specific than general input validation.",
    )
    definesConnectionTimeout: bool = Field(default=False)
    disablesDTD: bool = Field(default=False)
    disablesiFrames: bool = Field(default=False)
    encodesHeaders: bool = Field(default=False)
    encodesOutput: bool = Field(default=False)
    encryptsCookies: bool = Field(default=False)
    encryptsSessionData: bool = Field(default=False)
    handlesCrashes: bool = Field(default=False)
    handlesInterruptions: bool = Field(default=False)
    handlesResourceConsumption: bool = Field(default=False)
    hasAccessControl: bool = Field(default=False)
    implementsAuthenticationScheme: bool = Field(default=False)
    implementsCSRFToken: bool = Field(default=False)
    implementsNonce: bool = Field(
        default=False,
        description="Nonce is an arbitrary number that can be used just once in a cryptographic communication.",
    )
    implementsPOLP: bool = Field(
        default=False,
        description="The principle of least privilege (PoLP) requires that every module must be able to access only the information and resources that are necessary for its legitimate purpose.",
    )
    implementsServerSideValidation: bool = Field(default=False)
    implementsStrictHTTPValidation: bool = Field(default=False)
    invokesScriptFilters: bool = Field(default=False)
    isEncrypted: bool = Field(
        default=False, description="Requires incoming data flow to be encrypted"
    )
    isEncryptedAtRest: bool = Field(
        default=False, description="Stored data is encrypted at rest"
    )
    isHardened: bool = Field(default=False)
    isResilient: bool = Field(default=False)
    providesConfidentiality: bool = Field(default=False)
    providesIntegrity: bool = Field(default=False)
    sanitizesInput: bool = Field(
        default=False,
        description="Cleans or rejects unsafe content in input. This is separate from validating input against an expected format or allowed values.",
    )
    tracksExecutionFlow: bool = Field(default=False)
    usesCodeSigning: bool = Field(default=False)
    usesEncryptionAlgorithm: str = Field(default="")
    usesMFA: bool = Field(
        default=False,
        description="Multi-factor authentication is an authentication method in which a computer user is granted access only after successfully presenting two or more pieces of evidence.",
    )
    usesParameterizedInput: bool = Field(default=False)
    usesSecureFunctions: bool = Field(default=False)
    usesStrongSessionIdentifiers: bool = Field(
        default=False,
        description="Uses session identifiers that are hard to predict or guess.",
    )
    usesVPN: bool = Field(default=False)
    validatesContentType: bool = Field(default=False)
    validatesHeaders: bool = Field(default=False)
    validatesInput: bool = Field(
        default=False,
        description="Checks input against its expected format or allowed values. Input bounds checks and sanitization are represented by separate controls.",
    )
    verifySessionIdentifiers: bool = Field(default=False)

    def _attr_values(self) -> dict:
        """Return a dictionary of all attribute values."""
        return self.model_dump()

    def _safeset(self, attr: str, value: Any) -> None:
        """Set *attr* to a default *value*, unless it was set explicitly."""
        set_default(self, attr, value)


class Assumption(BaseModel):
    """Assumption used by an Element. Used to exclude threats on a per-element basis.

    Attributes:
        name (str): Name of the assumption
        exclude (Set[str]): A set of threat SIDs to exclude for this assumption. For example: INP01
        description (str): An additional description of the assumption
    """

    model_config = ConfigDict(extra="allow")

    name: str = Field(description="Name of the assumption")
    exclude: set[str] = Field(
        default_factory=set,
        description="A set of threat SIDs to exclude for this assumption. For example: INP01",
    )
    description: str = Field(
        default="", description="An additional description of the assumption"
    )

    def __init__(
        self, name: str = None, exclude: list[str] | set[str] = None, **kwargs
    ):
        """Initialize an Assumption.

        Args:
            name (str): Name of the assumption.
            exclude (Set[str]): A set of threat SIDs to exclude for this assumption. For example: INP01
            **kwargs: Optional properties:
                - description (str): An additional description of the assumption
        """
        if name is not None:
            kwargs["name"] = name
        if exclude is not None:
            # Convert list to set if needed
            kwargs["exclude"] = set(exclude) if isinstance(exclude, list) else exclude
        super().__init__(**kwargs)

    def __str__(self):
        return self.name


# Type aliases for complex field types that reference forward declarations
ElementList = list["Element"]
DataList = list["Data"]
ThreatList = list["Threat"]
FindingList = list["Finding"]
ControlsType = Controls
AssumptionList = list[Assumption]
