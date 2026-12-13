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
    sink, for example) without replacing what it set: a non-``None`` attribute
    given to the constructor or assigned since counts as set (pydantic's
    ``model_fields_set``), and so does one this function filled in, so the
    first default wins. ``None`` represents an unspecified value and does not
    block a concrete default. Values the attribute doesn't accept are ignored.
    """
    if attr in model.model_fields_set and getattr(model, attr, None) is not None:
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

    authenticatesDestination: bool | None = Field(
        default=None,
        description="Verifies the identity of the destination, for example by verifying the authenticity of a digital certificate.",
    )
    authenticatesSource: bool | None = Field(
        default=None,
        description="Verifies the identity of the source of an interaction. For a Dataflow, this describes authentication of the flow's source; it does not imply authorization.",
    )
    authenticationScheme: str = Field(default="")
    authorizesSource: bool | None = Field(
        default=None,
        description="Checks whether the source is allowed to perform the interaction, independently of verifying its identity.",
    )
    checksDestinationRevocation: bool | None = Field(
        default=None,
        description="Correctly checks the revocation status of credentials used to authenticate the destination",
    )
    checksInputBounds: bool | None = Field(
        default=None,
        description="Enforces size or range limits on input, such as input length bounds. This is more specific than general input validation.",
    )
    definesConnectionTimeout: bool | None = Field(default=None)
    disablesDTD: bool | None = Field(default=None)
    disablesiFrames: bool | None = Field(default=None)
    encodesHeaders: bool | None = Field(default=None)
    encodesOutput: bool | None = Field(default=None)
    encryptsCookies: bool | None = Field(default=None)
    encryptsSessionData: bool | None = Field(default=None)
    handlesCrashes: bool | None = Field(default=None)
    handlesInterruptions: bool | None = Field(default=None)
    handlesResourceConsumption: bool | None = Field(default=None)
    hasAccessControl: bool | None = Field(default=None)
    implementsAuthenticationScheme: bool | None = Field(default=None)
    implementsCSRFToken: bool | None = Field(default=None)
    implementsNonce: bool | None = Field(
        default=None,
        description="Nonce is an arbitrary number that can be used just once in a cryptographic communication.",
    )
    implementsPOLP: bool | None = Field(
        default=None,
        description="The principle of least privilege (PoLP) requires that every module must be able to access only the information and resources that are necessary for its legitimate purpose.",
    )
    implementsServerSideValidation: bool | None = Field(default=None)
    implementsStrictHTTPValidation: bool | None = Field(default=None)
    invokesScriptFilters: bool | None = Field(default=None)
    isEncrypted: bool | None = Field(
        default=None, description="Requires incoming data flow to be encrypted"
    )
    isEncryptedAtRest: bool | None = Field(
        default=None, description="Stored data is encrypted at rest"
    )
    isHardened: bool | None = Field(default=None)
    isResilient: bool | None = Field(default=None)
    providesConfidentiality: bool | None = Field(default=None)
    providesIntegrity: bool | None = Field(default=None)
    sanitizesInput: bool | None = Field(
        default=None,
        description="Cleans or rejects unsafe content in input. This is separate from validating input against an expected format or allowed values.",
    )
    tracksExecutionFlow: bool | None = Field(default=None)
    usesCodeSigning: bool | None = Field(default=None)
    usesEncryptionAlgorithm: str = Field(default="")
    usesMFA: bool | None = Field(
        default=None,
        description="Multi-factor authentication is an authentication method in which a computer user is granted access only after successfully presenting two or more pieces of evidence.",
    )
    usesParameterizedInput: bool | None = Field(default=None)
    usesSecureFunctions: bool | None = Field(default=None)
    usesStrongSessionIdentifiers: bool | None = Field(
        default=None,
        description="Uses session identifiers that are hard to predict or guess.",
    )
    usesVPN: bool | None = Field(default=None)
    validatesContentType: bool | None = Field(default=None)
    validatesHeaders: bool | None = Field(default=None)
    validatesInput: bool | None = Field(
        default=None,
        description="Checks input against its expected format or allowed values. Input bounds checks and sanitization are represented by separate controls.",
    )
    verifySessionIdentifiers: bool | None = Field(default=None)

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
