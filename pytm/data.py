"""Data model - represents data that traverses the threat model."""

from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field

from .base import set_default
from .enums import Classification, Lifetime

if TYPE_CHECKING:
    from .dataflow import Dataflow
    from .element import Element


class Data(BaseModel):
    """Represents a single piece of data that traverses the system.

    Attributes:
        name (str): Name of the data
        description (str): Description of the data
        format (str): Format of the data
        classification (Classification): Level of classification for this piece of data
        isPII (bool): Does the data contain personally identifiable information. Should always be encrypted both in transmission and at rest.
        isCredentials (bool): Does the data contain authentication information, like passwords or cryptographic keys, with or without expiration date. Should always be encrypted in transmission. If stored, they should be hashed using a cryptographic hash function.
        credentialsLife (Lifetime): Credentials lifetime, describing if and how credentials can be revoked
        isStored (bool): Is the data going to be stored by the target or only processed. If only derivative data is stored (a hash) it can be set to False.
        isDestEncryptedAtRest (bool): Is data encrypted at rest at dest?
        isSourceEncryptedAtRest (bool): Is data encrypted at rest at source?
        carriedBy (List[Dataflow]): Dataflows that carries this piece of data
        processedBy (List[Element]): Elements that store/process this piece of data
    """

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    name: str = Field(description="Name of the data")
    description: str = Field(default="", description="Description of the data")
    format: str = Field(default="", description="Format of the data")
    classification: Classification = Field(
        default=Classification.UNKNOWN,
        description="Level of classification for this piece of data",
    )
    isPII: bool | None = Field(
        default=None,
        description="Does the data contain personally identifiable information. Should always be encrypted both in transmission and at rest.",
    )
    isCredentials: bool | None = Field(
        default=None,
        description="Does the data contain authentication information, like passwords or cryptographic keys, with or without expiration date. Should always be encrypted in transmission. If stored, they should be hashed using a cryptographic hash function.",
    )
    credentialsLife: Lifetime = Field(
        default=Lifetime.NONE,
        description="Credentials lifetime, describing if and how credentials can be revoked",
    )
    isStored: bool | None = Field(
        default=None,
        description="Is the data going to be stored by the target or only processed. If only derivative data is stored (a hash) it can be set to False.",
    )
    isDestEncryptedAtRest: bool | None = Field(
        default=None, description="Is data encrypted at rest at dest?"
    )
    isSourceEncryptedAtRest: bool | None = Field(
        default=None, description="Is data encrypted at rest at source?"
    )
    carriedBy: list["Dataflow"] = Field(
        default_factory=list, description="Dataflows that carries this piece of data"
    )
    processedBy: list["Element"] = Field(
        default_factory=list,
        description="Elements that store/process this piece of data",
    )

    def __init__(self, name: str = None, **data):
        """Initialize a Data object.

        Args:
            name (str): Name of the data.
            **data: Optional data properties:
                - description (str): Description of the data
                - format (str): Format of the data
                - classification (Classification): Level of classification for this piece of data
                - isPII (bool): Does the data contain personally identifiable information. Should always be encrypted both in transmission and at rest.
                - isCredentials (bool): Does the data contain authentication information, like passwords or cryptographic keys, with or without expiration date. Should always be encrypted in transmission. If stored, they should be hashed using a cryptographic hash function.
                - credentialsLife (Lifetime): Credentials lifetime, describing if and how credentials can be revoked
                - isStored (bool): Is the data going to be stored by the target or only processed. If only derivative data is stored (a hash) it can be set to False.
                - isDestEncryptedAtRest (bool): Is data encrypted at rest at dest?
                - isSourceEncryptedAtRest (bool): Is data encrypted at rest at source?
                - carriedBy (List[Dataflow]): Dataflows that carries this piece of data
                - processedBy (List[Element]): Elements that store/process this piece of data
        """
        # Handle positional name argument
        if name is not None:
            data["name"] = name
        super().__init__(**data)

        # Register with TM
        self._register_with_tm()

    def _register_with_tm(self):
        """Register this data with the TM class."""
        try:
            from .tm import TM

            TM._data.append(self)
        except ImportError:
            # TM might not be available yet during initial setup
            pass

    def __repr__(self):
        return (
            f"<{self.__module__}.{type(self).__name__}({self.name}) at {hex(id(self))}>"
        )

    def __str__(self):
        return f"Data({self.name})"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Data):
            return NotImplemented
        return (
            self.name == other.name
            and self.description == other.description
            and self.format == other.format
            and self.classification == other.classification
        )

    def __hash__(self):
        """Make Data objects hashable for use in sets."""
        return hash(
            (
                getattr(self, "name", None),
                getattr(self, "description", None),
                getattr(self, "format", None),
                getattr(self, "classification", None),
            )
        )

    def _safeset(self, attr: str, value) -> None:
        """Set *attr* to a default *value*, unless it was set explicitly."""
        set_default(self, attr, value)
