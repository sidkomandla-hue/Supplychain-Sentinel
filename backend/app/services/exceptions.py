class ResourceNotFound(Exception):
    """Raised when a requested supplier, component, or association is absent."""


class ResourceConflict(Exception):
    """Raised when a write conflicts with a uniqueness or reference constraint."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class InvalidAssociationReference(Exception):
    """Raised when an association references a missing supplier or component."""


class InvalidResourceInput(Exception):
    """Raised when a valid partial update would leave invalid resource data."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail
