from typing import ClassVar, Literal, NotRequired, TypedDict

class CognitoClaims(TypedDict):
    sub: str
    iss: str
    client_id: str
    token_use: Literal["access"]
    exp: int
    username: NotRequired[str]
    iat: NotRequired[int]
    nbf: NotRequired[int]

class Authenticator:
    def __init__(
        self,
        internal_token: str,
        cognito_issuer: str,
        cognito_client_id: str,
    ) -> None: ...
    def validate_internal_token(self, token: str) -> bool:
        """Validates internal token"""
    def validate_cognito_token(self, token: str) -> CognitoClaims:
        """Validate a Cognito access token and return its claims.

        Args:
            token: Raw JWT without the Bearer prefix.

        Returns:
            The validated access token claims.

        Raises:
            ValueError: If the token is invalid, expired, or malformed.
            RuntimeError: If an internal authentication service error occurs,
                such as a failure to retrieve the JWKS.
        """

class NotificationPriority:
    Low: ClassVar[NotificationPriority]
    Normal: ClassVar[NotificationPriority]
    High: ClassVar[NotificationPriority]
    Critical: ClassVar[NotificationPriority]

class Notifier:
    def __init__(
        self,
        ntfy_url: str,
        token: str,
        topic: str | None = None,
    ) -> None: ...
    def send(
        self,
        title: str,
        message: str,
        priority: NotificationPriority,
    ) -> bool: ...
    """Sends notification to user"""
