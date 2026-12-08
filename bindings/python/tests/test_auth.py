import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from jwt.algorithms import RSAAlgorithm
from personal_sdk import Authenticator
from pytest_httpserver import HTTPServer

CLIENT_ID = "test-client"
INTERNAL_TOKEN = "internal-secret"
KID = "test-key"
JWKS_PATH = "/.well-known/jwks.json"


@pytest.fixture
def auth() -> Authenticator:
    return Authenticator(
        "internal-secret",
        "https://example.com",
        "test-client",
    )


@pytest.fixture
def private_key() -> RSAPrivateKey:
    path = Path(__file__).resolve().parents[3] / "tests/fixtures/private.pem"
    key = load_pem_private_key(path.read_bytes(), password=None)

    assert isinstance(key, RSAPrivateKey)
    return key


@pytest.fixture
def cognito_auth(httpserver: HTTPServer) -> Authenticator:
    return Authenticator(
        INTERNAL_TOKEN,
        httpserver.url_for("/").rstrip("/"),
        CLIENT_ID,
    )


@pytest.fixture
def claims(httpserver: HTTPServer) -> dict[str, str | int]:
    return {
        "sub": "test-user",
        "username": "juan",
        "iss": httpserver.url_for("/").rstrip("/"),
        "client_id": CLIENT_ID,
        "token_use": "access",
        "exp": int(time.time()) + 3600,
    }


@pytest.fixture
def access_token(
    private_key: RSAPrivateKey,
    claims: dict[str, str | int],
) -> str:
    return jwt.encode(
        claims,
        private_key,
        algorithm="RS256",
        headers={"kid": KID},
    )


def test_valid_internal_token(auth: Authenticator) -> None:
    assert auth.validate_internal_token("internal-secret") is True


def test_invalid_internal_token(auth: Authenticator) -> None:
    assert auth.validate_internal_token("wrong-token") is False


def test_invalid_cognito_token(auth: Authenticator) -> None:
    with pytest.raises(ValueError):
        auth.validate_cognito_token("invalid-token")


def test_valid_cognito_token(
    httpserver: HTTPServer,
    cognito_auth: Authenticator,
    private_key: RSAPrivateKey,
    access_token: str,
    claims: dict[str, str | int],
) -> None:
    public_key = RSAAlgorithm.to_jwk(
        private_key.public_key(),
        as_dict=True,
    )

    public_key.update(
        {
            "kid": KID,
            "alg": "RS256",
            "use": "sig",
        }
    )

    httpserver.expect_oneshot_request(
        JWKS_PATH,
        method="GET",
    ).respond_with_json({"keys": [public_key]})

    result = cognito_auth.validate_cognito_token(access_token)

    assert isinstance(result, dict)
    assert result == claims


def test_cognito_service_error(
    httpserver: HTTPServer,
    cognito_auth: Authenticator,
    access_token: str,
) -> None:
    httpserver.expect_oneshot_request(
        JWKS_PATH,
        method="GET",
    ).respond_with_data(status=503)

    with pytest.raises(RuntimeError, match="Authentication service error"):
        cognito_auth.validate_cognito_token(access_token)
