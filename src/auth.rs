use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::blocking::Client;
use serde_json::Value;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub struct Authenticator {
    internal_token: String,
    cognito_issuer: String,
    cognito_client_id: String,
    jwks_cache_ttl: Duration,
    jwks_cache: Mutex<JwksCache>,
    jwks_unknown_kid_refresh_cooldown: Duration,
    http_client: Client,
}

#[derive(Default)]
struct JwksCache {
    jwks: Option<CachedJwks>,
    last_unknown_refresh_attempt: Option<Instant>,
}

struct CachedJwks {
    keys: JwkSet,
    fetched_at: Instant,
}

impl Authenticator {
    pub fn new(internal_token: String, cognito_issuer: String, cognito_client_id: String) -> Self {
        Self {
            internal_token,
            cognito_issuer,
            cognito_client_id,
            jwks_cache_ttl: Duration::from_secs(300),
            jwks_cache: Mutex::new(JwksCache::default()),
            jwks_unknown_kid_refresh_cooldown: Duration::from_secs(30),
            http_client: Client::new(),
        }
    }

    pub fn validate_internal_token(&self, token: &str) -> bool {
        if self.internal_token.is_empty() || token.is_empty() {
            return false;
        }

        self.internal_token
            .as_bytes()
            .ct_eq(token.as_bytes())
            .into()
    }

    pub fn validate_cognito_token(&self, token: &str) -> Result<Value, ValidationError> {
        let header = decode_header(token).map_err(AuthError::InvalidToken)?;
        let kid = header.kid.ok_or(AuthError::MissingKeyId)?;

        let key = self.get_signing_key(&kid)?;

        let mut validation = Validation::new(Algorithm::RS256);

        validation.set_issuer(&[&self.cognito_issuer]);
        validation.validate_aud = false;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        validation.leeway = 0;

        let data = decode::<Value>(token, &key, &validation).map_err(AuthError::InvalidToken)?;

        let claims = data.claims;

        if claims["token_use"].as_str() != Some("access") {
            return Err(AuthError::InvalidTokenUse.into());
        }

        if claims["client_id"].as_str() != Some(self.cognito_client_id.as_str()) {
            return Err(AuthError::InvalidClientId.into());
        }

        Ok(claims)
    }

    fn fetch_jwks(&self) -> Result<JwkSet, reqwest::Error> {
        let url = format!("{}/.well-known/jwks.json", self.cognito_issuer);

        let response = self
            .http_client
            .get(url)
            .timeout(Duration::from_secs(5))
            .send()?
            .error_for_status()?;

        response.json::<JwkSet>()
    }

    fn get_signing_key(&self, kid: &str) -> Result<DecodingKey, ValidationError> {
        let mut cache = self
            .jwks_cache
            .lock()
            .map_err(|_| ServiceError::CacheLockError)?;

        let needs_refresh_by_expiration = match cache.jwks.as_ref() {
            Some(cached) => cached.fetched_at.elapsed() >= self.jwks_cache_ttl,
            None => true,
        };

        let needs_refresh_by_unknown_kid = match cache.jwks.as_ref() {
            Some(cached) => {
                cached.keys.find(kid).is_none()
                    && !needs_refresh_by_expiration
                    && match cache.last_unknown_refresh_attempt {
                        Some(last_attempt) => {
                            last_attempt.elapsed() >= self.jwks_unknown_kid_refresh_cooldown
                        }
                        None => true,
                    }
            }
            None => false,
        };

        if needs_refresh_by_expiration || needs_refresh_by_unknown_kid {
            if needs_refresh_by_unknown_kid {
                cache.last_unknown_refresh_attempt = Some(Instant::now());
            }

            let jwks = self.fetch_jwks().map_err(ServiceError::JwksFetchError)?;

            cache.jwks = Some(CachedJwks {
                keys: jwks,
                fetched_at: Instant::now(),
            });
        }

        let cached = cache.jwks.as_ref().ok_or(ServiceError::EmptyCache)?;
        let jwk = cached.keys.find(kid).ok_or(AuthError::SigningKeyNotFound)?;

        DecodingKey::from_jwk(jwk)
            .map_err(AuthError::InvalidToken)
            .map_err(ValidationError::Auth)
    }
}

#[derive(Debug)]
pub enum AuthError {
    InvalidToken(jsonwebtoken::errors::Error),
    MissingKeyId,
    SigningKeyNotFound,
    InvalidClientId,
    InvalidTokenUse,
}

#[derive(Debug)]
pub enum ServiceError {
    JwksFetchError(reqwest::Error),
    CacheLockError,
    EmptyCache,
}

#[derive(Debug)]
pub enum ValidationError {
    Auth(AuthError),
    Service(ServiceError),
}

impl From<AuthError> for ValidationError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}

impl From<ServiceError> for ValidationError {
    fn from(error: ServiceError) -> Self {
        Self::Service(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::errors::ErrorKind;
    use jsonwebtoken::jwk::{Jwk, PublicKeyUse};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use mockito::Server;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_new_authenticator() {
        let internal_token = "internal_token";
        let auth = Authenticator::new(internal_token.to_string(), "".to_string(), "".to_string());

        assert_eq!(auth.internal_token, internal_token);
    }

    #[test]
    fn test_internal_token_validation() {
        let internal_token = "internal_token";
        let auth = Authenticator::new(internal_token.to_string(), "".to_string(), "".to_string());

        assert!(auth.validate_internal_token(internal_token));

        assert!(!auth.validate_internal_token("invalid token"));
        assert!(!auth.validate_internal_token(""));

        let empty_auth = Authenticator::new("".to_string(), "".to_string(), "".to_string());

        assert!(!empty_auth.validate_internal_token(internal_token));
        assert!(!empty_auth.validate_internal_token(""));
    }

    #[test]
    fn test_fetch_jwks_success() {
        let mut server = Server::new();

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{
                "keys": [{
                    "kid": "test-key",
                    "kty": "RSA",
                    "alg": "RS256",
                    "use": "sig",
                    "n": "AQID",
                    "e": "AQAB"
                }]
            }"#,
            )
            .create();

        let auth = Authenticator::new("internal-secret".to_string(), server.url(), "".to_string());

        let jwks = auth.fetch_jwks().unwrap();

        assert_eq!(jwks.keys.len(), 1);
        assert!(jwks.find("test-key").is_some());

        mock.assert();
    }

    #[test]
    fn test_fetch_jwks_http_error() {
        let mut server = Server::new();

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(503)
            .create();

        let auth = Authenticator::new("internal-secret".to_string(), server.url(), "".to_string());

        let result = auth.fetch_jwks();

        assert!(result.is_err());

        mock.assert();
    }

    #[test]
    fn test_fetch_jwks_invalid_json() {
        let mut server = Server::new();

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{
                "keys": [{
                    "kid": "test-key",
                    "kty": "RSA",
                    "alg": "RS256
                }]
            }"#,
            )
            .create();

        let auth = Authenticator::new("internal-secret".to_string(), server.url(), "".to_string());

        let error = auth.fetch_jwks().unwrap_err();

        assert!(error.is_decode());

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_success() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert_eq!(result.unwrap(), claims);

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_invalid_signature() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let another_private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/another_private.pem"))
                .unwrap();

        let token = encode(&header, &claims, &another_private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        let result = auth.validate_cognito_token(&token);

        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::InvalidToken(err)))
                if err.kind() == &ErrorKind::InvalidSignature
        ));

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_invalid_algorithm() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS384);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        dbg!(&result);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::InvalidToken(err)))
                if err.kind() == &ErrorKind::InvalidAlgorithm
        ));

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_expired() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now - 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::InvalidToken(err)))
                if err.kind() == &ErrorKind::ExpiredSignature
        ));

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_invalid_issuer() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": "https://another-issuer.com",
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::InvalidToken(err)))
                if err.kind() == &ErrorKind::InvalidIssuer
        ));

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_invalid_client_id() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": "another-client-id",
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::InvalidClientId))
        ));

        mock.assert();
    }

    #[test]
    fn test_validate_coginto_token_invalid_token_use() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "id",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::InvalidTokenUse))
        ));

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_missing_required_claims() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let required_claims = ["exp", "iss", "sub", "client_id", "token_use"];
        for claim in required_claims {
            let mut modified_claims = claims.clone();

            modified_claims.as_object_mut().unwrap().remove(claim);

            let token = encode(&header, &modified_claims, &private_key).unwrap();

            // Act
            let result = auth.validate_cognito_token(&token);

            // Assert
            assert!(result.is_err(), "Missing claim: {}", claim);
        }

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_malformed() {
        let server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token("invalid-token");

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::InvalidToken(err)))
                if err.kind() == &ErrorKind::InvalidToken
        ));
    }

    #[test]
    fn test_validate_cognito_token_missing_kid() {
        let server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let header = Header::new(Algorithm::RS256);

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::MissingKeyId))
        ));
    }

    #[test]
    fn test_validate_cognito_token_unknown_kid() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("invalid-kid".to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::SigningKeyNotFound))
        ));

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_jwks_fetch_error() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(503)
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Service(ServiceError::JwksFetchError(err)))
                if err.status() == Some(reqwest::StatusCode::SERVICE_UNAVAILABLE)
        ));

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_reuses_cached_jwks() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .expect(1)
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        for _ in 0..2 {
            // Act
            let result = auth.validate_cognito_token(&token);

            // Assert
            assert_eq!(result.unwrap(), claims);
        }

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_refreshes_expired_cache() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .expect(2)
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let mut auth =
            Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        auth.jwks_cache_ttl = Duration::ZERO;

        for _ in 0..2 {
            // Act
            let result = auth.validate_cognito_token(&token);

            // Assert
            assert_eq!(result.unwrap(), claims);
        }

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_refreshes_cache_on_unknown_kid() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";

        let kids = ["key-1", "key-2"];

        let auth = Authenticator::new(
            "internal-secret".to_string(),
            issuer.clone(),
            client_id.to_string(),
        );

        for kid in kids {
            let private_key =
                EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

            let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

            public_key.common.key_id = Some(kid.to_string());
            public_key.common.public_key_use = Some(PublicKeyUse::Signature);

            let mock = server
                .mock("GET", "/.well-known/jwks.json")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(json!({ "keys": [public_key] }).to_string())
                .create();

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();

            let claims = json!({
                "sub": "test-user",
                "username": "juan",
                "iss": issuer.clone(),
                "client_id": client_id,
                "token_use": "access",
                "exp": now + 3600
            });

            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some(kid.to_string());

            let token = encode(&header, &claims, &private_key).unwrap();

            // Act
            let result = auth.validate_cognito_token(&token);

            // Assert
            assert_eq!(result.unwrap(), claims);

            mock.assert();
        }
    }

    #[test]
    fn test_validate_cognito_token_rejects_unknown_kid_after_refresh() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .expect(2)
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert_eq!(result.unwrap(), claims);

        let invalid_kid = "invlid-key";

        header.kid = Some(invalid_kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::SigningKeyNotFound))
        ));

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_limits_unknown_kid_refresh() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";

        let kid = "valid-key";
        let fraudulent_kids = ["key-1", "key-2", "key-3", "key-4"];

        let auth = Authenticator::new(
            "internal-secret".to_string(),
            issuer.clone(),
            client_id.to_string(),
        );

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .expect(2)
            .create();

        for kid in fraudulent_kids {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();

            let claims = json!({
                "sub": "test-user",
                "username": "juan",
                "iss": issuer.clone(),
                "client_id": client_id,
                "token_use": "access",
                "exp": now + 3600
            });

            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some(kid.to_string());

            let token = encode(&header, &claims, &private_key).unwrap();

            // Act
            let result = auth.validate_cognito_token(&token);

            // Assert
            assert!(matches!(
                result,
                Err(ValidationError::Auth(AuthError::SigningKeyNotFound))
            ));
        }

        mock.assert();
    }

    #[test]
    fn test_validate_cognito_token_not_key_valid() {
        let mut server = Server::new();

        let issuer = server.url();
        let client_id = "test-client";
        let kid = "test-key";

        let private_key =
            EncodingKey::from_rsa_pem(include_bytes!("../tests/fixtures/private.pem")).unwrap();

        let mut public_key = Jwk::from_encoding_key(&private_key, Algorithm::RS256).unwrap();

        public_key.common.key_id = Some(kid.to_string());
        public_key.common.public_key_use = Some(PublicKeyUse::Signature);

        let mock = server
            .mock("GET", "/.well-known/jwks.json")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "keys": [public_key] }).to_string())
            .create();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "sub": "test-user",
            "username": "juan",
            "iss": issuer,
            "client_id": client_id,
            "token_use": "access",
            "exp": now + 3600,
            "nbf": now + 1000,
        });

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());

        let token = encode(&header, &claims, &private_key).unwrap();

        let auth = Authenticator::new("internal-secret".to_string(), issuer, client_id.to_string());

        // Act
        let result = auth.validate_cognito_token(&token);

        // Assert
        assert!(matches!(
            result,
            Err(ValidationError::Auth(AuthError::InvalidToken(err)))
                if err.kind() == &ErrorKind::ImmatureSignature
        ));

        mock.assert();
    }
}
