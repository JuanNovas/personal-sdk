uniffi::setup_scaffolding!();
use sdk::auth::ValidationError;
use sdk::notification::NotificationPriority;

#[derive(uniffi::Object)]
pub struct Authenticator {
    inner: sdk::auth::Authenticator,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CognitoError {
    #[error("Invalid access token")]
    InvalidToken,

    #[error("Authentication service error")]
    ServiceError,
}

#[derive(uniffi::Record, serde::Deserialize)]
pub struct CognitoClaims {
    pub sub: String,
    pub iss: String,
    pub client_id: String,
    pub token_use: String,
    pub exp: u64,
    pub username: Option<String>,
    pub iat: Option<u64>,
    pub nbf: Option<u64>,
}

#[uniffi::export]
impl Authenticator {
    #[uniffi::constructor]
    pub fn new(internal_token: String, cognito_issuer: String, cognito_client_id: String) -> Self {
        Self {
            inner: sdk::auth::Authenticator::new(internal_token, cognito_issuer, cognito_client_id),
        }
    }

    pub fn validate_internal_token(&self, token: String) -> bool {
        self.inner.validate_internal_token(&token)
    }

    pub fn validate_cognito_token(&self, token: String) -> Result<CognitoClaims, CognitoError> {
        let claims = self
            .inner
            .validate_cognito_token(&token)
            .map_err(|err| match err {
                ValidationError::Auth(_) => CognitoError::InvalidToken,
                ValidationError::Service(_) => CognitoError::ServiceError,
            })?;

        serde_json::from_value(claims).map_err(|_| CognitoError::InvalidToken)
    }
}

#[derive(uniffi::Enum)]
#[uniffi(name = "NotificationPriority")]
pub enum GoNotificationPriority {
    Low,
    Normal,
    High,
    Critical,
}

impl From<GoNotificationPriority> for NotificationPriority {
    fn from(priority: GoNotificationPriority) -> Self {
        match priority {
            GoNotificationPriority::Low => Self::Low,
            GoNotificationPriority::Normal => Self::Normal,
            GoNotificationPriority::High => Self::High,
            GoNotificationPriority::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NotificationError {
    #[error("Failed to send notification")]
    SendFailed,
}

#[derive(uniffi::Object)]
pub struct Notifier {
    inner: sdk::notification::Notifier,
}

#[uniffi::export]
impl Notifier {
    #[uniffi::constructor]
    pub fn new(ntfy_url: String, token: String, topic: Option<String>) -> Self {
        Self {
            inner: sdk::notification::Notifier::new(ntfy_url, token, topic),
        }
    }

    pub fn send(
        &self,
        title: String,
        message: String,
        priority: GoNotificationPriority,
    ) -> Result<(), NotificationError> {
        if self.inner.send(&title, &message, priority.into()) {
            Ok(())
        } else {
            Err(NotificationError::SendFailed)
        }
    }
}
