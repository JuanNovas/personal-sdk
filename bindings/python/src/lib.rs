use pyo3::prelude::*;
use sdk::auth::{Authenticator, ValidationError};
use sdk::notification::{Notifier, NotificationPriority};
use pyo3::exceptions::{PyRuntimeError, PyValueError};

#[pyclass(name = "Authenticator")]
struct PyAuthenticator {
    inner: Authenticator,
}

#[pymethods]
impl PyAuthenticator {
    #[new]
    fn new(
        internal_token: String,
        cognito_issuer: String,
        cognito_client_id: String,
    ) -> Self {
        Self {
            inner: Authenticator::new(
                internal_token,
                cognito_issuer,
                cognito_client_id,
            ),
        }
    }

    fn validate_internal_token(&self, token: &str) -> bool {
        self.inner.validate_internal_token(token)
    }

    fn validate_cognito_token(
        &self,
        py: Python<'_>,
        token: &str,
    ) -> PyResult<Py<PyAny>> {
        let claims = py
            .detach(|| self.inner.validate_cognito_token(token))
            .map_err(|err| match err {
                ValidationError::Auth(_) => {
                    PyValueError::new_err("Invalid access token")
                }
                ValidationError::Service(_) => {
                    PyRuntimeError::new_err("Authentication service error")
                }
            })?;

        let json = py.import("json")?;
        let result = json.call_method1("loads", (claims.to_string(),))?;

        Ok(result.unbind())
    }
}

#[pyclass(name = "NotificationPriority", from_py_object)]
#[derive(Clone, Copy)]
enum PyNotificationPriority {
    Low,
    Normal,
    High,
    Critical,
}

impl From<PyNotificationPriority> for NotificationPriority {
    fn from(priority: PyNotificationPriority) -> Self {
        match priority {
            PyNotificationPriority::Low => Self::Low,
            PyNotificationPriority::Normal => Self::Normal,
            PyNotificationPriority::High => Self::High,
            PyNotificationPriority::Critical => Self::Critical,
        }
    }
}

#[pyclass(name = "Notifier")]
struct PyNotifier {
    inner: Notifier,
}

#[pymethods]
impl PyNotifier {
    #[new]
    #[pyo3(signature = (ntfy_url, token, topic=None))]
    fn new(
        ntfy_url: String,
        token: String,
        topic: Option<String>,
    ) -> Self {
        Self {
            inner: Notifier::new(
                ntfy_url,
                token,
                topic,
            )
        }
    }

    fn send(&self, py: Python<'_>, title: &str, message: &str, priority: PyNotificationPriority) -> bool {
        py.detach(|| self.inner.send(title, message, priority.into()))
    }
}


#[pymodule]
fn personal_sdk(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyAuthenticator>()?;
    m.add_class::<PyNotifier>()?;
    m.add_class::<PyNotificationPriority>()?;
    Ok(())
}
