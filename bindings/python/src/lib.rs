use pyo3::prelude::*;
use sdk::auth::Authenticator;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use sdk::auth::ValidationError;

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

#[pymodule]
fn personal_sdk(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyAuthenticator>()?;
    Ok(())
}
