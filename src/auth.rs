//! axum middleware for the MCP route. Owner: agent 2B.
//! - `Authorization: Bearer <token>` compared in constant time (`subtle`); else 401, empty body.
//! - `Origin` present and not in allowlist → 403.
//! - Body limit 256 KiB → 413; concurrency limit; request timeout.

pub struct AuthConfig {
    pub token: zeroize::Zeroizing<Vec<u8>>,
    pub allowed_origins: Vec<String>,
}

pub fn layer(router: axum::Router, cfg: AuthConfig) -> axum::Router {
    use axum::{extract::State, middleware};
    use std::{sync::Arc, time::Duration};
    use tower::limit::GlobalConcurrencyLimitLayer;
    use tower_http::timeout::TimeoutLayer;
    async fn check(
        State(cfg): State<Arc<AuthConfig>>,
        mut request: axum::extract::Request,
        next: middleware::Next,
    ) -> Result<axum::response::Response, StatusCode> {
        use axum::http::header::{AUTHORIZATION, ORIGIN};
        use subtle::ConstantTimeEq;
        let headers = request.headers();
        let mut auth = headers.get_all(AUTHORIZATION).iter();
        let token = auth
            .next()
            .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if cfg.token.len() < 32
            || auth.next().is_some()
            || !bool::from(cfg.token.as_slice().ct_eq(token))
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let mut origins = headers.get_all(ORIGIN).iter();
        if let Some(origin) = origins.next()
            && (origins.next().is_some()
                || !cfg
                    .allowed_origins
                    .iter()
                    .any(|o| o.as_bytes() == origin.as_bytes()))
        {
            return Err(StatusCode::FORBIDDEN);
        }
        request.headers_mut().remove(AUTHORIZATION);
        let (parts, body) = request.into_parts();
        let bytes = axum::body::to_bytes(body, 256 * 1024)
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        Ok(next
            .run(axum::http::Request::from_parts(parts, bytes.into()))
            .await)
    }
    router
        .layer(middleware::from_fn_with_state(Arc::new(cfg), check))
        .layer(GlobalConcurrencyLimitLayer::new(32))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
}
use axum::http::StatusCode;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{mcp, session::Session};
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;
    #[tokio::test]
    async fn rejects_unauthorized_forbidden_and_large() {
        let token = "x".repeat(32);
        let app = layer(
            mcp::router(Session::new(Default::default(), Default::default())),
            AuthConfig {
                token: token.clone().into_bytes().into(),
                allowed_origins: vec!["https://client.example".into()],
            },
        );
        for (bearer, origin, size, status) in [
            (None, None, 0, 401),
            (Some("wrong"), None, 0, 401),
            (Some(token.as_str()), Some("https://other.example"), 0, 403),
            (
                Some(&token),
                Some("https://client.example"),
                256 * 1024 + 1,
                413,
            ),
        ] {
            let mut req = Request::post("/mcp");
            if let Some(b) = bearer {
                req = req.header("authorization", format!("Bearer {b}"))
            }
            if let Some(o) = origin {
                req = req.header("origin", o)
            }
            let response = app
                .clone()
                .oneshot(req.body(Body::from(vec![0; size])).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert!(
                to_bytes(response.into_body(), 1024)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }
}
