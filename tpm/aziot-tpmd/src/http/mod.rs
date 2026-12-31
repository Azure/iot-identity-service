// Copyright (c) Microsoft. All rights reserved.

mod get_tpm_keys;
mod import_auth_key;
mod sign_with_auth_key;

use std::convert::Infallible;
use std::error::Error as StdError;
use std::future::{Ready, ready};

use http_common::bytes::Bytes;
use http_common::futures_util::future::Either;
use http_common::http_body_util::combinators::BoxBody;
use hyper::service::Service as HyperService;
use nix::libc::uid_t;

#[derive(Clone)]
pub struct Authorized<S> {
    pub(crate) inner: S,
    pub(crate) identityd_uid: Option<uid_t>,
}

type Response = hyper::Response<BoxBody<Bytes, Box<dyn StdError + Send + Sync>>>;

impl<S, B> HyperService<http::Request<B>> for Authorized<S>
where
    S: HyperService<http::Request<B>, Response = Response, Error = Infallible>,
{
    type Response = Response;
    type Error = Infallible;
    type Future = Either<S::Future, Ready<Result<Self::Response, Self::Error>>>;

    fn call(&self, request: http::Request<B>) -> Self::Future {
        let uid = request.extensions().get::<uid_t>().copied();
        if uid.is_some_and(|uid| uid == 0 || Some(uid) == self.identityd_uid) {
            Either::Left(self.inner.call(request))
        } else {
            let response = http_common::server::Error {
                status_code: http::StatusCode::FORBIDDEN,
                message: "not authorized".into(),
            }
            .to_http_response();
            Either::Right(ready(Ok(response)))
        }
    }
}

#[derive(Clone)]
pub struct Service {
    pub(crate) api: std::sync::Arc<tokio::sync::Mutex<crate::Api>>,
}

http_common::make_service! {
    service: Service,
    api_version: aziot_tpm_common_http::ApiVersion,
    routes: [
        get_tpm_keys::Route,
        import_auth_key::Route,
        sign_with_auth_key::Route,
    ],
}

fn to_http_error(err: &crate::Error) -> http_common::server::Error {
    let error_message = http_common::server::error_to_message(err);

    // TODO: When we get distributed tracing, associate these logs with the tracing ID.
    for line in error_message.lines() {
        log::log!(
            match err {
                crate::Error::Internal(_) => log::Level::Error,
            },
            "!!! {line}",
        );
    }

    match err {
        // Do not use error_message because we don't want to leak internal errors to the client.
        // Just return the top-level error, ie "internal error"
        crate::Error::Internal(_) => http_common::server::Error {
            status_code: hyper::StatusCode::INTERNAL_SERVER_ERROR,
            message: err.to_string().into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use http_common::http_body_util::Empty;

    use super::*;

    #[tokio::test]
    async fn authorizes_peer_before_dispatch() {
        const IDENTITYD_UID: uid_t = 1001;
        const OTHER_UID: uid_t = 1002;

        for (identityd_uid, peer_uid, expected) in [
            (Some(IDENTITYD_UID), Some(0), http::StatusCode::NO_CONTENT),
            (
                Some(IDENTITYD_UID),
                Some(IDENTITYD_UID),
                http::StatusCode::NO_CONTENT,
            ),
            (
                Some(IDENTITYD_UID),
                Some(OTHER_UID),
                http::StatusCode::FORBIDDEN,
            ),
            (Some(IDENTITYD_UID), None, http::StatusCode::FORBIDDEN),
            (None, Some(IDENTITYD_UID), http::StatusCode::FORBIDDEN),
            (None, None, http::StatusCode::FORBIDDEN),
            (None, Some(0), http::StatusCode::NO_CONTENT),
        ] {
            let service = Authorized {
                identityd_uid,
                inner: hyper::service::service_fn(|_: http::Request<Empty<Bytes>>| async {
                    Ok::<_, Infallible>(http_common::server::response::no_content())
                }),
            };
            let mut request = http::Request::new(Empty::new());
            if let Some(uid) = peer_uid {
                request.extensions_mut().insert(uid);
            }
            let response = service.call(request).await.unwrap();
            assert_eq!(response.status(), expected, "peer UID: {peer_uid:?}");
        }
    }
}
