use std::pin::Pin;
use std::task::{Context, Poll};

use http::{Request, Response, StatusCode};
use tower_layer::Layer;
use tower_service::Service;

/// Puts a [`ZkService`] in front of a web service.
#[derive(Debug, Clone)]
pub struct ZkLayer;

/// Lets a request reach the inner service only if it carries a proof
#[derive(Debug, Clone)]
pub struct ZkService<S> {
    inner: S,
}

impl<S> Layer<S> for ZkLayer {
    type Service = ZkService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ZkService { inner }
    }
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for ZkService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    S::Future: Send + 'static,
    ResBody: From<String>,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response<ResBody>, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        if !req.headers().contains_key("zk-proof") {
            return Box::pin(async {
                let mut response = Response::new(ResBody::from("missing proof".to_string()));
                *response.status_mut() = StatusCode::UNAUTHORIZED;
                Ok(response)
            });
        }
        Box::pin(self.inner.call(req))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use tower::{ServiceExt, service_fn};

    // A tiny web service: every request gets "welcome".
    async fn club(_req: Request<String>) -> Result<Response<String>, Infallible> {
        Ok(Response::new("welcome".to_string()))
    }

    #[tokio::test]
    async fn request_with_proof_header_reaches_the_service() {
        let service = ZkLayer.layer(service_fn(club));
        let req = Request::builder()
            .header("zk-proof", "anything")
            .body(String::new())
            .unwrap();
        let response = service.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body(), "welcome");
    }

    #[tokio::test]
    async fn request_without_proof_is_refused() {
        let service = ZkLayer.layer(service_fn(club));
        let req = Request::new(String::new()); // no headers
        let response = service.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.body(), "missing proof");
    }
}
