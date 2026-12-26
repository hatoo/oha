use std::borrow::Cow;

use bytes::Bytes;
use http_body_util::Full;
use hyper::http;
use hyper::{HeaderMap, Method, Version};
use rand::Rng;
use rand::seq::IndexedRandom;
use thiserror::Error;
use url::Url;

use crate::aws_auth::{self, AwsSignatureConfig};
use crate::url_generator;

pub struct Proxy {
    pub headers: HeaderMap,
    pub version: Version,
}

pub enum BodyGenerator {
    Static(Bytes),
    Random(Vec<Bytes>),
}

pub struct RequestGenerator {
    pub url_generator: url_generator::UrlGenerator,
    pub https: bool,
    // Only if http with proxy
    pub http_proxy: Option<Proxy>,
    pub method: Method,
    pub version: Version,
    pub headers: HeaderMap,
    pub body_generator: BodyGenerator,
    pub aws_config: Option<AwsSignatureConfig>,
}

#[derive(Error, Debug)]
pub enum RequestGenerationError {
    #[error("URL generation error: {0}")]
    UrlGeneration(#[from] url_generator::UrlGeneratorError),
    #[error("Request building error: {0}")]
    RequestBuild(#[from] http::Error),
    #[error("AWS Signature error: {0}")]
    AwsSignature(#[from] aws_auth::AwsSignatureError),
}

impl RequestGenerator {
    #[inline]
    fn is_http1(&self) -> bool {
        self.version <= Version::HTTP_11
    }

    fn generate_body<R: Rng>(&self, rng: &mut R) -> Bytes {
        match &self.body_generator {
            BodyGenerator::Static(b) => b.clone(),
            BodyGenerator::Random(choices) => choices.choose(rng).cloned().unwrap_or_default(),
        }
    }

    pub fn generate<R: Rng>(
        &self,
        rng: &mut R,
    ) -> Result<(Cow<'_, Url>, hyper::Request<Full<Bytes>>), RequestGenerationError> {
        let url = self.url_generator.generate(rng)?;
        let body = self.generate_body(rng);
        let version = self
            .http_proxy
            .as_ref()
            .map(|proxy| proxy.version)
            .unwrap_or(self.version);
        let uri = if (!self.is_http1() || self.http_proxy.is_some())
            && !url[url::Position::BeforeUsername..url::Position::BeforeHost].is_empty()
        {
            // HTTP/2 and HTTP/3 derive :authority from the request URI, and
            // absolute-form request targets sent to a proxy must not contain userinfo.
            Cow::Owned(format!(
                "{}{}",
                &url[..url::Position::BeforeUsername],
                &url[url::Position::BeforeHost..],
            ))
        } else if !self.is_http1() || self.http_proxy.is_some() {
            Cow::Borrowed(url.as_str())
        } else {
            Cow::Borrowed(&url[url::Position::BeforePath..])
        };

        let mut builder = hyper::Request::builder()
            .uri(uri.as_ref())
            .method(self.method.clone())
            .version(version);

        let mut headers = self.headers.clone();

        // Apply AWS SigV4 if configured
        if let Some(aws_config) = &self.aws_config {
            aws_config.sign_request(self.method.as_str(), &mut headers, &url, &body)?;
        }

        if let Some(proxy) = &self.http_proxy {
            headers.extend(proxy.headers.clone());
        }

        if self.version < Version::HTTP_2 {
            // `Url::authority()` includes userinfo, which must not be sent in Host
            headers.entry(http::header::HOST).or_insert_with(|| {
                http::header::HeaderValue::from_str(
                    &url[url::Position::BeforeHost..url::Position::AfterPort],
                )
                .unwrap()
            });
        }

        *builder.headers_mut().unwrap() = headers;

        let req = builder.body(Full::new(body))?;
        Ok((url, req))
    }
}

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::StdRng};

    use super::*;

    #[test]
    fn host_header_excludes_userinfo() {
        let generator = RequestGenerator {
            url_generator: url_generator::UrlGenerator::new_static(
                "http://user:pass@localhost:9000/path".parse().unwrap(),
            ),
            https: false,
            http_proxy: None,
            method: Method::GET,
            version: Version::HTTP_11,
            headers: HeaderMap::new(),
            body_generator: BodyGenerator::Static(Bytes::new()),
            aws_config: None,
        };
        let (_, req) = generator.generate(&mut StdRng::seed_from_u64(0)).unwrap();
        assert_eq!(req.headers()[http::header::HOST], "localhost:9000");
    }

    #[test]
    fn http2_uri_excludes_userinfo() {
        for via_proxy in [false, true] {
            let generator = RequestGenerator {
                url_generator: url_generator::UrlGenerator::new_static(
                    "http://user:pass@[::1]:9000/path?q=value".parse().unwrap(),
                ),
                https: false,
                http_proxy: via_proxy.then(|| Proxy {
                    headers: HeaderMap::new(),
                    version: Version::HTTP_2,
                }),
                method: Method::GET,
                version: if via_proxy {
                    Version::HTTP_11
                } else {
                    Version::HTTP_2
                },
                headers: HeaderMap::new(),
                body_generator: BodyGenerator::Static(Bytes::new()),
                aws_config: None,
            };
            let (_, req) = generator.generate(&mut StdRng::seed_from_u64(0)).unwrap();
            assert_eq!(req.version(), Version::HTTP_2);
            assert_eq!(req.uri(), "http://[::1]:9000/path?q=value");
        }
    }

    #[test]
    fn http1_proxy_uri_excludes_userinfo() {
        let generator = RequestGenerator {
            url_generator: url_generator::UrlGenerator::new_static(
                Url::parse("http://user:pass@example.com:8080/path?q=1").unwrap(),
            ),
            https: false,
            http_proxy: Some(Proxy {
                headers: HeaderMap::new(),
                version: Version::HTTP_11,
            }),
            method: Method::GET,
            version: Version::HTTP_11,
            headers: HeaderMap::new(),
            body_generator: BodyGenerator::Static(Bytes::new()),
            aws_config: None,
        };
        let (_, req) = generator.generate(&mut StdRng::seed_from_u64(0)).unwrap();
        assert_eq!(req.uri(), "http://example.com:8080/path?q=1");
    }

    #[test]
    fn http_proxy_keeps_repeated_headers() {
        let header = |name, value| (name, http::HeaderValue::from_static(value));
        let generator = RequestGenerator {
            url_generator: url_generator::UrlGenerator::new_static(
                Url::parse("http://example.com/").unwrap(),
            ),
            https: false,
            http_proxy: Some(Proxy {
                headers: HeaderMap::from_iter([
                    header(http::header::VIA, "proxy1"),
                    header(http::header::VIA, "proxy2"),
                ]),
                version: Version::HTTP_11,
            }),
            method: Method::GET,
            version: Version::HTTP_11,
            headers: HeaderMap::from_iter([
                header(http::header::VIA, "request"),
                header(http::header::ACCEPT, "*/*"),
            ]),
            body_generator: BodyGenerator::Static(Bytes::new()),
            aws_config: None,
        };
        let (_, req) = generator.generate(&mut StdRng::seed_from_u64(0)).unwrap();
        let values = |name| req.headers().get_all(name).iter().collect::<Vec<_>>();
        assert_eq!(values(http::header::VIA), ["proxy1", "proxy2"]);
        assert_eq!(values(http::header::ACCEPT), ["*/*"]);
    }

    #[test]
    fn aws_sigv4_keeps_repeated_headers() {
        let foo = http::HeaderName::from_static("foo");
        let header =
            |name: &http::HeaderName, value| (name.clone(), http::HeaderValue::from_static(value));
        let generator = RequestGenerator {
            url_generator: url_generator::UrlGenerator::new_static(
                Url::parse("http://localhost:9000/bucket").unwrap(),
            ),
            https: false,
            http_proxy: None,
            method: Method::GET,
            version: Version::HTTP_11,
            headers: HeaderMap::from_iter([
                header(&foo, "b"),
                header(&foo, "a"),
                header(&http::header::ACCEPT, "text/html"),
                header(&http::header::ACCEPT, "text/plain"),
            ]),
            body_generator: BodyGenerator::Static(Bytes::new()),
            aws_config: Some(
                AwsSignatureConfig::new("key", "secret", "aws:amz:us-east-1:s3", None).unwrap(),
            ),
        };
        let (url, req) = generator.generate(&mut StdRng::seed_from_u64(0)).unwrap();
        let values = |name| req.headers().get_all(name).iter().collect::<Vec<_>>();
        assert_eq!(values(&foo), ["b", "a"]);
        assert_eq!(values(&http::header::ACCEPT), ["text/html", "text/plain"]);

        // SigV4 signs a repeated header as one comma-separated value and Accept is not signed
        let mut signed_headers = req.headers().clone();
        let authorization = signed_headers.remove(http::header::AUTHORIZATION).unwrap();
        signed_headers.remove(http::header::ACCEPT);
        signed_headers.insert(foo, http::HeaderValue::from_static("b,a"));
        let datetime = chrono::NaiveDateTime::parse_from_str(
            signed_headers["x-amz-date"].to_str().unwrap(),
            "%Y%m%dT%H%M%SZ",
        )
        .unwrap()
        .and_utc();
        let expected = aws_sign_v4::AwsSign::new(
            "GET",
            url.as_str(),
            &datetime,
            &signed_headers,
            "us-east-1",
            "key",
            "secret",
            "s3",
            b"",
        )
        .sign();
        assert_eq!(authorization.to_str().unwrap(), expected);
    }

    #[test]
    fn aws_sigv4_signs_host_with_port() {
        for version in [Version::HTTP_11, Version::HTTP_2] {
            for (url, host) in [
                ("http://localhost:9000/bucket", "localhost:9000"),
                ("http://user:pass@[::1]:9000/bucket", "[::1]:9000"),
                ("https://example.com:443/bucket", "example.com"),
            ] {
                let generator = RequestGenerator {
                    url_generator: url_generator::UrlGenerator::new_static(url.parse().unwrap()),
                    https: url.starts_with("https"),
                    http_proxy: None,
                    method: Method::GET,
                    version,
                    headers: HeaderMap::new(),
                    body_generator: BodyGenerator::Static(Bytes::new()),
                    aws_config: Some(
                        AwsSignatureConfig::new("key", "secret", "aws:amz:us-east-1:s3", None)
                            .unwrap(),
                    ),
                };
                let (url, req) = generator.generate(&mut StdRng::seed_from_u64(0)).unwrap();
                let mut headers = req.headers().clone();
                assert_eq!(headers[http::header::HOST], host);

                // The signature must cover the same Host value that is sent
                let authorization = headers.remove(http::header::AUTHORIZATION).unwrap();
                let datetime = chrono::NaiveDateTime::parse_from_str(
                    headers["x-amz-date"].to_str().unwrap(),
                    "%Y%m%dT%H%M%SZ",
                )
                .unwrap()
                .and_utc();
                let expected = aws_sign_v4::AwsSign::new(
                    "GET",
                    url.as_str(),
                    &datetime,
                    &headers,
                    "us-east-1",
                    "key",
                    "secret",
                    "s3",
                    b"",
                )
                .sign();
                assert_eq!(authorization.to_str().unwrap(), expected);
            }
        }
    }
}
