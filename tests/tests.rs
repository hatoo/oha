use std::{
    convert::Infallible,
    error::Error as StdError,
    ffi::OsStr,
    fs::File,
    future::Future,
    io::Write,
    net::{Ipv6Addr, ToSocketAddrs},
    str::FromStr,
    sync::{Arc, OnceLock},
};

use axum::{Router, extract::Path, response::Redirect, routing::get};
use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use http_body_util::BodyExt;
use http_mitm_proxy::MitmProxy;
use hyper::{
    body::{Body, Incoming},
    http,
    service::{HttpService, service_fn},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rstest::rstest;
use rstest_reuse::{self, *};
#[cfg(feature = "http3")]
mod common;

async fn run_command<S: AsRef<OsStr>>(args: impl IntoIterator<Item = S>) {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
        .args(args)
        // Keep parallel tests from creating a full runtime per CPU in each child.
        .env("TOKIO_WORKER_THREADS", "2")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();

    assert!(
        output.status.success(),
        "oha exited with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

async fn run<S: AsRef<OsStr>>(args: impl IntoIterator<Item = S>) {
    run_command(
        ["--no-tui", "--output-format", "quiet"]
            .map(std::ffi::OsString::from)
            .into_iter()
            .chain(args.into_iter().map(|arg| arg.as_ref().to_os_string())),
    )
    .await;
}

#[test]
fn test_no_color_env_convention() {
    for value in ["1", ""] {
        let status = std::process::Command::new(env!("CARGO_BIN_EXE_oha"))
            .args([
                "http://127.0.0.1:9",
                "-n",
                "1",
                "--no-tui",
                "--output-format",
                "quiet",
            ])
            .env("NO_COLOR", value)
            .status()
            .unwrap();

        assert!(status.success());
    }
}

#[tokio::test]
async fn test_unreadable_ssl_cert_file() {
    let (tx, rx) = kanal::unbounded();
    let app = Router::new().route(
        "/",
        get(|| async move {
            tx.send(()).unwrap();
            "Hello World"
        }),
    );
    let (listener, port) = bind_port().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
        .args([
            "-n",
            "1",
            "--no-tui",
            "--output-format",
            "quiet",
            &format!("http://127.0.0.1:{port}/"),
        ])
        .env("SSL_CERT_FILE", "/nonexistent/cert.pem")
        .env("TOKIO_WORKER_THREADS", "2")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();

    assert!(
        output.status.success(),
        "oha exited with {}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(rx.try_recv().unwrap().is_some());
}

#[ctor::ctor]
unsafe fn install_crypto_provider() {
    static INSTALL: OnceLock<()> = OnceLock::new();
    INSTALL.get_or_init(|| {
        let _ = rustls::crypto::CryptoProvider::install_default(
            rustls::crypto::aws_lc_rs::default_provider(),
        );
    });
}

async fn bind_port() -> (tokio::net::TcpListener, u16) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

async fn bind_port_localhost() -> (tokio::net::TcpListener, u16) {
    let addr = ("localhost", 0).to_socket_addrs().unwrap().next().unwrap();
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

async fn bind_port_ipv6() -> (tokio::net::TcpListener, u16) {
    let listener = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

#[derive(Clone, Copy, PartialEq)]
enum HttpWorkType {
    H1,
    H2,
    #[cfg(feature = "http3")]
    H3,
}

fn http_work_type(args: &[&str]) -> HttpWorkType {
    // Check for HTTP/2
    if args.contains(&"--http2") || args.windows(2).any(|w| w == ["--http-version", "2"]) {
        return HttpWorkType::H2;
    }

    // Check for HTTP/3 when the feature is enabled
    #[cfg(feature = "http3")]
    if args.contains(&"--http3") || args.windows(2).any(|w| w == ["--http-version", "3"]) {
        return HttpWorkType::H3;
    }

    // Default to HTTP/1.1
    HttpWorkType::H1
}

#[cfg(feature = "http3")]
#[template]
#[rstest]
#[case("1.1")]
#[case("2")]
#[case("3")]
fn test_all_http_versions(#[case] http_version_param: &str) {}

#[cfg(not(feature = "http3"))]
#[template]
#[rstest]
#[case("1.1")]
#[case("2")]
fn test_all_http_versions(#[case] http_version_param: &str) {}

async fn get_req(path: &str, args: &[&str]) -> Request<Bytes> {
    let (tx, rx) = kanal::unbounded();

    let work_type = http_work_type(args);
    let port = match work_type {
        #[cfg(feature = "http3")]
        HttpWorkType::H3 => {
            let endpoint = common::bind_h3_server().unwrap();
            let port = endpoint.local_addr().unwrap().port();
            tokio::spawn(async move {
                common::h3_server(tx, endpoint).await.unwrap();
            });
            port
        }
        HttpWorkType::H1 | HttpWorkType::H2 => {
            let (listener, port) = bind_port().await;
            tokio::spawn(async move {
                match work_type {
                    HttpWorkType::H2 => loop {
                        let (tcp, _) = listener.accept().await.unwrap();
                        let tx = tx.clone();
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(
                                TokioIo::new(tcp),
                                service_fn(move |req: Request<Incoming>| {
                                    let tx = tx.clone();
                                    async move {
                                        let (parts, body) = req.into_parts();
                                        let body_bytes = body.collect().await.unwrap().to_bytes();
                                        let req = Request::from_parts(parts, body_bytes);
                                        tx.send(req).unwrap();
                                        Ok::<_, Infallible>(Response::new(
                                            "Hello World".to_string(),
                                        ))
                                    }
                                }),
                            )
                            .await;
                    },
                    HttpWorkType::H1 => {
                        let (tcp, _) = listener.accept().await.unwrap();
                        hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                TokioIo::new(tcp),
                                service_fn(move |req: Request<Incoming>| {
                                    let tx = tx.clone();

                                    async move {
                                        let (parts, body) = req.into_parts();
                                        let body_bytes = body.collect().await.unwrap().to_bytes();
                                        let req = Request::from_parts(parts, body_bytes);
                                        tx.send(req).unwrap();
                                        Ok::<_, Infallible>(Response::new(
                                            "Hello World".to_string(),
                                        ))
                                    }
                                }),
                            )
                            .await
                            .unwrap();
                    }
                    #[cfg(feature = "http3")]
                    HttpWorkType::H3 => unreachable!(),
                }
            });
            port
        }
    };

    let mut args = args.iter().map(|s| s.to_string()).collect::<Vec<String>>();
    args.push("-n".to_string());
    args.push("1".to_string());
    match work_type {
        HttpWorkType::H1 | HttpWorkType::H2 => {
            args.push(format!("http://127.0.0.1:{port}{path}"));
        }
        #[cfg(feature = "http3")]
        HttpWorkType::H3 => {
            args.push("--insecure".to_string());
            args.push(format!("https://127.0.0.1:{port}{path}"));
        }
    }

    run(args).await;

    rx.try_recv().unwrap().unwrap()
}

async fn redirect(n: usize, is_relative: bool, limit: usize) -> bool {
    let (tx, rx) = kanal::unbounded();

    let (listener, port) = bind_port().await;

    let app = Router::new().route(
        "/{n}",
        get(move |Path(x): Path<usize>| async move {
            Ok::<_, Infallible>(if x == n {
                tx.send(()).unwrap();
                Redirect::permanent("/end")
            } else if is_relative {
                Redirect::permanent(&format!("/{}", x + 1))
            } else {
                Redirect::permanent(&format!("http://localhost:{}/{}", port, x + 1))
            })
        }),
    );

    tokio::spawn(async { axum::serve(listener, app).await });

    let args = [
        "--ipv4",
        "-n",
        "1",
        "--redirect",
        &limit.to_string(),
        &format!("http://127.0.0.1:{port}/0"),
    ];

    run(args).await;

    rx.try_recv().unwrap().is_some()
}

async fn get_host_with_connect_to(host: &'static str) -> String {
    let (tx, rx) = kanal::unbounded();

    let app = Router::new().route(
        "/",
        get(|header: HeaderMap| async move {
            tx.send(header.get("host").unwrap().to_str().unwrap().to_string())
                .unwrap();
            "Hello World"
        }),
    );

    let (listener, port) = bind_port_localhost().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    let args = [
        "-n",
        "1",
        &format!("http://{host}/"),
        "--connect-to",
        &format!("{host}:80:localhost:{port}"),
    ];
    run(args).await;

    rx.try_recv().unwrap().unwrap()
}

#[tokio::test]
async fn test_host_header_excludes_userinfo() {
    let (tx, rx) = kanal::unbounded();
    let app = Router::new().route(
        "/",
        get(|header: HeaderMap| async move {
            tx.send(header.get("host").unwrap().to_str().unwrap().to_string())
                .unwrap();
            "Hello World"
        }),
    );
    let (listener, port) = bind_port_localhost().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    run(["-n", "1", &format!("http://user:pass@localhost:{port}/")]).await;

    assert_eq!(rx.try_recv().unwrap().unwrap(), format!("localhost:{port}"));
}

async fn get_host_with_connect_to_ipv6_target(host: &'static str) -> String {
    let (tx, rx) = kanal::unbounded();
    let app = Router::new().route(
        "/",
        get(|header: HeaderMap| async move {
            tx.send(header.get("host").unwrap().to_str().unwrap().to_string())
                .unwrap();
            "Hello World"
        }),
    );

    let (listener, port) = bind_port_ipv6().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    let args = [
        "-n",
        "1",
        &format!("http://{host}/"),
        "--connect-to",
        &format!("{host}:80:[::1]:{port}"),
    ];

    run(args).await;

    rx.try_recv().unwrap().unwrap()
}

async fn get_host_with_connect_to_ipv6_requested() -> String {
    let (tx, rx) = kanal::unbounded();
    let app = Router::new().route(
        "/",
        get(|header: HeaderMap| async move {
            tx.send(header.get("host").unwrap().to_str().unwrap().to_string())
                .unwrap();
            "Hello World"
        }),
    );

    let (listener, port) = bind_port_localhost().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    let args = [
        "-n",
        "1",
        "http://[::1]/",
        "--connect-to",
        &format!("[::1]:80:localhost:{port}"),
    ];
    run(args).await;

    rx.try_recv().unwrap().unwrap()
}

async fn get_host_with_connect_to_redirect(host: &'static str) -> String {
    let (tx, rx) = kanal::unbounded();

    let app = Router::new()
        .route(
            "/source",
            get(move || async move { Redirect::permanent(&format!("http://{host}/destination")) }),
        )
        .route(
            "/destination",
            get(move || async move {
                tx.send(host.to_string()).unwrap();
                "Hello World"
            }),
        );

    let (listener, port) = bind_port_localhost().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    let args = [
        "-n",
        "1",
        "-r",
        "10",
        &format!("http://{host}/source"),
        "--connect-to",
        &format!("{host}:80:localhost:{port}"),
    ];
    run(args).await;

    rx.try_recv().unwrap().unwrap()
}

async fn test_request_count(args: &[&str]) -> usize {
    let (tx, rx) = kanal::unbounded();

    let app = Router::new().route(
        "/",
        get(|| async move {
            tx.send(()).unwrap();
            "Success"
        }),
    );

    let (listener, port) = bind_port().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    let mut args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    args.push(format!("http://127.0.0.1:{port}"));
    run(args).await;

    let mut count = 0;
    while let Ok(Some(())) = rx.try_recv() {
        count += 1;
    }
    count
}

// Randomly spread 100 requests on two matching --connect-to targets, and return a count for each
async fn distribution_on_two_matching_connect_to(host: &'static str) -> (i32, i32) {
    let (tx1, rx1) = kanal::unbounded();
    let (tx2, rx2) = kanal::unbounded();

    let app1 = Router::new().route(
        "/",
        get(move || async move {
            tx1.send(()).unwrap();
            "Success1"
        }),
    );

    let app2 = Router::new().route(
        "/",
        get(move || async move {
            tx2.send(()).unwrap();
            "Success2"
        }),
    );

    let (listener1, port1) = bind_port_localhost().await;
    tokio::spawn(async { axum::serve(listener1, app1).await });

    let (listener2, port2) = bind_port_localhost().await;
    tokio::spawn(async { axum::serve(listener2, app2).await });

    let args = [
        "--disable-keepalive",
        "-n",
        "100",
        &format!("http://{host}/"),
        "--connect-to",
        &format!("{host}:80:localhost:{port1}"),
        "--connect-to",
        &format!("{host}:80:localhost:{port2}"),
    ];
    run(args).await;

    let mut count1 = 0;
    let mut count2 = 0;
    loop {
        if rx1.try_recv().unwrap().is_some() {
            count1 += 1;
        } else if rx2.try_recv().unwrap().is_some() {
            count2 += 1;
        } else {
            break;
        }
    }
    (count1, count2)
}

#[apply(test_all_http_versions)]
#[tokio::test]
async fn test_enable_compression_default(http_version_param: &str) {
    let req = get_req("/", &["--http-version", http_version_param]).await;
    let accept_encoding: Vec<&str> = req
        .headers()
        .get("accept-encoding")
        .unwrap()
        .to_str()
        .unwrap()
        .split(", ")
        .collect();

    assert!(accept_encoding.contains(&"gzip"));
    assert!(accept_encoding.contains(&"br"));
}

#[apply(test_all_http_versions)]
#[tokio::test]
async fn test_setting_custom_header(http_version_param: &str) {
    let req = get_req(
        "/",
        &["--http-version", http_version_param, "-H", "foo: bar"],
    )
    .await;
    assert_eq!(req.headers().get("foo").unwrap().to_str().unwrap(), "bar");
}

#[apply(test_all_http_versions)]
#[tokio::test]
async fn test_repeating_custom_header(http_version_param: &str) {
    let req = get_req(
        "/",
        &[
            "--http-version",
            http_version_param,
            "-H",
            "foo: bar",
            "-H",
            "foo: baz",
            "-H",
            "accept: text/html",
            "-H",
            "accept: text/plain",
        ],
    )
    .await;
    let values = |name| req.headers().get_all(name).iter().collect::<Vec<_>>();
    assert_eq!(values("foo"), ["bar", "baz"]);
    // The default value is still replaced
    assert_eq!(values("accept"), ["text/html", "text/plain"]);
}

#[tokio::test]
#[apply(test_all_http_versions)]
async fn test_setting_accept_header(http_version_param: &str) {
    let req = get_req(
        "/",
        &["-A", "text/html", "--http-version", http_version_param],
    )
    .await;
    assert_eq!(
        req.headers().get("accept").unwrap().to_str().unwrap(),
        "text/html"
    );
    let req = get_req(
        "/",
        &[
            "-H",
            "accept:text/html",
            "--http-version",
            http_version_param,
        ],
    )
    .await;
    assert_eq!(
        req.headers().get("accept").unwrap().to_str().unwrap(),
        "text/html"
    );
}

#[tokio::test]
#[apply(test_all_http_versions)]
async fn test_setting_body(http_version_param: &str) {
    let req = get_req(
        "/",
        &["-d", "hello body", "--http-version", http_version_param],
    )
    .await;
    assert_eq!(
        req.into_body(),
        &b"hello body"[..] /* This looks dirty... Any suggestion? */
    );
}

#[tokio::test]
async fn test_setting_content_type_header() {
    let req = get_req("/", &["-T", "text/html"]).await;
    assert_eq!(
        req.headers().get("content-type").unwrap().to_str().unwrap(),
        "text/html"
    );
    let req = get_req("/", &["-H", "content-type:text/html"]).await;
    assert_eq!(
        req.headers().get("content-type").unwrap().to_str().unwrap(),
        "text/html"
    );

    let req = get_req("/", &["--http2", "-T", "text/html"]).await;
    assert_eq!(
        req.headers().get("content-type").unwrap().to_str().unwrap(),
        "text/html"
    );
    let req = get_req("/", &["--http2", "-H", "content-type:text/html"]).await;
    assert_eq!(
        req.headers().get("content-type").unwrap().to_str().unwrap(),
        "text/html"
    );
}

#[apply(test_all_http_versions)]
#[tokio::test]
async fn test_setting_basic_auth(http_version_param: &str) {
    let req = get_req(
        "/",
        &["-a", "hatoo:pass", "--http-version", http_version_param],
    )
    .await;
    assert_eq!(
        req.headers()
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        "Basic aGF0b286cGFzcw=="
    );
}

#[tokio::test]
async fn test_setting_host() {
    let req = get_req("/", &["--host", "hatoo.io"]).await;
    assert_eq!(
        req.headers().get("host").unwrap().to_str().unwrap(),
        "hatoo.io"
    );

    let req = get_req("/", &["-H", "host:hatoo.io"]).await;
    assert_eq!(
        req.headers().get("host").unwrap().to_str().unwrap(),
        "hatoo.io"
    );

    // You shouldn't set host header when using HTTP/2
    // Use --connect-to instead
}

#[tokio::test]
async fn test_setting_method() {
    assert_eq!(get_req("/", &[]).await.method(), http::method::Method::GET);
    assert_eq!(
        get_req("/", &["-m", "GET"]).await.method(),
        http::method::Method::GET
    );
    assert_eq!(
        get_req("/", &["-m", "QUERY"]).await.method(),
        http::method::Method::QUERY
    );
    assert_eq!(
        get_req("/", &["-m", "POST"]).await.method(),
        http::method::Method::POST
    );
    assert_eq!(
        get_req("/", &["-m", "CONNECT"]).await.method(),
        http::method::Method::CONNECT
    );
    assert_eq!(
        get_req("/", &["-m", "DELETE"]).await.method(),
        http::method::Method::DELETE
    );
    assert_eq!(
        get_req("/", &["-m", "HEAD"]).await.method(),
        http::method::Method::HEAD
    );
    assert_eq!(
        get_req("/", &["-m", "OPTIONS"]).await.method(),
        http::method::Method::OPTIONS
    );
    assert_eq!(
        get_req("/", &["-m", "PATCH"]).await.method(),
        http::method::Method::PATCH
    );
    assert_eq!(
        get_req("/", &["-m", "PUT"]).await.method(),
        http::method::Method::PUT
    );
    assert_eq!(
        get_req("/", &["-m", "TRACE"]).await.method(),
        http::method::Method::TRACE
    );

    assert_eq!(
        get_req("/", &["--http2"]).await.method(),
        http::method::Method::GET
    );
    assert_eq!(
        get_req("/", &["--http2", "-m", "GET"]).await.method(),
        http::method::Method::GET
    );
    assert_eq!(
        get_req("/", &["--http2", "-m", "QUERY"]).await.method(),
        http::method::Method::QUERY
    );
    assert_eq!(
        get_req("/", &["--http2", "-m", "POST"]).await.method(),
        http::method::Method::POST
    );
    assert_eq!(
        get_req("/", &["--http2", "-m", "DELETE"]).await.method(),
        http::method::Method::DELETE
    );
    assert_eq!(
        get_req("/", &["--http2", "-m", "HEAD"]).await.method(),
        http::method::Method::HEAD
    );
    assert_eq!(
        get_req("/", &["--http2", "-m", "OPTIONS"]).await.method(),
        http::method::Method::OPTIONS
    );
    assert_eq!(
        get_req("/", &["--http2", "-m", "PATCH"]).await.method(),
        http::method::Method::PATCH
    );
    assert_eq!(
        get_req("/", &["--http2", "-m", "PUT"]).await.method(),
        http::method::Method::PUT
    );
    assert_eq!(
        get_req("/", &["--http2", "-m", "TRACE"]).await.method(),
        http::method::Method::TRACE
    );
}

#[tokio::test]
async fn test_query() {
    assert_eq!(
        get_req("/index?a=b&c=d", &[]).await.uri().to_string(),
        "/index?a=b&c=d".to_string()
    );

    assert_eq!(
        get_req("/index?a=b&c=d", &["--http2"])
            .await
            .uri()
            .to_string()
            .split('/')
            .next_back()
            .unwrap(),
        "index?a=b&c=d".to_string()
    );
}

#[tokio::test]
async fn test_query_rand_regex() {
    let req = get_req("/[a-z][0-9][a-z]", &["--rand-regex-url"]).await;
    let chars = req
        .uri()
        .to_string()
        .trim_start_matches('/')
        .chars()
        .collect::<Vec<char>>();
    assert_eq!(chars.len(), 3);
    assert!(chars[0].is_ascii_lowercase());
    assert!(chars[1].is_ascii_digit());
    assert!(chars[2].is_ascii_lowercase());

    let req = get_req("/[a-z][0-9][a-z]", &["--http2", "--rand-regex-url"]).await;
    let chars = req
        .uri()
        .to_string()
        .split('/')
        .next_back()
        .unwrap()
        .chars()
        .collect::<Vec<char>>();
    assert_eq!(chars.len(), 3);
    assert!(chars[0].is_ascii_lowercase());
    assert!(chars[1].is_ascii_digit());
    assert!(chars[2].is_ascii_lowercase());
}

#[test]
fn test_rand_regex_url_escaped_dot() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_oha"))
        .args([
            "--rand-regex-url",
            "--dump-urls",
            "1",
            r"http://example\.com/[a]\.txt",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "http://example.com/a.txt\n"
    );
}

#[tokio::test]
async fn test_redirect() {
    for n in 1..=5 {
        assert!(redirect(n, true, 10).await);
        assert!(redirect(n, false, 10).await);
    }
    for n in 11..=15 {
        assert!(!redirect(n, true, 10).await);
        assert!(!redirect(n, false, 10).await);
    }
}

#[rstest]
#[case(false)]
#[case(true)]
#[tokio::test]
async fn test_chained_relative_redirects(#[case] cross_authority: bool) {
    let (listener, port) = bind_port().await;
    let (tx, rx) = kanal::unbounded();
    let target = format!("http://127.0.0.1:{port}");
    let app = Router::new()
        .route("/start", get(|| async { Redirect::temporary("/dir/next") }))
        .route("/dir/next", get(|| async { Redirect::temporary("leaf") }))
        .route(
            "/dir/leaf",
            get(move |headers: HeaderMap| async move {
                tx.send(headers["host"].to_str().unwrap().to_string())
                    .unwrap();
                "done"
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let start = if cross_authority {
        let (listener, _) = bind_port().await;
        let address = listener.local_addr().unwrap();
        let location = format!("{target}/start");
        let app = Router::new().route(
            "/start",
            get(move || async move { Redirect::temporary(&location) }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{address}/start")
    } else {
        format!("{target}/start")
    };
    run(["-n", "1", "-c", "1", "--redirect", "5", &start]).await;
    assert_eq!(rx.try_recv().unwrap(), Some(format!("127.0.0.1:{port}")));
}

#[tokio::test]
async fn test_redirect_ignores_location_on_non_3xx() {
    let (listener, port) = bind_port().await;
    let (tx, rx) = kanal::unbounded();
    let app = Router::new()
        .route(
            "/items",
            get(|| async { (http::StatusCode::CREATED, [("location", "/items/1")]) }),
        )
        .route(
            "/items/1",
            get(move || async move {
                tx.send(()).unwrap();
                "item"
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url = format!("http://127.0.0.1:{port}/items");
    run(["-n", "1", "--redirect", "1", &url]).await;
    assert_eq!(rx.try_recv().unwrap(), None);
}

#[tokio::test]
async fn test_connect_to() {
    assert_eq!(
        get_host_with_connect_to("invalid.example.org").await,
        "invalid.example.org"
    )
}

#[rstest]
#[case::system_default(None, false, false)]
#[case::ipv4(Some("--ipv4"), false, false)]
#[case::ipv6(Some("--ipv6"), false, false)]
#[case::connect_to(Some("--connect-to"), false, false)]
#[case::unrelated_connect_to(None, true, false)]
#[case::localhost_connect_to(None, false, true)]
#[case::localhost_connect_to_ipv4(Some("--ipv4"), false, true)]
#[case::localhost_connect_to_ipv6(Some("--ipv6"), false, true)]
#[tokio::test]
async fn test_localhost_resolution(
    #[case] option: Option<&str>,
    #[case] unrelated_connect_to: bool,
    #[case] localhost_connect_to: bool,
) {
    let addr = match option {
        Some("--ipv4") | Some("--connect-to") => "127.0.0.1:0".parse().unwrap(),
        Some("--ipv6") => "[::1]:0".parse().unwrap(),
        _ => ("localhost", 0).to_socket_addrs().unwrap().next().unwrap(),
    };
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requested_port = if localhost_connect_to { 80 } else { port };
    let (tx, rx) = kanal::unbounded();
    let app = Router::new().route(
        "/",
        get(move |headers: HeaderMap| async move {
            tx.send(headers["host"].to_str().unwrap().to_owned())
                .unwrap();
            "Hello World"
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut args = vec![
        "-n".to_owned(),
        "1".to_owned(),
        format!("http://localhost:{requested_port}/"),
    ];
    if let Some(option) = option {
        args.push(option.to_owned());
        if option == "--connect-to" {
            args.push(format!("localhost:{port}:127.0.0.1:{port}"));
        }
    }
    if unrelated_connect_to {
        args.extend([
            "--connect-to".to_owned(),
            format!("example.org:80:localhost:{port}"),
        ]);
    }
    if localhost_connect_to {
        args.extend([
            "--connect-to".to_owned(),
            format!("localhost:{requested_port}:localhost:{port}"),
        ]);
    }
    run(args).await;
    server.abort();
    assert_eq!(
        rx.try_recv().unwrap(),
        Some(if requested_port == 80 {
            "localhost".to_owned()
        } else {
            format!("localhost:{requested_port}")
        })
    );
}

#[tokio::test]
async fn test_redirect_to_localhost() {
    let (target_listener, target_port) = bind_port_localhost().await;
    let (tx, rx) = kanal::unbounded();
    let target = Router::new().route(
        "/",
        get(move || async move {
            tx.send(()).unwrap();
            "Hello World"
        }),
    );
    let target_server =
        tokio::spawn(async move { axum::serve(target_listener, target).await.unwrap() });
    let (listener, port) = bind_port().await;
    let app = Router::new().route(
        "/",
        get(
            move || async move { Redirect::temporary(&format!("http://localhost:{target_port}/")) },
        ),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    run([
        "-n",
        "1",
        "--redirect",
        "1",
        &format!("http://127.0.0.1:{port}/"),
    ])
    .await;
    server.abort();
    target_server.abort();
    assert_eq!(rx.try_recv().unwrap(), Some(()));
}

#[tokio::test]
async fn test_connect_to_randomness() {
    let (count1, count2) = distribution_on_two_matching_connect_to("invalid.example.org").await;
    assert!(count1 + count2 == 100);
    assert!(count1 >= 10 && count2 >= 10); // should not be too flaky with 100 coin tosses
}

#[tokio::test]
async fn test_connect_to_ipv6_target() {
    assert_eq!(
        get_host_with_connect_to_ipv6_target("invalid.example.org").await,
        "invalid.example.org"
    )
}

#[tokio::test]
async fn test_connect_to_ipv6_requested() {
    assert_eq!(get_host_with_connect_to_ipv6_requested().await, "[::1]")
}

#[tokio::test]
async fn test_connect_to_redirect() {
    assert_eq!(
        get_host_with_connect_to_redirect("invalid.example.org").await,
        "invalid.example.org"
    )
}

#[tokio::test]
async fn test_connect_to_http_proxy_override() {
    let (tx, rx) = kanal::unbounded();
    let (listener, proxy_port) = bind_port().await;

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tx = tx.clone();

        hyper::server::conn::http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(true)
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |req: Request<Incoming>| {
                    let tx = tx.clone();
                    async move {
                        let authority = req
                            .uri()
                            .authority()
                            .map(|a| a.to_string())
                            .expect("proxy received origin-form request");
                        let host = req
                            .headers()
                            .get("host")
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string())
                            .unwrap_or_default();
                        tx.send((authority, host)).unwrap();
                        Ok::<_, Infallible>(Response::new("proxy".to_string()))
                    }
                }),
            )
            .await
            .unwrap();
    });

    let (_override_listener, override_port) = bind_port().await;
    let args = [
        "-n",
        "1",
        "-x",
        &format!("http://127.0.0.1:{proxy_port}"),
        "--connect-to",
        &format!("example.test:80:127.0.0.1:{override_port}"),
        "http://example.test/",
    ];
    run(args).await;

    let (authority, host) = rx.try_recv().unwrap().unwrap();
    assert_eq!(authority, format!("127.0.0.1:{override_port}"));
    assert_eq!(host, "example.test");
}

#[tokio::test]
async fn test_connect_to_https_proxy_connect_override() {
    let (connect_tx, connect_rx) = kanal::unbounded();
    let (host_tx, host_rx) = kanal::unbounded();

    let service = service_fn(move |req: Request<Incoming>| {
        let host_tx = host_tx.clone();
        async move {
            let host = req
                .headers()
                .get("host")
                .and_then(|h| h.to_str().ok())
                .map(|s| s.to_string())
                .unwrap_or_default();
            host_tx.send(host).unwrap();
            Ok::<_, Infallible>(Response::new("Hello World".to_string()))
        }
    });

    let (proxy_port, proxy_serve) = bind_proxy(service, false, Some(connect_tx)).await;

    tokio::spawn(proxy_serve);

    let (_override_listener, override_port) = bind_port().await;
    let args = [
        "-n",
        "1",
        "--insecure",
        "-x",
        &format!("http://127.0.0.1:{proxy_port}"),
        "--proxy-header",
        "proxy-authorization: test",
        "--connect-to",
        &format!("example.test:443:127.0.0.1:{override_port}"),
        "https://example.test/",
    ];
    run(args).await;

    let connect_target = connect_rx.try_recv().unwrap().unwrap();
    assert_eq!(connect_target, format!("127.0.0.1:{override_port}"));
    let host_header = host_rx.try_recv().unwrap().unwrap();
    assert_eq!(host_header, "example.test");
}

#[tokio::test]
async fn test_ipv6() {
    let (tx, rx) = kanal::unbounded();

    let app = Router::new().route(
        "/",
        get(|| async move {
            tx.send(()).unwrap();
            "Hello World"
        }),
    );

    let (listener, port) = bind_port_ipv6().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    let args = ["-n", "1", &format!("http://[::1]:{port}/")];
    run(args).await;

    rx.try_recv().unwrap().unwrap();
}

#[tokio::test]
async fn test_ipv6_https() {
    let (tx, rx) = kanal::unbounded();

    let app = Router::new().route(
        "/",
        get(|| async move {
            tx.send(()).unwrap();
            "Hello World"
        }),
    );

    // Workaround for mac & native-tls
    // https://github.com/sfackler/rust-native-tls/issues/225
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec!["::1".to_string()]).unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key_pair.serialize_der(),
            )),
        )
        .unwrap();
    let config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(config));

    let listener = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(
        axum_server::from_tcp_rustls(listener, config)
            .unwrap()
            .serve(app.into_make_service()),
    );

    let args = ["-n", "1", "--insecure", &format!("https://[::1]:{port}/")];
    run(args).await;

    rx.try_recv().unwrap().unwrap();
}

#[apply(test_all_http_versions)]
#[tokio::test]
async fn test_latency_correction(http_version_param: &str) {
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        get_req(
            "/",
            &[
                "-q",
                "10",
                "--latency-correction",
                "--http-version",
                http_version_param,
            ],
        ),
    )
    .await
    .expect("oha did not finish");
}

#[tokio::test]
async fn test_query_limit() {
    // burst 10 requests with delay of 2s and rate of 4
    let mut args = vec!["-n", "10", "--burst-delay", "2s", "--burst-rate", "4"];
    assert_eq!(test_request_count(args.as_slice()).await, 10);
    args.push("--http2");
    assert_eq!(test_request_count(args.as_slice()).await, 10);
}

#[tokio::test]
async fn test_query_limit_with_time_limit() {
    // 1.75 qps for 2sec = expect 4 requests at times 0, 0.571, 1.142, 1,714sec
    assert_eq!(test_request_count(&["-z", "2s", "-q", "1.75"]).await, 4);
}

#[rstest]
#[case::http1(&[])]
#[case::http2(&["--http2", "-p", "2"])]
#[case::latency_correction(&["--latency-correction"])]
#[case::http2_latency_correction(&["--http2", "-p", "2", "--latency-correction"])]
#[tokio::test]
async fn test_qps_is_shared_by_threads(#[case] args: &[&str]) {
    // The slots are at 0, 0.1, ..., 1.1sec. The run would be shorter if each thread had its own rate.
    let mut args = args.to_vec();
    args.extend(["-n", "12", "-q", "10", "-c", "4", "--worker-threads", "4"]);
    let start = std::time::Instant::now();
    assert_eq!(test_request_count(&args).await, 12);
    assert!(start.elapsed() >= std::time::Duration::from_millis(1100));
}

#[rstest]
// The slot at 2.285sec is still used because the previous one is before the deadline
#[case(&["-q", "1.75"], 5)]
#[case(&["-q", "1.75", "--latency-correction"], 4)]
// The slot at 2sec is exactly at the deadline
#[case(&["-q", "1"], 3)]
#[case(&["-q", "1", "--latency-correction"], 2)]
#[tokio::test]
async fn test_qps_wait_ongoing_requests(#[case] args: &[&str], #[case] expected: usize) {
    let mut args = args.to_vec();
    args.extend(["-z", "2s", "-w", "--worker-threads", "4"]);
    assert_eq!(test_request_count(&args).await, expected);
}

#[tokio::test]
async fn test_worker_threads_fast_mode() {
    // --no-tui fixed-count runs go through the fast-mode workers; pinning the
    // runtime thread count with --worker-threads must not drop any requests.
    assert_eq!(
        test_request_count(&["-n", "20", "--worker-threads", "2"]).await,
        20
    );
}

#[rstest]
#[case(false)]
#[case(true)]
#[tokio::test]
async fn test_result_collection_single_worker(#[case] latency_correction: bool) {
    let (listener, port) = bind_port().await;
    let app = Router::new().route("/", get(|| async { "ok" }));
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"));
    command.args([
        "--no-tui",
        "--output-format",
        "json",
        "--worker-threads",
        "1",
        "-n",
        "20",
        "-q",
        "100",
        "-c",
        "1",
    ]);
    if latency_correction {
        command.arg("--latency-correction");
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        command
            .arg(format!("http://127.0.0.1:{port}/"))
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("result collection blocked the runtime")
    .unwrap();
    server.abort();
    assert!(output.status.success(), "{:?}", output);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["statusCodeDistribution"]["200"], 20);
}

#[rstest]
#[case::http1(&[])]
#[case::http2(&["--http2"])]
#[tokio::test]
async fn test_qps_idle_connections_at_deadline(#[case] args: &[&str]) {
    let (listener, port) = bind_port().await;
    let app = Router::new().route("/", get(|| async { "ok" }));
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    // The slots are at 0, 0.8 and 1.6sec. No request is ongoing at the deadline.
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
        .args(["--no-tui", "--output-format", "json"])
        .args(["-z", "1200ms", "-q", "1.25", "-c", "10"])
        .args(args)
        .arg(format!("http://127.0.0.1:{port}/"))
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    server.abort();
    assert!(output.status.success(), "{:?}", output);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["statusCodeDistribution"]["200"], 2);
    // Waiting for the next slot is not an aborted request
    assert_eq!(report["errorDistribution"], serde_json::json!({}));
}

#[rstest]
#[tokio::test]
async fn test_qps_request_ongoing_at_deadline(
    #[values(false, true)] http2: bool,
    #[values(false, true)] latency_correction: bool,
    #[values(false, true)] wait: bool,
) {
    let (listener, port) = bind_port().await;
    let app = Router::new().route(
        "/",
        get(|| async {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            "ok"
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"));
    command.args(["--no-tui", "--output-format", "json"]);
    command.args(["-z", "1s", "-q", "1", "-c", "1"]);
    if http2 {
        command.arg("--http2");
    }
    if latency_correction {
        command.arg("--latency-correction");
    }
    if wait {
        command.arg("-w");
    }
    let output = command
        .arg(format!("http://127.0.0.1:{port}/"))
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    server.abort();
    assert!(output.status.success(), "{:?}", output);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let (status, error) = if wait {
        (serde_json::json!({"200": 1}), serde_json::json!({}))
    } else {
        (
            serde_json::json!({}),
            serde_json::json!({"aborted due to deadline": 1}),
        )
    };
    assert_eq!(report["statusCodeDistribution"], status);
    assert_eq!(report["errorDistribution"], error);
}

#[cfg(unix)]
#[rstest]
#[case::fixed_number(&["-n", "1000", "-q", "100"])]
#[case::until(&["-z", "1h", "-q", "100"])]
#[case::until_wait(&["-z", "1h", "-q", "100", "-w"])]
#[case::burst(&["-n", "1000", "--burst-delay", "10ms", "--burst-rate", "1"])]
#[tokio::test]
async fn test_result_collection_ctrl_c(#[case] args: &[&str]) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let count = Arc::new(AtomicUsize::new(0));
    let stalled = Arc::new(tokio::sync::Notify::new());
    let stalled_server = stalled.clone();
    let app = Router::new().route(
        "/",
        get(move || {
            let count = count.clone();
            let stalled = stalled_server.clone();
            async move {
                if count.fetch_add(1, Ordering::SeqCst) == 10 {
                    // With one connection, the previous ten responses have completed.
                    // Leave this request pending to check that Ctrl+C does not wait for it.
                    stalled.notify_one();
                    std::future::pending::<()>().await;
                }
                "ok"
            }
        }),
    );
    let (listener, port) = bind_port().await;
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
        .args([
            "--no-tui",
            "--output-format",
            "json",
            "--worker-threads",
            "1",
            "-c",
            "1",
        ])
        .args(args)
        .arg(format!("http://127.0.0.1:{port}/"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), stalled.notified())
        .await
        .expect("requests did not complete");
    // SAFETY: the child is still owned and has not been reaped.
    assert_eq!(
        unsafe { libc::kill(child.id().unwrap() as libc::pid_t, libc::SIGINT) },
        0
    );
    let output = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait_with_output())
        .await
        .expect("Ctrl+C did not stop oha")
        .unwrap();
    server.abort();
    assert!(output.status.success(), "{:?}", output);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["statusCodeDistribution"]["200"], 10);
}

#[cfg(unix)]
#[rstest]
#[case::fixed_number(&["-n", "10", "-q", "10"])]
#[case::until(&["-z", "1h", "-q", "10"])]
#[case::until_wait(&["-z", "1h", "-q", "10", "-w"])]
#[tokio::test]
async fn test_ctrl_c_during_http2_setup(#[case] args: &[&str]) {
    use tokio::io::AsyncReadExt;

    // A proxy that never replies to CONNECT
    let (listener, port) = bind_port().await;
    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
        .args(["--no-tui", "--output-format", "json", "--http2", "-c", "1"])
        .args(["-x", &format!("http://127.0.0.1:{port}")])
        .args(args)
        .arg("https://127.0.0.1/")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut buf = [0; 7];
    let _stream = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
        stream
    })
    .await
    .expect("oha did not connect to the proxy");
    assert_eq!(&buf, b"CONNECT");
    // The signal handler is installed after the workers are started
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    // SAFETY: the child is still owned and has not been reaped.
    assert_eq!(
        unsafe { libc::kill(child.id().unwrap() as libc::pid_t, libc::SIGINT) },
        0
    );
    let output = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait_with_output())
        .await
        .expect("Ctrl+C did not stop oha")
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
}

#[tokio::test]
async fn test_http_versions() {
    assert_eq!(get_req("/", &[]).await.version(), http::Version::HTTP_11);
    assert_eq!(
        get_req("/", &["--http2"]).await.version(),
        http::Version::HTTP_2
    );
    assert_eq!(
        get_req("/", &["--http-version", "2"]).await.version(),
        http::Version::HTTP_2
    );
    #[cfg(feature = "http3")]
    assert_eq!(
        get_req("/", &["--http-version", "3"]).await.version(),
        http::Version::HTTP_3
    );
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn test_http3_authority_excludes_userinfo() {
    let (tx, rx) = kanal::unbounded();
    let endpoint = common::bind_h3_server().unwrap();
    let port = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        common::h3_server(tx, endpoint).await.unwrap();
    });

    run([
        "--http-version",
        "3",
        "--insecure",
        "-n",
        "1",
        &format!("https://user:pass@127.0.0.1:{port}/path?q=value"),
    ])
    .await;

    let req = rx.try_recv().unwrap().unwrap();
    assert_eq!(
        req.uri().authority().unwrap().as_str(),
        format!("127.0.0.1:{port}")
    );
    assert_eq!(
        req.uri().path_and_query().unwrap().as_str(),
        "/path?q=value"
    );
}

#[cfg(feature = "http3")]
#[rstest]
#[case::debug(&["--debug"])]
#[case::fast(&["--no-tui"])]
#[case::rate_limited(&["--no-tui", "-q", "10"])]
#[tokio::test]
async fn test_http3_shutdown(#[case] args: &[&str]) {
    let (tx, rx) = kanal::unbounded();
    let endpoint = common::bind_h3_server().unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let mut server = tokio::task::JoinSet::new();
    server.spawn(async move {
        common::h3_server(tx, endpoint).await.unwrap();
    });

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
            .args([
                "--http-version",
                "3",
                "--insecure",
                "--output-format",
                "json",
                "--worker-threads",
                "1",
                "-n",
                "1",
                "-c",
                "1",
            ])
            .args(args)
            .arg(format!("https://127.0.0.1:{port}/"))
            .env("TOKIO_WORKER_THREADS", "2")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("oha did not shut down after its HTTP/3 response")
    .unwrap();
    assert!(
        output.status.success(),
        "oha exited with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        rx.try_recv().unwrap().unwrap().version(),
        http::Version::HTTP_3
    );
    if args.contains(&"--debug") {
        assert!(String::from_utf8_lossy(&output.stdout).contains("Hello world"));
    } else {
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["statusCodeDistribution"]["200"], 1, "{report}");
        assert_eq!(report["summary"]["totalData"], 11, "{report}");
    }
}

#[cfg(all(target_os = "linux", feature = "vsock"))]
#[tokio::test]
#[ignore = "requires vsock_loopback; run with cargo test --features vsock test_vsock -- --ignored"]
async fn test_vsock() {
    use tokio_vsock::{VsockAddr, VsockListener};

    let listener = VsockListener::bind(VsockAddr::new(libc::VMADDR_CID_ANY, libc::VMADDR_PORT_ANY))
        .expect("vsock listener requires Linux VSOCK support");
    let addr = format!(
        "{}:{}",
        libc::VMADDR_CID_LOCAL,
        listener.local_addr().unwrap().port()
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    // JoinSet aborts the listener and connection tasks when the test ends.
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            connections.spawn(async move {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |request: Request<Incoming>| {
                            tx.send((request.uri().clone(), request.headers().clone()))
                                .unwrap();
                            async {
                                Ok::<_, Infallible>(Response::new(http_body_util::Full::new(
                                    Bytes::from_static(b"Hello World"),
                                )))
                            }
                        }),
                    )
                    .await
                    .unwrap();
            });
        }
    });

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
            .args([
                "--no-tui",
                "--output-format",
                "json",
                "--vsock-addr",
                &addr,
                "-n",
                "10",
                "-c",
                "2",
                "-t",
                "2s",
                "http://vsock.invalid/hello?test=vsock",
            ])
            .env("TOKIO_WORKER_THREADS", "2")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("vsock test timed out")
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["summary"]["successRate"], 1.0, "{report}");
    assert_eq!(report["statusCodeDistribution"]["200"], 10, "{report}");
    assert_eq!(report["summary"]["totalData"], 110, "{report}");
    for _ in 0..10 {
        let (uri, headers) = rx.try_recv().unwrap();
        assert_eq!(uri, "/hello?test=vsock");
        assert_eq!(headers["host"], "vsock.invalid");
    }
    assert!(rx.try_recv().is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn test_unix_socket() {
    let (tx, rx) = kanal::unbounded();

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("socket");

    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        actix_web::HttpServer::new(move || {
            let tx = actix_web::web::Data::new(tx.clone());
            actix_web::App::new().service(actix_web::web::resource("/").to(move || {
                let tx = tx.clone();
                async move {
                    tx.send(()).unwrap();
                    "Hello World"
                }
            }))
        })
        .listen_uds(listener)
        .unwrap()
        .run()
        .await
        .unwrap();
    });

    run([
        OsStr::new("-n"),
        OsStr::new("1"),
        OsStr::new("--unix-socket"),
        path.as_os_str(),
        OsStr::new("http://unix-socket.invalid-tld/"),
    ])
    .await;

    rx.try_recv().unwrap().unwrap();
}

fn make_root_issuer() -> rcgen::Issuer<'static, rcgen::KeyPair> {
    let mut params = rcgen::CertificateParams::default();

    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        rcgen::DnValue::Utf8String("<HTTP-MITM-PROXY CA>".to_string()),
    );
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

    let signing_key = rcgen::KeyPair::generate().unwrap();

    rcgen::Issuer::new(params, signing_key)
}

async fn bind_proxy<S>(
    service: S,
    http2: bool,
    recorder: Option<kanal::Sender<String>>,
) -> (u16, impl Future<Output = ()>)
where
    S: HttpService<Incoming> + Clone + Send + 'static,
    S::Error: Into<Box<dyn StdError + Send + Sync>>,
    S::ResBody: Send + Sync + 'static,
    <S::ResBody as Body>::Data: Send,
    <S::ResBody as Body>::Error: Into<Box<dyn StdError + Send + Sync>>,
    S::Future: Send,
{
    let (tcp_listener, port) = bind_port().await;

    let issuer = make_root_issuer();
    let proxy = Arc::new(http_mitm_proxy::MitmProxy::new(Some(issuer), None));

    let serve = async move {
        let (stream, _) = tcp_listener.accept().await.unwrap();

        let proxy = proxy.clone();
        let service = service.clone();

        let outer = service_fn(move |req| {
            if req.method() == hyper::Method::CONNECT
                && let Some(recorder) = &recorder
            {
                recorder.send(req.uri().to_string()).unwrap();
            }

            assert_eq!(
                req.headers()
                    .get("proxy-authorization")
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "test"
            );

            MitmProxy::wrap_service(proxy.clone(), service.clone()).call(req)
        });

        tokio::spawn(async move {
            if http2 {
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), outer)
                    .await;
            } else {
                let _ = hyper::server::conn::http1::Builder::new()
                    .preserve_header_case(true)
                    .title_case_headers(true)
                    .serve_connection(TokioIo::new(stream), outer)
                    .with_upgrades()
                    .await;
            }
        });
    };

    (port, serve)
}

async fn test_proxy_with_setting(https: bool, http2: bool, proxy_http2: bool) {
    let (proxy_port, proxy_serve) = bind_proxy(
        service_fn(|_req| async {
            let res = Response::new("Hello World".to_string());
            Ok::<_, Infallible>(res)
        }),
        proxy_http2,
        None,
    )
    .await;

    tokio::spawn(proxy_serve);

    let mut args = Vec::new();

    let scheme = if https { "https" } else { "http" };
    args.extend(
        [
            "--no-tui",
            "-n",
            "1",
            "--output-format",
            "quiet",
            "--insecure",
            "-x",
        ]
        .into_iter()
        .map(|s| s.to_string()),
    );
    args.push(format!("http://127.0.0.1:{proxy_port}/"));
    args.extend(
        ["--proxy-header", "proxy-authorization: test"]
            .into_iter()
            .map(|s| s.to_string()),
    );
    args.push(format!("{scheme}://example.com/"));
    if http2 {
        args.push("--http2".to_string());
    }
    if proxy_http2 {
        args.push("--proxy-http2".to_string());
    }

    run_command(args).await;
}

#[tokio::test]
async fn test_proxy() {
    for https in [false, true] {
        for http2 in [false, true] {
            for proxy_http2 in [false, true] {
                test_proxy_with_setting(https, http2, proxy_http2).await;
            }
        }
    }
}

#[tokio::test]
async fn test_proxy_resolves_target_host() {
    for scheme in ["http", "https"] {
        let (tx, rx) = kanal::unbounded();
        let service = service_fn(move |req: Request<Incoming>| {
            let tx = tx.clone();
            async move {
                tx.send(req.headers()["host"].to_str().unwrap().to_string())
                    .unwrap();
                Ok::<_, Infallible>(Response::new("Hello World".to_string()))
            }
        });
        let (proxy_port, proxy_serve) = bind_proxy(service, false, None).await;
        tokio::spawn(proxy_serve);

        // .test never resolves in DNS (RFC 6761), so only the proxy can know this host
        run([
            "-n",
            "1",
            "--insecure",
            "-x",
            &format!("http://127.0.0.1:{proxy_port}"),
            "--proxy-header",
            "proxy-authorization: test",
            &format!("{scheme}://example.test/"),
        ])
        .await;

        assert_eq!(rx.try_recv().unwrap().unwrap(), "example.test");
    }
}

#[tokio::test]
async fn test_google() {
    let temp_path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
    run_command([
        OsStr::new("--no-tui"),
        OsStr::new("-n"),
        OsStr::new("1"),
        OsStr::new("https://www.google.com/"),
        OsStr::new("--output"),
        temp_path.as_os_str(),
    ])
    .await;

    let output = std::fs::read_to_string(&temp_path).unwrap();
    assert!(output.contains("[200] 1 responses\n"));
}

#[rstest]
#[case::plain(false, "GET")]
#[case::success_breakdown(true, "GET")]
#[case::head(false, "HEAD")]
#[tokio::test]
async fn test_json_schema(#[case] success_breakdown: bool, #[case] method: &str) {
    let app = Router::new().route("/", get(|| async move { "Hello World" }));

    let (listener, port) = bind_port().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    const SCHEMA: &str = include_str!("../schema.json");
    let schema_value: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::validator_for(&schema_value).unwrap();

    let temp_path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
    let url = format!("http://127.0.0.1:{port}/");
    let mut args = vec![
        OsStr::new("--no-tui"),
        OsStr::new("-n"),
        OsStr::new("10"),
        OsStr::new("-m"),
        OsStr::new(method),
        OsStr::new("--output-format"),
        OsStr::new("json"),
        OsStr::new(&url),
        OsStr::new("--output"),
        temp_path.as_os_str(),
    ];
    if success_breakdown {
        args.push(OsStr::new("--stats-success-breakdown"));
    }
    run_command(args).await;

    let output_json = std::fs::read_to_string(&temp_path).unwrap();
    let value: serde_json::Value = serde_json::from_str(&output_json).unwrap();
    assert_eq!(value["statusCodeDistribution"]["200"], 10);
    let no_body = method == "HEAD";
    assert_eq!(value["firstBytePercentiles"]["p50"].is_null(), no_body);
    assert_eq!(value["details"]["firstByte"]["average"].is_null(), no_body);
    if let Some(props) = schema_value.get("properties").and_then(|p| p.as_object()) {
        for key in value.as_object().unwrap().keys() {
            assert!(
                props.contains_key(key),
                "output key {key} is not declared in schema.json"
            );
        }
    }
    if validator.validate(&value).is_err() {
        for error in validator.iter_errors(&value) {
            eprintln!("{error}");
        }
        panic!("JSON schema validation failed\n{output_json}");
    }
}

#[tokio::test]
async fn test_text_output_first_byte() {
    let app = Router::new().route("/", get(|| async move { "Hello World" }));

    let (listener, port) = bind_port().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    let temp_path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
    run_command([
        OsStr::new("--no-tui"),
        OsStr::new("-n"),
        OsStr::new("5"),
        OsStr::new(&format!("http://127.0.0.1:{port}/")),
        OsStr::new("--output"),
        temp_path.as_os_str(),
    ])
    .await;

    let output = std::fs::read_to_string(&temp_path).unwrap();

    assert!(
        output.contains("  First byte:\t"),
        "missing first byte line in text output:\n{output}"
    );
}

#[tokio::test]
async fn test_csv_output() {
    let app = Router::new().route("/", get(|| async move { "Hello World" }));

    let (listener, port) = bind_port().await;
    tokio::spawn(async { axum::serve(listener, app).await });

    let temp_path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
    run_command([
        OsStr::new("--no-tui"),
        OsStr::new("-n"),
        OsStr::new("5"),
        OsStr::new("--output-format"),
        OsStr::new("csv"),
        OsStr::new(&format!("http://127.0.0.1:{port}/")),
        OsStr::new("--output"),
        temp_path.as_os_str(),
    ])
    .await;
    let output_csv = std::fs::read_to_string(&temp_path).unwrap();

    // Validate that we get CSV output in following format,
    // header and one row for each request:
    // request-start,DNS,DNS+dialup,Response-delay,request-duration,bytes,status
    // 0.002211678,0.000374078,0.001148565,0.002619327,0.002626127,11,200
    // ...

    let lines: Vec<&str> = output_csv.lines().collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(
        lines[0],
        "request-start,DNS,DNS+dialup,Response-delay,request-duration,bytes,status"
    );
    let mut latest_start = 0f64;
    for line in lines.iter().skip(1) {
        let parts: Vec<&str> = line.split(",").collect();
        assert_eq!(parts.len(), 7);
        // validate that the requests are in ascending time order
        let current_start = f64::from_str(parts[0]).unwrap();
        assert!(current_start >= latest_start);
        latest_start = current_start;
        assert!(f64::from_str(parts[1]).unwrap() >= 0f64);
        assert!(f64::from_str(parts[2]).unwrap() >= 0f64);
        assert!(f64::from_str(parts[3]).unwrap() > 0f64);
        assert!(f64::from_str(parts[4]).unwrap() > 0f64);
        assert_eq!(usize::from_str(parts[5]).unwrap(), 11);
        assert_eq!(u16::from_str(parts[6]).unwrap(), 200);
    }
}

fn setup_mtls_server(
    dir: std::path::PathBuf,
) -> (u16, impl Future<Output = Result<(), std::io::Error>>) {
    let addr = ("localhost", 0).to_socket_addrs().unwrap().next().unwrap();
    let listener = std::net::TcpListener::bind(addr).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    // build our application with a route
    let app = Router::new()
        // `GET /` goes to `root`
        .route("/", get(|| async { "Hello, World" }));

    let make_cert = || {
        // Workaround for mac & native-tls
        // https://github.com/sfackler/rust-native-tls/issues/225
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();

        let cert = params.self_signed(&key_pair).unwrap();
        (cert, key_pair)
    };

    let server_cert = make_cert();
    let client_cert = make_cert();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(client_cert.0.der().clone()).unwrap();
    let _ = rustls::crypto::CryptoProvider::install_default(
        rustls::crypto::aws_lc_rs::default_provider(),
    );
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();

    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.0.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                server_cert.1.serialize_der(),
            )),
        )
        .unwrap();

    let config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(config));

    File::create(dir.join("server.crt"))
        .unwrap()
        .write_all(server_cert.0.pem().as_bytes())
        .unwrap();

    File::create(dir.join("client.crt"))
        .unwrap()
        .write_all(client_cert.0.pem().as_bytes())
        .unwrap();

    File::create(dir.join("client.key"))
        .unwrap()
        .write_all(client_cert.1.serialize_pem().as_bytes())
        .unwrap();

    (
        port,
        axum_server::from_tcp_rustls(listener, config)
            .unwrap()
            .serve(app.into_make_service()),
    )
}

#[tokio::test]
async fn test_mtls() {
    let dir = tempfile::tempdir().unwrap();
    let (port, server) = setup_mtls_server(dir.path().to_path_buf());

    tokio::spawn(server);

    run([
        OsStr::new("-n"),
        OsStr::new("1"),
        OsStr::new("--cacert"),
        dir.path().join("server.crt").as_os_str(),
        OsStr::new("--cert"),
        dir.path().join("client.crt").as_os_str(),
        OsStr::new("--key"),
        dir.path().join("client.key").as_os_str(),
        OsStr::new(&format!("https://localhost:{port}/")),
    ])
    .await;
}

#[tokio::test]
async fn test_urls_from_file_empty() {
    let tmp = tempfile::NamedTempFile::new().unwrap();

    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
        .args([
            OsStr::new("--no-tui"),
            OsStr::new("--urls-from-file"),
            tmp.path().as_os_str(),
        ])
        .output()
        .await
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("No valid URLs found"), "{stderr}");
}

#[tokio::test]
async fn test_urls_from_file_invalid_utf8() {
    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    tmp.write_all(b"http://a/\n\xff\nhttp://b/\n").unwrap();

    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
        .args([
            OsStr::new("--no-tui"),
            OsStr::new("--urls-from-file"),
            tmp.path().as_os_str(),
            OsStr::new("--dump-urls"),
            OsStr::new("2"),
        ])
        .output()
        .await
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
}

#[tokio::test]
async fn test_body_path_lines() {
    let body = "0\n1\n2";
    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    tmp.write_all(body.as_bytes()).unwrap();

    let tmp_path = tmp.path().to_str().unwrap();

    let mut counts = [0; 3];
    for _ in 0..32 {
        let req = get_req("/", ["-Z", tmp_path, "-m", "POST"].as_slice()).await;

        let req_body = req.into_body();
        let line = std::str::from_utf8(&req_body).unwrap();
        counts[line.parse::<usize>().unwrap()] += 1;
    }

    // test failure rate should be very low
    assert!(counts.iter().all(|&c| c > 0));
}

#[tokio::test]
async fn test_body_path_lines_not_utf8() {
    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    tmp.write_all(b"caf\xe9\r\n").unwrap();

    let tmp_path = tmp.path().to_str().unwrap();

    let req = get_req("/", ["-Z", tmp_path, "-m", "POST"].as_slice()).await;

    assert_eq!(req.into_body().as_ref(), b"caf\xe9");
}
