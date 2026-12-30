use std::{
    io::{Read, Write},
    net::TcpListener,
    process::Command,
    thread,
    time::Duration,
};

#[rstest::rstest]
#[case::headers(Some("100ms"), false, false)]
#[case::body(Some("100ms"), true, false)]
#[case::long_timeout(Some("2s"), false, true)]
#[case::no_timeout(None, false, true)]
fn debug_respects_request_timeout(
    #[case] timeout: Option<&str>,
    #[case] delay_body: bool,
    #[case] succeeds: bool,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        let headers = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";
        if delay_body {
            stream.write_all(headers).unwrap();
        }
        thread::sleep(Duration::from_millis(500));
        if !delay_body {
            let _ = stream.write_all(headers);
        }
        let _ = stream.write_all(b"ok");
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_oha"));
    command.args(["--debug", "--worker-threads", "1"]);
    if let Some(timeout) = timeout {
        command.args(["-t", timeout]);
    }
    let output = command.arg(format!("http://{address}/")).output().unwrap();
    server.join().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("exit: {}\nstderr: {stderr}", output.status.code().unwrap());
    assert_eq!(output.status.success(), succeeds);
    if succeeds {
        assert!(String::from_utf8_lossy(&output.stdout).contains("status: 200"));
    } else {
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr.contains("Error: timeout"), "{stderr}");
    }
}

#[rstest::rstest]
#[case::short("100ms", false)]
#[case::long("2s", true)]
#[tokio::test]
async fn debug_http2_respects_request_timeout(#[case] timeout: &str, #[case] succeeds: bool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = axum::Router::new().route(
        "/",
        axum::routing::get(|| async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            "ok"
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_oha"))
        .args(["--debug", "--http2", "--worker-threads", "1", "-t", timeout])
        .arg(format!("http://{address}/"))
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    server.abort();
    let _ = server.await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("exit: {}\nstderr: {stderr}", output.status.code().unwrap());
    assert_eq!(output.status.success(), succeeds);
    if !succeeds {
        assert!(stderr.contains("Error: timeout"), "{stderr}");
    }
}
