use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::Command,
    thread,
    time::Duration,
};

#[rstest::rstest]
#[case::content_length("Content-Length: 10\r\n\r\nok")]
#[case::chunked("Transfer-Encoding: chunked\r\n\r\na\r\nok")]
fn debug_reports_incomplete_body(#[case] response: &'static str) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        for line in BufReader::new(&stream).lines() {
            if line.unwrap().is_empty() {
                break;
            }
        }
        // Close the connection after only two of the ten promised bytes.
        write!(stream, "HTTP/1.1 200 OK\r\n{response}").unwrap();
    });

    let output = Command::new(env!("CARGO_BIN_EXE_oha"))
        .args(["--debug", "--worker-threads", "1", "-t", "5s"])
        .arg(format!("http://{address}/"))
        .output()
        .unwrap();
    server.join().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("Error: error reading a body from connection"),
        "{stderr}"
    );
}
