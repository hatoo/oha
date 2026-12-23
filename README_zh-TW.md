> **語言**：本文件為繁體中文（台灣）翻譯，[點此查看英文原版 README.md](README.md)。

# oha (おはよう)

[![GitHub Actions](https://github.com/hatoo/oha/workflows/CI/badge.svg)](https://github.com/hatoo/oha/actions?query=workflow%3ACI)
[![Crates.io](https://img.shields.io/crates/v/oha.svg)](https://crates.io/crates/oha)
[![Arch Linux](https://img.shields.io/archlinux/v/extra/x86_64/oha)](https://archlinux.org/packages/extra/x86_64/oha/)
[![Homebrew](https://img.shields.io/homebrew/v/oha)](https://formulae.brew.sh/formula/oha)

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/hatoo)

oha 是一個小巧的程式，用來對 Web 應用程式施加負載，並以即時的終端機介面（TUI）顯示結果，靈感來自 [rakyll/hey](https://github.com/rakyll/hey)。

本程式以 Rust 撰寫，底層採用 [tokio](https://github.com/tokio-rs/tokio)，精美的 TUI 則由 [ratatui](https://github.com/ratatui-org/ratatui) 打造。

![demo](demo.gif)

# 安裝

本程式使用穩定版（stable）Rust 建置；透過 cargo 安裝時，需要先準備好 `make` 與 `cmake`。

    cargo install oha

你也可以選擇改用 [native-tls](https://github.com/sfackler/rust-native-tls) 來建置 oha，取代 [rustls](https://github.com/rustls/rustls)。

    cargo install --no-default-features --features native-tls oha

啟用 `vsock` 功能即可支援 VSOCK。

    cargo install --features vsock oha

啟用 `http3` 功能即可使用實驗性的 HTTP3 支援。此功能採用 由 Hyper 開發者打造的 [H3](https://github.com/hyperium/h3) 函式庫。
只要 H3 仍處於實驗階段，這項功能就會維持實驗性質。目前 TLS 部分必須使用 `rustls`。

## 下載預先建置的執行檔

各版本預先建置的執行檔可從 [Release 頁面](https://github.com/hatoo/oha/releases) 下載；每個 commit 的執行檔則可從 [Publish workflow](https://github.com/hatoo/oha/actions/workflows/release.yml) 與 [Publish PGO workflow](https://github.com/hatoo/oha/actions/workflows/release-pgo.yml) 下載。

## Arch Linux

    pacman -S oha

## macOS（Homebrew）

    brew install oha

## Windows（winget）

    winget install hatoo.oha

## Debian（[Azlux 的套件庫](http://packages.azlux.fr/)）

    echo "deb [signed-by=/usr/share/keyrings/azlux-archive-keyring.gpg] http://packages.azlux.fr/debian/ stable main" | sudo tee /etc/apt/sources.list.d/azlux.list
    sudo wget -O /usr/share/keyrings/azlux-archive-keyring.gpg https://azlux.fr/repo.gpg
    apt update
    apt install oha

## X-CMD（Linux、macOS、Windows WSL/GitBash）

可以透過 [x-cmd](https://www.x-cmd.com) 安裝。

```sh
x env use oha
```

## 容器化

### 官方 Docker 映像檔

[ghcr.io/hatoo/oha](https://github.com/hatoo/oha/pkgs/container/oha)

### 在本機建置映像檔

你也可以自行建置包含 oha 的容器映像檔：

```sh
docker build -t hatoo/oha:latest .
```

接著就能直接透過容器使用 oha：

```sh
docker run --rm -it --network=host hatoo/oha:latest https://example.com:3000
```

## 剖析導引最佳化（Profile-Guided Optimization，PGO）

可以使用以下指令，以 PGO 建置 `oha`：

```sh
bun run pgo.js
```

建置完成的執行檔會位於 `target/[target-triple]/pgo/oha`。

**注意**：要執行上述指令，必須先安裝 `cargo-pgo` 這個 cargo 套件。

可以透過 `cargo install cargo-pgo` 安裝。

# 支援平台

- Linux：已在 Ubuntu 18.04 gnome-terminal 上測試
- Windows 10：已在 Windows Powershell 上測試
- MacOS：已在 iTerm2 上測試

# 使用方式

`-q` 選項的行為與 [rakyll/hey](https://github.com/rakyll/hey) 不同：它設定的是整體的每秒查詢數（QPS），而不是每個 worker 各自的每秒查詢數。

```sh
Ohayou(おはよう), HTTP load generator, inspired by rakyll/hey with tui animation.

Usage: oha [OPTIONS] <URL>

Arguments:
  <URL>  Target URL or file with multiple URLs.

Options:
  -n <N_REQUESTS>
          Number of requests to run. Accepts plain numbers or suffixes: k = 1,000, m = 1,000,000 (e.g. 10k, 1m). [default: 200]
  -c <N_CONNECTIONS>
          Number of connections to run concurrently. You may should increase limit to number of open files for larger `-c`. [default: 50]
  -p <N_HTTP2_PARALLEL>
          Number of parallel requests to send on HTTP/2. `oha` will run c * p concurrent workers in total. [default: 1]
  -z <DURATION>
          Duration of application to send requests.
          On HTTP/1, When the duration is reached, ongoing requests are aborted and counted as "aborted due to deadline"
          You can change this behavior with `-w` option.
          Currently, on HTTP/2, When the duration is reached, ongoing requests are waited. `-w` option is ignored.
          Examples: -z 10s -z 3m.
  -w, --wait-ongoing-requests-after-deadline
          When the duration is reached, ongoing requests are waited
  -q <QUERY_PER_SECOND>
          Rate limit for all, in queries per second (QPS)
      --burst-delay <BURST_DURATION>
          Introduce delay between a predefined number of requests.
          Note: If qps is specified, burst will be ignored
      --burst-rate <BURST_REQUESTS>
          Rates of requests for burst. Default is 1
          Note: If qps is specified, burst will be ignored
      --rand-regex-url
          Generate URL by rand_regex crate but dot is disabled for each query e.g. http://127.0.0.1/[a-z][a-z][0-9]. Currently dynamic scheme, host and port with keep-alive do not work well. See https://docs.rs/rand_regex/latest/rand_regex/struct.Regex.html for details of syntax.
      --urls-from-file
          Read the URLs to query from a file
      --max-repeat <MAX_REPEAT>
          A parameter for the '--rand-regex-url'. The max_repeat parameter gives the maximum extra repeat counts the x*, x+ and x{n,} operators will become. [default: 4]
      --dump-urls <DUMP_URLS>
          Dump target Urls <DUMP_URLS> times to debug --rand-regex-url
      --latency-correction
          Correct latency to avoid coordinated omission problem. It's ignored if neither -q nor --burst-delay is set.
      --no-tui
          No realtime tui
      --fps <FPS>
          Frame per second for tui. [default: 16]
  -m, --method <METHOD>
          HTTP method [default: GET]
  -H <HEADERS>
          Custom HTTP header. Examples: -H "foo: bar"
      --proxy-header <PROXY_HEADERS>
          Custom Proxy HTTP header. Examples: --proxy-header "foo: bar"
  -t <TIMEOUT>
          Timeout for each request. Default to infinite.
      --connect-timeout <CONNECT_TIMEOUT>
          Timeout for establishing a new connection. Default to 5s. [default: 5s]
  -A <ACCEPT_HEADER>
          HTTP Accept Header.
  -d <BODY_STRING>
          HTTP request body.
  -D <BODY_PATH>
          HTTP request body from file.
  -Z <BODY_PATH_LINES>
          HTTP request body from file line by line.
  -F, --form <FORM>
          Specify HTTP multipart POST data (curl compatible). Examples: -F 'name=value' -F 'file=@path/to/file'
  -T <CONTENT_TYPE>
          Content-Type.
  -a <BASIC_AUTH>
          Basic authentication (username:password), or AWS credentials (access_key:secret_key)
      --aws-session <AWS_SESSION>
          AWS session token
      --aws-sigv4 <AWS_SIGV4>
          AWS SigV4 signing params (format: aws:amz:region:service)
  -x <PROXY>
          HTTP proxy
      --proxy-http-version <PROXY_HTTP_VERSION>
          HTTP version to connect to proxy. Available values 0.9, 1.0, 1.1, 2.
      --proxy-http2
          Use HTTP/2 to connect to proxy. Shorthand for --proxy-http-version=2
      --http-version <HTTP_VERSION>
          HTTP version. Available values 0.9, 1.0, 1.1, 2, 3
      --http2
          Use HTTP/2. Shorthand for --http-version=2
      --host <HOST>
          HTTP Host header
      --disable-compression
          Disable compression.
  -r, --redirect <REDIRECT>
          Limit for number of Redirect. Set 0 for no redirection. Redirection isn't supported for HTTP/2. [default: 0]
      --disable-keepalive
          Disable keep-alive, prevents re-use of TCP connections between different HTTP requests. This isn't supported for HTTP/2.
      --no-pre-lookup
          *Not* perform a DNS lookup at beginning to cache it
      --ipv6
          Lookup only ipv6.
      --ipv4
          Lookup only ipv4.
      --cacert <CACERT>
          (TLS) Use the specified certificate file to verify the peer. Native certificate store is used even if this argument is specified.
      --cert <CERT>
          (TLS) Use the specified client certificate file. --key must be also specified
      --key <KEY>
          (TLS) Use the specified client key file. --cert must be also specified
      --insecure
          Accept invalid certs.
      --connect-to <CONNECT_TO>
          Override DNS resolution and default port numbers with strings like 'example.org:443:localhost:8443'
          Note: if used several times for the same host:port:target_host:target_port, a random choice is made
      --no-color
          Disable the color scheme. [env: NO_COLOR=]
      --unix-socket <UNIX_SOCKET>
          Connect to a unix socket instead of the domain in the URL. Only for non-HTTPS URLs.
      --stats-success-breakdown
          Include a response status code successful or not successful breakdown for the time histogram and distribution statistics
      --db-url <DB_URL>
          Write succeeded requests to sqlite database url E.G test.db
      --debug
          Perform a single request and dump the request and response
  -o, --output <OUTPUT>
          Output file to write the results to. If not specified, results are written to stdout.
      --output-format <OUTPUT_FORMAT>
          Output format [default: text] [possible values: text, json, csv, quiet]
  -u, --time-unit <TIME_UNIT>
          Time unit to be used. If not specified, the time unit is determined automatically. This option affects only text format. [possible values: ns, us, ms, s, m, h]
      --worker-threads <WORKER_THREADS>
          Number of native OS threads used by the async runtime (tokio).
          Takes precedence over the TOKIO_WORKER_THREADS environment variable. When neither is set, the number of physical CPU cores is used.
  -h, --help
          Print help
  -V, --version
          Print version
```

# 效能

當設定了 `--no-tui` 選項，且 `-q` 與 `--burst-delay` 都沒有設定時，`oha` 會改用速度更快的實作，因為這樣可以省去即時蒐集資料的額外負擔。

# 輸出

`oha` 預設會輸出結果的文字摘要。

設定 `--output-format json` 選項時，`oha` 會輸出 JSON 格式的摘要。
JSON 輸出的結構定義請見 [schema.json](./schema.json)。

使用 `--output-format csv` 時，每個請求的結果會各自輸出成一行以逗號分隔的值。

# 使用技巧

## 在更貼近真實的情境下進行壓力測試

`oha` 的預設選項沿用自 [rakyll/hey](https://github.com/rakyll/hey)，但若要在更貼近真實的情境下進行壓力測試，可能需要調整選項。

建議使用以下選項執行 `oha`：

```sh
oha <-z or -n> -c <number of concurrent connections> -q <query per seconds> --latency-correction --disable-keepalive <target-address>
```

- --disable-keepalive

    實際上，使用者並不會透過 [Keep-Alive](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Keep-Alive) 反覆查詢同一個 URL，因此你可能會想在不使用 `Keep-Alive` 的情況下執行。
- --latency-correction

    使用 `--latency-correction` 可以避免 `Coordinated Omission Problem`（協同遺漏問題）。

    設定 `-q`（或 `--burst-delay`）時，`oha` 會以固定速率排定請求，但只有在 `-c` 條連線中有空閒的連線時，請求才能送出。如果伺服器回應很慢，已排定的請求就必須等待連線。
    預設情況下，延遲是從請求實際送出的時間開始計算，因此這段等待時間不會被算進去，結果看起來會比以該速率發送請求的用戶端實際感受到的還要好。
    使用 `--latency-correction` 時，延遲會從請求被排定的時間開始計算，因此會包含這段等待時間。
    除非設定了 `-q` 或 `--burst-delay`，否則此選項不會有任何作用。

## 突發請求（burst）功能

可以搭配使用 `--burst-delay` 與 `--burst-rate` 選項，在每一批固定數量的請求之間加入延遲。

```sh
oha -n 10 --burst-delay 2s --burst-rate 4
```

以這個例子來說，每 2 秒會處理 4 個請求，6 秒後總共會處理完 10 個請求。
*注意：如果沒有設定 `--burst-rate` 選項，數量預設為 1*

## 動態 URL 功能

可以使用 `--rand-regex-url` 選項，為每個連線產生隨機的 URL。

```sh
oha --rand-regex-url http://127.0.0.1/[a-z][a-z][0-9]
```

每個 URL 都由 [rand_regex](https://github.com/kennytm/rand_regex) crate 產生，但正規表示式中的點（`.`）已停用：它對這個用途沒有幫助，而且如果 URL 裡的點被解讀成正規表示式的點，會非常不方便。

你也可以選擇設定 `--max-repeat` 選項，限制每個正規表示式的最大重複次數。例如 http://127.0.0.1/[a-z]* 搭配 `--max-repeat 4`，會產生類似 http://127.0.0.1/[a-z]{0,4} 的 URL。

目前在啟用 keep-alive 時，動態的 scheme、主機與連接埠還無法正常運作。

## 從檔案讀取 URL 功能

可以使用 `--urls-from-file` 從檔案讀取目標 URL。檔案中的每一行都必須包含一個有效的 URL，如下例所示。

```
http://domain.tld/foo/bar
http://domain.tld/assets/vendors-node_modules_highlight_js_lib_index_js-node_modules_tanstack_react-query_build_modern-3fdf40-591fb51c8a6e.js
http://domain.tld/images/test.png
http://domain.tld/foo/bar?q=test
http://domain.tld/foo
```

舉例來說，這種檔案可以從存取紀錄（access log）產生，讓負載在伺服器的各個頁面之間分布得更接近真實情況。

使用這種方式指定 URL 時，每個請求都會送往檔案中隨機挑選的一個 URL。

# 貢獻

歡迎一起來幫忙！

以下是一些需要改進的地方：

- 撰寫測試
- 改善 TUI 設計
  - 顯示更多資訊？
- 提升速度
  - 我對 tokio 還不太熟悉，我認為查詢排程的部分還有最佳化的空間。
