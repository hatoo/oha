use hyper::http::header::{HeaderName, HeaderValue};
use std::str::FromStr;

pub fn parse_header(s: &str) -> Result<(HeaderName, HeaderValue), anyhow::Error> {
    let header = s.splitn(2, ':').collect::<Vec<_>>();
    anyhow::ensure!(header.len() == 2, anyhow::anyhow!("Parse header"));
    let name = HeaderName::from_str(header[0])?;
    let value = HeaderValue::from_str(header[1].trim_start_matches(' '))?;
    Ok::<(HeaderName, HeaderValue), anyhow::Error>((name, value))
}

pub fn parse_n_requests(s: &str) -> Result<usize, String> {
    let s = s.trim().to_lowercase();
    let suffix = s
        .strip_suffix('k')
        .map(|num| (num, 1000.0))
        .or_else(|| s.strip_suffix('m').map(|num| (num, 1_000_000.0)));
    let n = if let Some((num, multiplier)) = suffix {
        let scaled = num.parse::<f64>().map_err(|e| e.to_string())? * multiplier;
        if !scaled.is_finite() || scaled >= 2_f64.powi(usize::BITS as i32) {
            return Err("request count is out of range".to_string());
        }
        scaled as usize
    } else {
        s.parse::<usize>().map_err(|e| e.to_string())?
    };

    if n == 0 {
        Err("must be greater than 0".to_string())
    } else {
        Ok(n)
    }
}

pub fn parse_duration(s: &str) -> Result<humantime::Duration, String> {
    let duration = s
        .parse::<humantime::Duration>()
        .map_err(|e| e.to_string())?;
    if duration.is_zero() {
        Err("must be greater than 0".to_string())
    } else {
        Ok(duration)
    }
}

pub fn parse_qps(s: &str) -> Result<f64, String> {
    let qps = s.parse::<f64>().map_err(|e| e.to_string())?;
    if qps.is_finite() && qps >= 0.0 {
        Ok(qps)
    } else {
        Err("must be 0 or greater".to_string())
    }
}

pub fn parse_no_color(s: &str) -> Result<bool, String> {
    Ok(!s.is_empty())
}

/// An entry specified by `connect-to` to override DNS resolution and default
/// port numbers. For example, `example.org:80:localhost:5000` will connect to
/// `localhost:5000` whenever `http://example.org` is requested.
#[derive(Clone, Debug)]
pub struct ConnectToEntry {
    pub requested_host: String,
    pub requested_port: u16,
    pub target_host: String,
    pub target_port: u16,
}

impl FromStr for ConnectToEntry {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let expected_syntax: &str = "syntax for --connect-to is host:port:target_host:target_port";

        let (s, target_port) = s.rsplit_once(':').ok_or(expected_syntax)?;
        let (s, target_host) = if s.ends_with(']') {
            // ipv6
            let i = s.rfind(":[").ok_or(expected_syntax)?;
            (&s[..i], &s[i + 1..])
        } else {
            s.rsplit_once(':').ok_or(expected_syntax)?
        };
        let (requested_host, requested_port) = s.rsplit_once(':').ok_or(expected_syntax)?;

        Ok(ConnectToEntry {
            requested_host: requested_host.into(),
            requested_port: requested_port.parse().map_err(|err| {
                format!("requested port must be an u16, but got {requested_port}: {err}")
            })?,
            target_host: target_host.into(),
            target_port: target_port.parse().map_err(|err| {
                format!("target port must be an u16, but got {target_port}: {err}")
            })?,
        })
    }
}

#[cfg(feature = "vsock")]
pub fn parse_vsock_addr(s: &str) -> Result<tokio_vsock::VsockAddr, String> {
    let (cid, port) = s
        .split_once(':')
        .ok_or("syntax for --vsock-addr is cid:port")?;
    Ok(tokio_vsock::VsockAddr::new(
        cid.parse()
            .map_err(|err| format!("cid must be a u32, but got {cid}: {err}"))?,
        port.parse()
            .map_err(|err| format!("port must be a u32, but got {port}: {err}"))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_no_color;

    #[test]
    fn test_parse_n_requests_suffixes() {
        for count in ["infk", "1e100m", "NaNk", "0k", "-1m"] {
            assert!(super::parse_n_requests(count).is_err(), "{count}");
        }
        for (count, expected) in [("1.5k", 1500), ("2m", 2_000_000), (" 3K ", 3000)] {
            assert_eq!(super::parse_n_requests(count).unwrap(), expected);
        }
        assert_eq!(
            super::parse_n_requests(&usize::MAX.to_string()).unwrap(),
            usize::MAX
        );
    }

    #[test]
    fn test_parse_no_color() {
        assert!(!parse_no_color("").unwrap());
        assert!(parse_no_color("1").unwrap());
        assert!(parse_no_color("true").unwrap());
        assert!(parse_no_color("false").unwrap());
    }
}
