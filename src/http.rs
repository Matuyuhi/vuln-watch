use std::time::Duration;

use anyhow::{bail, Context, Result};
use reqwest::blocking::{Client, RequestBuilder};
use reqwest::header::{HeaderName, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, LINK};

use crate::db::Db;

mod body_limit;

pub use body_limit::BodyLimit;

pub const USER_AGENT: &str = concat!(
    "vuln-watch/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/Matuyuhi/vuln-watch)"
);

pub struct Http {
    client: Client,
    /// Same settings, but never follows redirects. Used for Discord: a redirected POST becomes
    /// a GET without body, which Discord's webhook endpoint answers with 200, so a message
    /// would count as sent without ever arriving.
    no_redirect: Client,
}

pub struct Resp {
    pub status: u16,
    pub body: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// RFC 8288 Link header (pagination).
    pub link: Option<String>,
    /// `X-RateLimit-Remaining` (GitHub API).
    pub rate_remaining: Option<u32>,
}

/// A response with a status other than 2xx / 304. Callers can tell e.g. a 404 apart with
/// `err.downcast_ref::<StatusError>()`.
#[derive(Debug)]
pub struct StatusError {
    pub url: String,
    pub status: u16,
    pub body: String,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "GET {} returned HTTP {}: {}",
            self.url, self.status, self.body
        )
    }
}

impl std::error::Error for StatusError {}

impl Resp {
    pub fn not_modified(&self) -> bool {
        self.status == 304
    }
}

/// Conditional-request validators remembered per URL.
#[derive(Debug, Default, Clone)]
pub struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

impl Validators {
    fn etag_key(url: &str) -> String {
        format!("etag:{url}")
    }
    fn lm_key(url: &str) -> String {
        format!("lastmod:{url}")
    }

    pub fn load(db: &Db, url: &str) -> Result<Self> {
        Ok(Self {
            etag: db.get_kv(&Self::etag_key(url))?,
            last_modified: db.get_kv(&Self::lm_key(url))?,
        })
    }

    /// Key/value pairs to persist once the response has been fully processed.
    pub fn commit_pairs(url: &str, resp: &Resp) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(e) = &resp.etag {
            out.push((Self::etag_key(url), e.clone()));
        }
        if let Some(l) = &resp.last_modified {
            out.push((Self::lm_key(url), l.clone()));
        }
        out
    }
}

impl Http {
    pub fn new(timeout_secs: u64) -> Result<Self> {
        let builder = || {
            Client::builder()
                .user_agent(USER_AGENT)
                .timeout(Duration::from_secs(timeout_secs))
                .connect_timeout(Duration::from_secs(10))
                .gzip(true)
        };
        let client = builder().build().context("failed to build HTTP client")?;
        let no_redirect = builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build HTTP client")?;
        Ok(Self {
            client,
            no_redirect,
        })
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Client that returns 3xx responses as they are instead of following them.
    pub fn no_redirect_client(&self) -> &Client {
        &self.no_redirect
    }

    /// GET a URL that is itself a secret (heartbeat check-in URLs embed a token): errors never
    /// carry the URL, so they are safe to log.
    pub fn ping(&self, url: &str) -> Result<()> {
        let resp = self
            .client
            .get(url)
            .send()
            .map_err(|e| e.without_url())
            .context("heartbeat request failed")?;
        let status = resp.status();
        if !status.is_success() {
            bail!("heartbeat endpoint returned HTTP {}", status.as_u16());
        }
        Ok(())
    }

    /// GET with optional extra headers and conditional validators.
    /// Returns an error for anything except 2xx and 304, and for a body over `limit`.
    pub fn get(
        &self,
        url: &str,
        headers: &[(&str, String)],
        validators: Option<&Validators>,
        limit: BodyLimit,
    ) -> Result<Resp> {
        let mut req: RequestBuilder = self.client.get(url);
        for (k, v) in headers {
            req = req.header(*k, v.as_str());
        }
        if let Some(v) = validators {
            if let Some(e) = &v.etag {
                req = req.header(IF_NONE_MATCH, e.as_str());
            }
            if let Some(l) = &v.last_modified {
                req = req.header(IF_MODIFIED_SINCE, l.as_str());
            }
        }
        let resp = req.send().with_context(|| format!("GET {url}"))?;
        let status = resp.status().as_u16();
        let header = |name: reqwest::header::HeaderName| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let etag = header(ETAG);
        let last_modified = header(LAST_MODIFIED);
        let link = header(LINK);
        let rate_remaining = header(HeaderName::from_static("x-ratelimit-remaining"))
            .and_then(|v| v.trim().parse().ok());
        if status == 304 {
            return Ok(Resp {
                status,
                body: String::new(),
                etag,
                last_modified,
                link,
                rate_remaining,
            });
        }
        let body = read_capped(resp, limit).with_context(|| format!("reading body of {url}"))?;
        if !(200..300).contains(&status) {
            return Err(StatusError {
                url: url.to_string(),
                status,
                body: crate::text::truncate(&body, 300),
            }
            .into());
        }
        Ok(Resp {
            status,
            body,
            etag,
            last_modified,
            link,
            rate_remaining,
        })
    }
}

/// Read a body as text, failing instead of buffering more than `limit`.
fn read_capped(resp: reqwest::blocking::Response, limit: BodyLimit) -> Result<String> {
    let limit = limit.bytes();
    if resp.content_length().is_some_and(|n| n > limit) {
        bail!("response body larger than {limit} bytes");
    }
    read_text_capped(resp, limit)
}

/// Bounded read applied to the decoded stream, so it also covers chunked and gzip responses.
/// Invalid UTF-8 is rejected rather than lossily expanded (which could triple memory use).
fn read_text_capped(reader: impl std::io::Read, limit: u64) -> Result<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    reader.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        bail!("response body larger than {limit} bytes");
    }
    String::from_utf8(buf).map_err(|_| anyhow::anyhow!("response body is not valid UTF-8"))
}

/// Extract the `rel="next"` URL from a Link header.
pub fn next_link(link: &str) -> Option<String> {
    link.split(',').find_map(|part| {
        let mut pieces = part.split(';');
        let url = pieces.next()?.trim();
        let is_next = pieces.any(|p| {
            let p = p.trim();
            p == "rel=\"next\"" || p == "rel=next"
        });
        (is_next && url.starts_with('<') && url.ends_with('>'))
            .then(|| url[1..url.len() - 1].to_string())
    })
}

/// Minimal HTTP/1.1 server on 127.0.0.1 for tests: one response per connection.
#[cfg(test)]
pub mod test_server {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    type Reply = (u16, Vec<(&'static str, String)>, String);

    pub struct Server {
        pub base: String,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl Server {
        /// `METHOD path?query` of each request received so far.
        pub fn requests(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    /// `respond` gets the request path (without query) and returns status, headers and body.
    pub fn start(respond: impl Fn(&str) -> Reply + Send + 'static) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = Arc::clone(&log);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let target = parts.next().unwrap_or("").to_string();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0; len];
                let _ = reader.read_exact(&mut body);
                log2.lock().unwrap().push(format!("{method} {target}"));
                let path = target.split('?').next().unwrap_or("");
                let (status, headers, body) = respond(path);
                let mut out = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                out.push_str(&body);
                let _ = stream.write_all(out.as_bytes());
            }
        });
        Server { base, log }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod body_limits;

    #[test]
    fn get_still_follows_redirects() {
        let srv = test_server::start(|path| match path {
            "/new" => (200, vec![], "moved here".into()),
            _ => (301, vec![("Location", "/new".into())], String::new()),
        });
        let http = Http::new(5).unwrap();
        let resp = http
            .get(&format!("{}/old", srv.base), &[], None, BodyLimit::DOCUMENT)
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "moved here");
        assert_eq!(srv.requests(), ["GET /old", "GET /new"]);
    }

    #[test]
    fn parses_next_link() {
        let h = r#"<https://api.github.com/advisories?after=abc&per_page=100>; rel="next", <https://api.github.com/advisories?before=xyz>; rel="prev""#;
        assert_eq!(
            next_link(h).as_deref(),
            Some("https://api.github.com/advisories?after=abc&per_page=100")
        );
        assert_eq!(next_link(r#"<https://x>; rel="prev""#), None);
    }

    #[test]
    fn body_cap_accepts_limit_and_rejects_above() {
        assert_eq!(read_text_capped(&b"abcd"[..], 4).unwrap(), "abcd");
        assert!(read_text_capped(&b"abcde"[..], 4).is_err());
    }

    #[test]
    fn body_cap_rejects_invalid_utf8() {
        assert!(read_text_capped(&[0xffu8; 4][..], 8).is_err());
    }
}
