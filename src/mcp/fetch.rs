//! Built-in public web page fetch (`web__fetch_url`).
//!
//! Every request goes through a guarded client in public scope with the
//! admin-blocked ranges. Redirects are followed by hand, and every hop is
//! checked again: scheme, domain lists, scope and blocked ranges.

use std::time::Duration;

use reqwest::{Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::{Host, Url};

use crate::db::SettingsRepo;
use crate::error::AppError;
use crate::llm::ProviderError;
use crate::net::guard::parse_blocked_cidrs;
use crate::net::{GuardedHttpClient, HttpClientFactory, HttpClientOptions, NetError, NetworkScope};

/// Slug of the built-in fetch server.
pub const SERVER_SLUG: &str = "web";
/// Config key of the built-in fetch server.
pub const CONFIG_KEY: &str = "web_fetch";
/// Name of the one tool the built-in server exposes.
pub const TOOL_NAME: &str = "fetch_url";
/// `settings` key of [`FetchConfig`].
pub const SETTINGS_KEY: &str = "fetch.config";
/// Most entries in each domain list.
pub const MAX_DOMAINS: usize = 256;
/// Hard upper bound of `max_output_chars` and the `max_chars` argument.
pub const MAX_OUTPUT_CHARS: usize = 100_000;
const MAX_URL_CHARS: usize = 4096;
const ACCEPT: &str = "text/markdown, text/html;q=0.9, text/plain;q=0.8, application/json;q=0.7";

/// Stored in `settings` under [`SETTINGS_KEY`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FetchConfig {
    pub enabled: bool,
    pub auto_run: bool,
    /// Plain `http` URLs; `https` only when false.
    pub allow_http: bool,
    /// IP addresses and CIDR ranges refused on top of the public scope.
    pub blocked_cidrs: Vec<String>,
    /// When not empty, only these domains may be fetched.
    pub allowed_domains: Vec<String>,
    /// `example.com` matches that host only; `.example.com` also matches
    /// every subdomain.
    pub blocked_domains: Vec<String>,
    pub max_response_bytes: usize,
    pub max_output_chars: usize,
    pub timeout_ms: u64,
    pub max_redirects: u8,
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_run: false,
            allow_http: false,
            blocked_cidrs: Vec::new(),
            allowed_domains: Vec::new(),
            blocked_domains: Vec::new(),
            max_response_bytes: 262_144,
            max_output_chars: 24_000,
            timeout_ms: 15_000,
            max_redirects: 0,
        }
    }
}

impl FetchConfig {
    /// The stored config with limits clamped, or the defaults.
    pub async fn load(settings: &SettingsRepo) -> Result<Self, AppError> {
        Ok(Self::stored(settings).await?.unwrap_or_default().clamped())
    }

    /// The stored config, if an admin ever saved one.
    pub async fn stored(settings: &SettingsRepo) -> Result<Option<Self>, AppError> {
        settings.get_json(SETTINGS_KEY).await
    }

    pub async fn save(&self, settings: &SettingsRepo) -> Result<(), AppError> {
        settings.set_json(SETTINGS_KEY, self).await
    }

    fn clamped(mut self) -> Self {
        self.max_response_bytes = self.max_response_bytes.clamp(4096, 2_097_152);
        self.max_output_chars = self.max_output_chars.clamp(500, MAX_OUTPUT_CHARS);
        self.timeout_ms = self.timeout_ms.clamp(1_000, 60_000);
        self.max_redirects = self.max_redirects.min(5);
        self
    }

    /// Checks every field and returns the config with normalized lists.
    pub fn validated(mut self) -> Result<Self, AppError> {
        let range = |name: &str, value: u64, min: u64, max: u64| {
            if (min..=max).contains(&value) {
                Ok(())
            } else {
                Err(AppError::bad_request(format!(
                    "{name} must be {min} to {max}"
                )))
            }
        };
        let to_u64 = |value: usize| u64::try_from(value).unwrap_or(u64::MAX);
        range(
            "max_response_bytes",
            to_u64(self.max_response_bytes),
            4096,
            2_097_152,
        )?;
        range(
            "max_output_chars",
            to_u64(self.max_output_chars),
            500,
            to_u64(MAX_OUTPUT_CHARS),
        )?;
        range("timeout_ms", self.timeout_ms, 1_000, 60_000)?;
        range("max_redirects", u64::from(self.max_redirects), 0, 5)?;
        self.blocked_cidrs = parse_blocked_cidrs(&self.blocked_cidrs)?
            .iter()
            .map(ToString::to_string)
            .collect();
        self.allowed_domains = normalize_domains("allowed_domains", &self.allowed_domains)?;
        self.blocked_domains = normalize_domains("blocked_domains", &self.blocked_domains)?;
        Ok(self)
    }

    /// The guarded public-scope client with the blocked ranges and timeout.
    pub fn client(&self, http: &HttpClientFactory) -> Result<GuardedHttpClient, AppError> {
        let mut options = HttpClientOptions::new(NetworkScope::Public);
        options.request_timeout = Some(Duration::from_millis(self.timeout_ms));
        options.blocked_cidrs = parse_blocked_cidrs(&self.blocked_cidrs)?;
        Ok(http.build(&options)?)
    }

    /// Scheme, credentials and domain lists for one hop.
    fn check_target(&self, url: &Url) -> Result<(), AppError> {
        match url.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            "http" => {
                return Err(AppError::bad_request(
                    "only https URLs may be fetched; plain http is disabled",
                ));
            }
            other => {
                return Err(AppError::bad_request(format!(
                    "scheme {other:?} is not allowed"
                )));
            }
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(AppError::bad_request("credentials in URLs are not allowed"));
        }
        let host = match url.host() {
            Some(Host::Domain(name)) => Some(name.trim_end_matches('.').to_ascii_lowercase()),
            Some(_) => None,
            None => return Err(AppError::bad_request("the URL has no host")),
        };
        let matches = |rules: &[String]| {
            host.as_deref()
                .is_some_and(|host| rules.iter().any(|rule| domain_matches(host, rule)))
        };
        if matches(&self.blocked_domains) {
            return Err(AppError::NetworkBlocked(format!(
                "{} is on the blocked domain list",
                url.host_str().unwrap_or_default()
            )));
        }
        if !self.allowed_domains.is_empty() && !matches(&self.allowed_domains) {
            return Err(AppError::NetworkBlocked(format!(
                "{} is not on the allowed domain list",
                url.host_str().unwrap_or_default()
            )));
        }
        Ok(())
    }
}

/// `example.com` matches only that host; `.example.com` matches it and every
/// subdomain.
fn domain_matches(host: &str, rule: &str) -> bool {
    match rule.strip_prefix('.') {
        Some(base) => host == base || host.ends_with(rule),
        None => host == rule,
    }
}

/// Lowercase ASCII (punycode) names, optional leading dot, no IP literals.
fn normalize_domains(field: &str, entries: &[String]) -> Result<Vec<String>, AppError> {
    if entries.len() > MAX_DOMAINS {
        return Err(AppError::bad_request(format!(
            "{field} holds at most {MAX_DOMAINS} entries"
        )));
    }
    let mut out: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        let text = entry.trim().trim_end_matches('.');
        let (dot, name) = match text.strip_prefix('.') {
            Some(rest) => (".", rest),
            None => ("", text),
        };
        let invalid = || AppError::bad_request(format!("{field}: invalid domain {entry:?}"));
        let domain = match Host::parse(name).map_err(|_| invalid())? {
            Host::Domain(domain) => domain.to_ascii_lowercase(),
            _ => return Err(invalid()),
        };
        let labels_ok = domain.len() <= 253
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
        if !labels_ok {
            return Err(invalid());
        }
        let rule = format!("{dot}{domain}");
        if !out.contains(&rule) {
            out.push(rule);
        }
    }
    Ok(out)
}

/// One fetched page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FetchedPage {
    /// The final URL, after redirects.
    pub url: String,
    pub status: u16,
    pub content_type: String,
    pub title: Option<String>,
    pub content: String,
    pub bytes_read: usize,
    /// The body or the extracted text was cut at a limit.
    pub truncated: bool,
}

impl FetchedPage {
    /// Plain text for models: a short header, then the content.
    pub fn to_text(&self) -> String {
        let mut text = String::new();
        if let Some(title) = &self.title {
            text.push_str(&format!("Title: {title}\n"));
        }
        text.push_str(&format!(
            "URL: {}\nStatus: {}\nContent-Type: {}\n",
            self.url, self.status, self.content_type
        ));
        if self.truncated {
            text.push_str("Truncated: yes\n");
        }
        text.push('\n');
        text.push_str(&self.content);
        text
    }
}

/// Fetches `url` with the public-scope client of `config`.
pub async fn fetch(
    http: &HttpClientFactory,
    config: &FetchConfig,
    url: &str,
    max_chars: Option<usize>,
) -> Result<FetchedPage, AppError> {
    let client = config.client(http)?;
    fetch_with(&client, config, url, max_chars).await
}

/// Fetches `url` through `client`; the whole fetch is bounded by `timeout_ms`.
pub async fn fetch_with(
    client: &GuardedHttpClient,
    config: &FetchConfig,
    url: &str,
    max_chars: Option<usize>,
) -> Result<FetchedPage, AppError> {
    let url = url.trim();
    if url.is_empty() || url.chars().count() > MAX_URL_CHARS {
        return Err(AppError::bad_request(format!(
            "url must be 1 to {MAX_URL_CHARS} characters"
        )));
    }
    let start = Url::parse(url).map_err(|e| AppError::bad_request(format!("invalid URL: {e}")))?;
    let limit = max_chars
        .unwrap_or(config.max_output_chars)
        .clamp(1, config.max_output_chars);
    let timeout = Duration::from_millis(config.timeout_ms);
    tokio::time::timeout(timeout, follow(client, config, start, limit))
        .await
        .map_err(|_| AppError::Upstream(ProviderError::Timeout("web fetch".into())))?
}

async fn follow(
    client: &GuardedHttpClient,
    config: &FetchConfig,
    start: Url,
    limit: usize,
) -> Result<FetchedPage, AppError> {
    let mut current = start;
    let mut hops = 0u8;
    loop {
        config.check_target(&current)?;
        client.check(&current).await.map_err(net_error)?;
        let response = client
            .get(current.clone())
            .map_err(net_error)?
            .header(reqwest::header::ACCEPT, ACCEPT)
            .send()
            .await
            .map_err(|e| net_error(NetError::Request(e.without_url().to_string())))?;
        let status = response.status();
        if !is_redirect(status) {
            return read_page(response, &current, config.max_response_bytes, limit).await;
        }
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| AppError::bad_request(format!("HTTP {status} without a Location")))?;
        let next = current
            .join(location)
            .map_err(|e| AppError::bad_request(format!("invalid redirect target: {e}")))?;
        if hops >= config.max_redirects {
            let shown: String = next.as_str().chars().take(500).collect();
            return Err(AppError::bad_request(format!(
                "the page redirects to {shown}; at most {} redirects are followed",
                config.max_redirects
            )));
        }
        hops += 1;
        current = next;
    }
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// Network errors with a readable message for the model.
fn net_error(err: NetError) -> AppError {
    match err {
        NetError::Blocked(_) | NetError::InvalidUrl(_) => err.into(),
        other => AppError::Unavailable(format!("fetch failed: {other}")),
    }
}

async fn read_page(
    response: Response,
    url: &Url,
    max_bytes: usize,
    max_chars: usize,
) -> Result<FetchedPage, AppError> {
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    if !content_type.is_empty() && !is_text_type(&content_type) {
        return Err(AppError::Upstream(ProviderError::Unsupported(format!(
            "content type {content_type} is not text; fetch_url reads web pages, plain text and JSON"
        ))));
    }
    let (body, cut) = read_prefix(response, max_bytes).await?;
    if content_type.is_empty() && body.contains(&0) {
        return Err(AppError::Upstream(ProviderError::Unsupported(
            "the response is binary; fetch_url reads web pages, plain text and JSON".into(),
        )));
    }
    let mut text = String::from_utf8_lossy(&body).into_owned();
    if cut {
        text = text.trim_end_matches('\u{FFFD}').to_owned();
    }
    let html = content_type == "text/html" || content_type == "application/xhtml+xml";
    let (title, extracted) = if html {
        (html_title(&text), html_to_text(&text))
    } else {
        (None, text.trim().to_owned())
    };
    let (content, clipped) = clip_chars(&extracted, max_chars);
    Ok(FetchedPage {
        url: url.to_string(),
        status,
        content_type: if content_type.is_empty() {
            "unknown".to_owned()
        } else {
            content_type
        },
        title,
        content,
        bytes_read: body.len(),
        truncated: cut || clipped,
    })
}

/// Text formats: `text/*`, JSON, XML and JavaScript.
fn is_text_type(essence: &str) -> bool {
    let Some((kind, sub)) = essence.split_once('/') else {
        return false;
    };
    kind == "text"
        || (kind == "application"
            && (matches!(
                sub,
                "json" | "xml" | "javascript" | "ecmascript" | "x-javascript"
            ) || sub.ends_with("+json")
                || sub.ends_with("+xml")))
}

/// Reads at most `limit` bytes; true when the body was longer.
async fn read_prefix(mut response: Response, limit: usize) -> Result<(Vec<u8>, bool), AppError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| net_error(NetError::Request(e.without_url().to_string())))?
    {
        let room = limit - body.len();
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, true));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, false))
}

/// Cuts `text` at `max` characters, preferring the last whitespace in the
/// final fifth.
fn clip_chars(text: &str, max: usize) -> (String, bool) {
    let Some((end, _)) = text.char_indices().nth(max) else {
        return (text.to_owned(), false);
    };
    let head = &text[..end];
    let floor = head.char_indices().nth(max - max / 5).map_or(0, |(i, _)| i);
    let cut = head
        .rfind(char::is_whitespace)
        .filter(|&i| i >= floor && i > 0)
        .unwrap_or(end);
    (head[..cut].trim_end().to_owned(), true)
}

/// Elements whose content is never text.
const SKIPPED: [&str; 9] = [
    "script", "style", "noscript", "svg", "template", "head", "iframe", "object", "canvas",
];
const BLOCKS: [&str; 30] = [
    "p",
    "div",
    "section",
    "article",
    "header",
    "footer",
    "nav",
    "aside",
    "main",
    "blockquote",
    "ul",
    "ol",
    "dl",
    "dt",
    "dd",
    "table",
    "tr",
    "form",
    "figure",
    "figcaption",
    "address",
    "details",
    "summary",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
];

/// The text of the first `<title>`.
fn html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let title = collapse(&decode_entities(&html[start..end]));
    (!title.is_empty()).then(|| clip_chars(&title, 300).0)
}

/// Readable text with Markdown headings and list items. Scripts, styles,
/// the head, comments and other non-text elements are dropped.
fn html_to_text(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = Writer::default();
    let mut pos = 0;
    while pos < html.len() {
        let Some(offset) = lower[pos..].find('<') else {
            out.text(&html[pos..]);
            break;
        };
        out.text(&html[pos..pos + offset]);
        pos += offset;
        let rest = &lower[pos..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            pos = comment
                .find("-->")
                .map_or(html.len(), |end| pos + 4 + end + 3);
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            pos = rest.find('>').map_or(html.len(), |end| pos + end + 1);
            continue;
        }
        let closing = rest.starts_with("</");
        let name_start = if closing { 2 } else { 1 };
        let name: String = rest[name_start..]
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        if !name.starts_with(|c: char| c.is_ascii_alphabetic()) {
            out.text("<");
            pos += 1;
            continue;
        }
        let end = tag_end(rest).map_or(html.len(), |end| pos + end + 1);
        let self_closing = lower[pos..end].ends_with("/>");
        pos = end;
        if !closing && !self_closing && SKIPPED.contains(&name.as_str()) {
            pos = skip_element(&lower, pos, &name);
            continue;
        }
        out.tag(&name, closing);
    }
    out.finish()
}

/// Index of the `>` that ends the tag at the start of `rest`, outside quotes.
fn tag_end(rest: &str) -> Option<usize> {
    let mut quote = None;
    for (i, b) in rest.bytes().enumerate() {
        match (quote, b) {
            (None, b'"' | b'\'') => quote = Some(b),
            (Some(q), _) if q == b => quote = None,
            (None, b'>') => return Some(i),
            _ => {}
        }
    }
    None
}

/// Position after the closing tag of `name`. An unclosed `<head>` ends at
/// `<body`.
fn skip_element(lower: &str, pos: usize, name: &str) -> usize {
    let close = format!("</{name}");
    let mut end = lower[pos..].find(&close).map(|i| pos + i);
    if name == "head"
        && let Some(body) = lower[pos..].find("<body").map(|i| pos + i)
    {
        end = Some(end.map_or(body, |e| e.min(body)));
    }
    match end {
        Some(at) if lower[at..].starts_with("<body") => at,
        Some(at) => lower[at..].find('>').map_or(lower.len(), |i| at + i + 1),
        None => lower.len(),
    }
}

/// Builds the extracted text with collapsed whitespace.
#[derive(Default)]
struct Writer {
    out: String,
    newlines: usize,
    space: bool,
    prefix: Option<String>,
    pre: usize,
}

impl Writer {
    fn tag(&mut self, name: &str, closing: bool) {
        match name {
            "br" => self.newlines = self.newlines.max(1),
            "li" if !closing => {
                self.newlines = self.newlines.max(1);
                self.prefix = Some("- ".into());
            }
            "pre" => {
                self.newlines = self.newlines.max(2);
                if closing {
                    self.pre = self.pre.saturating_sub(1);
                } else {
                    self.pre += 1;
                }
            }
            "td" | "th" => self.space = true,
            _ if BLOCKS.contains(&name) => {
                self.newlines = self.newlines.max(2);
                let level = name
                    .strip_prefix('h')
                    .and_then(|n| n.parse::<usize>().ok())
                    .filter(|n| (1..=6).contains(n));
                if let (Some(level), false) = (level, closing) {
                    self.prefix = Some(format!("{} ", "#".repeat(level)));
                }
            }
            _ => {}
        }
    }

    fn text(&mut self, raw: &str) {
        if raw.is_empty() {
            return;
        }
        let decoded = decode_entities(raw);
        if self.pre > 0 {
            self.push(decoded.trim_matches('\n'));
            return;
        }
        if decoded.starts_with(char::is_whitespace) {
            self.space = true;
        }
        let words = collapse(&decoded);
        if !words.is_empty() {
            self.push(&words);
            self.space = decoded.ends_with(char::is_whitespace);
        }
    }

    fn push(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if !self.out.is_empty() {
            if self.newlines > 0 {
                let trimmed = self.out.trim_end_matches(' ').len();
                self.out.truncate(trimmed);
                self.out.push_str(&"\n".repeat(self.newlines.min(2)));
            } else if self.space && !self.out.ends_with(char::is_whitespace) {
                self.out.push(' ');
            }
        }
        if let Some(prefix) = self.prefix.take() {
            self.out.push_str(&prefix);
        }
        self.out.push_str(text);
        self.newlines = 0;
        self.space = false;
    }

    fn finish(self) -> String {
        self.out.trim().to_owned()
    }
}

/// Runs of whitespace become one space; the ends are trimmed.
fn collapse(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Decodes `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`, `&apos;`, `&nbsp;` and
/// numeric references. Unknown entities stay as they are.
fn decode_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let decoded = entity_at(rest);
        match decoded {
            Some((ch, len)) => {
                out.push(ch);
                rest = &rest[len..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The character an entity at the start of `rest` stands for, and its length.
fn entity_at(rest: &str) -> Option<(char, usize)> {
    let tail = &rest[1..];
    let end = tail.find(';').filter(|&end| end <= 10)?;
    let name = &tail[..end];
    let ch = match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code).filter(|c| *c != '\0')?
        }
    };
    Some((ch, end + 2))
}

/// Description of the `fetch_url` tool.
pub const TOOL_DESCRIPTION: &str = "Fetch a public web page and return its readable text \
     (title, final URL, status and content). Only public internet addresses are reachable; \
     binary files are refused and long pages are truncated.";

/// JSON Schema of the `fetch_url` arguments.
pub fn tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "url": { "type": "string", "description": "Absolute https URL of the page" },
            "max_chars": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_OUTPUT_CHARS,
                "description": "Most characters of page text to return (capped by the admin limit)"
            }
        },
        "required": ["url"],
        "additionalProperties": false
    })
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::mcp::search::tests::http_factory;

    fn open_config() -> FetchConfig {
        FetchConfig {
            enabled: true,
            allow_http: true,
            max_redirects: 2,
            ..FetchConfig::default()
        }
    }

    /// A loopback-scope client, so pages can come from a local mock server.
    fn loopback(config: &FetchConfig) -> GuardedHttpClient {
        let mut options = HttpClientOptions::new(NetworkScope::Loopback);
        options.request_timeout = Some(Duration::from_secs(10));
        options.blocked_cidrs = parse_blocked_cidrs(&config.blocked_cidrs).expect("ranges");
        http_factory().build(&options).expect("client")
    }

    fn url(text: &str) -> Url {
        Url::parse(text).expect("url")
    }

    async fn serve(server: &MockServer, route: &str, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(response)
            .mount(server)
            .await;
    }

    #[test]
    fn targets_are_checked_before_connecting() {
        let strict = FetchConfig::default();
        assert!(strict.check_target(&url("https://example.org/")).is_ok());
        for bad in [
            "http://example.org/",
            "ftp://example.org/",
            "https://user:pw@example.org/",
        ] {
            assert!(strict.check_target(&url(bad)).is_err(), "{bad}");
        }
        let lists = FetchConfig {
            blocked_domains: vec![".Example.com.".into(), "bad.org".into()],
            ..FetchConfig::default()
        }
        .validated()
        .expect("valid");
        assert_eq!(lists.blocked_domains, [".example.com", "bad.org"]);
        for blocked in [
            "https://www.EXAMPLE.com./",
            "https://example.com/",
            "https://bad.org/",
        ] {
            let err = lists.check_target(&url(blocked)).expect_err(blocked);
            assert!(matches!(err, AppError::NetworkBlocked(_)), "{blocked}");
        }
        for fine in ["https://sub.bad.org/", "https://notexample.com/"] {
            assert!(lists.check_target(&url(fine)).is_ok(), "{fine}");
        }
        let only = FetchConfig {
            allowed_domains: vec!["docs.rs".into()],
            ..FetchConfig::default()
        };
        assert!(only.check_target(&url("https://docs.rs/x")).is_ok());
        assert!(only.check_target(&url("https://crates.io/")).is_err());
        assert!(only.check_target(&url("https://1.1.1.1/")).is_err());
    }

    #[test]
    fn invalid_settings_are_refused() {
        let base = FetchConfig::default;
        let cases = [
            FetchConfig {
                blocked_cidrs: vec!["300.1.1.1".into()],
                ..base()
            },
            FetchConfig {
                allowed_domains: vec!["bad domain".into()],
                ..base()
            },
            FetchConfig {
                blocked_domains: vec!["10.0.0.1".into()],
                ..base()
            },
            FetchConfig {
                max_response_bytes: 10,
                ..base()
            },
            FetchConfig {
                max_output_chars: MAX_OUTPUT_CHARS + 1,
                ..base()
            },
            FetchConfig {
                timeout_ms: 61_000,
                ..base()
            },
            FetchConfig {
                max_redirects: 6,
                ..base()
            },
        ];
        for config in cases {
            assert!(config.clone().validated().is_err(), "{config:?}");
        }
        let clamped = FetchConfig {
            max_response_bytes: 1,
            timeout_ms: u64::MAX,
            ..base()
        }
        .clamped();
        assert_eq!(clamped.max_response_bytes, 4096);
        assert_eq!(clamped.timeout_ms, 60_000);
    }

    #[tokio::test]
    async fn blocked_ranges_and_scope_apply_in_public_scope() {
        let config = FetchConfig {
            blocked_cidrs: vec!["8.8.8.0/24".into()],
            ..open_config()
        };
        let client = config.client(&http_factory()).expect("client");
        assert_eq!(client.scope(), NetworkScope::Public);
        for target in [
            "https://8.8.8.8/",
            "https://[::ffff:8.8.8.8]/",
            "https://[64:ff9b::808:808]/",
            "https://10.0.0.1/",
            "https://127.0.0.1/",
            "http://169.254.169.254/latest",
            "https://localhost/",
        ] {
            let err = fetch_with(&client, &config, target, None)
                .await
                .expect_err(target);
            assert!(
                matches!(err, AppError::NetworkBlocked(_)),
                "{target}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn html_pages_become_readable_text() {
        let server = MockServer::start().await;
        let html = "<!doctype html><html><head><title>Kigi &amp; Docs</title>\
            <style>body { color: red }</style><script>alert('x')</script></head>\
            <body><!-- hidden --><h1>Main&nbsp;title</h1><p>First   para &lt;b&gt; \
            &quot;quoted&quot; &#39;single&#39; &#x41;</p><ul><li>one</li><li>two</li></ul>\
            <noscript>enable js</noscript><svg><text>logo</text></svg></body></html>";
        serve(
            &server,
            "/page",
            ResponseTemplate::new(200).set_body_raw(html, "text/html; charset=utf-8"),
        )
        .await;
        let config = open_config();
        let page = fetch_with(
            &loopback(&config),
            &config,
            &format!("{}/page", server.uri()),
            None,
        )
        .await
        .expect("page");
        assert_eq!(page.status, 200);
        assert_eq!(page.content_type, "text/html");
        assert_eq!(page.title.as_deref(), Some("Kigi & Docs"));
        assert_eq!(
            page.content,
            "# Main title\n\nFirst para <b> \"quoted\" 'single' A\n\n- one\n- two"
        );
        assert!(!page.truncated);
        let text = page.to_text();
        assert!(
            text.starts_with("Title: Kigi & Docs\nURL: http://127.0.0.1:"),
            "{text}"
        );
        assert!(
            text.contains("Status: 200\nContent-Type: text/html\n"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn binary_content_is_refused() {
        let server = MockServer::start().await;
        for (route, kind) in [
            ("/img", "image/png"),
            ("/bin", "application/octet-stream"),
            ("/doc", "application/pdf"),
            ("/movie", "video/mp4"),
        ] {
            serve(
                &server,
                route,
                ResponseTemplate::new(200).set_body_raw(vec![0u8, 1, 2], kind),
            )
            .await;
        }
        serve(
            &server,
            "/json",
            ResponseTemplate::new(200).set_body_raw("{\"a\":1}", "application/json"),
        )
        .await;
        let config = open_config();
        let client = loopback(&config);
        for route in ["/img", "/bin", "/doc", "/movie"] {
            let target = format!("{}{route}", server.uri());
            let err = fetch_with(&client, &config, &target, None)
                .await
                .expect_err(route);
            assert!(err.public_message().contains("not text"), "{route}: {err}");
        }
        let target = format!("{}/json", server.uri());
        let page = fetch_with(&client, &config, &target, None)
            .await
            .expect("json");
        assert_eq!(page.content, "{\"a\":1}");
    }

    #[tokio::test]
    async fn bodies_and_text_are_capped() {
        let server = MockServer::start().await;
        let body = "word ".repeat(4_000);
        serve(
            &server,
            "/long",
            ResponseTemplate::new(200).set_body_raw(body, "text/plain"),
        )
        .await;
        let config = FetchConfig {
            max_response_bytes: 4096,
            max_output_chars: 1000,
            ..open_config()
        };
        let client = loopback(&config);
        let target = format!("{}/long", server.uri());
        let page = fetch_with(&client, &config, &target, None)
            .await
            .expect("page");
        assert_eq!(page.bytes_read, 4096);
        assert!(page.truncated);
        assert!(page.content.chars().count() <= 1000);
        assert!(page.content.ends_with("word"), "cut at a word boundary");
        let short = fetch_with(&client, &config, &target, Some(600))
            .await
            .expect("page");
        assert!(short.content.chars().count() <= 600);
        let capped = fetch_with(&client, &config, &target, Some(50_000))
            .await
            .expect("page");
        assert!(
            capped.content.chars().count() <= 1000,
            "the admin limit wins"
        );
    }

    #[tokio::test]
    async fn redirect_hops_are_checked_again() {
        let server = MockServer::start().await;
        let port = server.address().port();
        let redirect = |to: String| ResponseTemplate::new(302).insert_header("Location", to);
        serve(&server, "/ok", redirect("/final".into())).await;
        serve(
            &server,
            "/final",
            ResponseTemplate::new(200).set_body_raw("done", "text/plain"),
        )
        .await;
        serve(
            &server,
            "/to-blocked-range",
            redirect(format!("http://127.0.0.2:{port}/final")),
        )
        .await;
        serve(&server, "/to-private", redirect("http://10.0.0.1/".into())).await;
        serve(
            &server,
            "/to-blocked-domain",
            redirect("http://evil.example.com/".into()),
        )
        .await;
        serve(&server, "/loop", redirect("/loop".into())).await;
        let config = FetchConfig {
            blocked_cidrs: vec!["127.0.0.2".into()],
            blocked_domains: vec![".example.com".into()],
            ..open_config()
        };
        let client = loopback(&config);
        let at = |route: &str| format!("{}{route}", server.uri());

        let page = fetch_with(&client, &config, &at("/ok"), None)
            .await
            .expect("followed");
        assert_eq!(page.content, "done");
        assert!(page.url.ends_with("/final"), "{}", page.url);
        for route in ["/to-blocked-range", "/to-private", "/to-blocked-domain"] {
            let err = fetch_with(&client, &config, &at(route), None)
                .await
                .expect_err(route);
            assert!(matches!(err, AppError::NetworkBlocked(_)), "{route}: {err}");
        }
        let err = fetch_with(&client, &config, &at("/loop"), None)
            .await
            .expect_err("too many hops");
        assert!(
            err.public_message().contains("at most 2 redirects"),
            "{err}"
        );
        let none = FetchConfig {
            max_redirects: 0,
            ..config.clone()
        };
        let err = fetch_with(&client, &none, &at("/ok"), None)
            .await
            .expect_err("redirects disabled");
        assert!(err.public_message().contains("redirects to"), "{err}");
    }

    #[test]
    fn html_extraction_handles_markup_edge_cases() {
        assert_eq!(
            decode_entities("a &amp;&lt;&gt; &#8364; &unknown; &"),
            "a &<> € &unknown; &"
        );
        assert_eq!(decode_entities("&#0; &#xZZ;"), "&#0; &#xZZ;");
        let html = "<head><title>T</title><body><p>a<br>b</p><pre>x\n  y</pre>\
                    <script type=\"a>b\">no</script><svg/><p>after</p>";
        assert_eq!(html_to_text(html), "a\nb\n\nx\n  y\n\nafter");
        assert_eq!(html_title(html).as_deref(), Some("T"));
        assert_eq!(html_title("<p>none</p>"), None);
        assert_eq!(html_to_text("1 < 2 and <3"), "1 < 2 and <3");
        assert_eq!(clip_chars("abc", 5), ("abc".to_owned(), false));
        assert_eq!(clip_chars("abcdef", 3), ("abc".to_owned(), true));
    }
}
