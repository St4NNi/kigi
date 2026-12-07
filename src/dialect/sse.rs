//! Bounded Server-Sent Events and NDJSON framing.
//!
//! Every line and every event has a byte limit, so a hostile or broken
//! upstream cannot make Kigi buffer unbounded data.

use std::pin::Pin;

use bytes::{BufMut, Bytes, BytesMut};
use futures::{Stream, TryStreamExt};
use tokio_util::codec::{Decoder, Encoder, FramedRead, LinesCodec, LinesCodecError};
use tokio_util::io::StreamReader;

/// Default limit for one SSE line, one SSE event or one NDJSON line.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame exceeds {0} bytes")]
    TooLarge(usize),
    #[error("frame is not valid UTF-8")]
    InvalidUtf8,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl From<LinesCodecError> for FrameError {
    fn from(err: LinesCodecError) -> Self {
        match err {
            LinesCodecError::MaxLineLengthExceeded => Self::TooLarge(0),
            LinesCodecError::Io(io) if io.kind() == std::io::ErrorKind::InvalidData => {
                Self::InvalidUtf8
            }
            LinesCodecError::Io(io) => Self::Io(io),
        }
    }
}

impl From<FrameError> for crate::llm::ProviderError {
    fn from(err: FrameError) -> Self {
        match err {
            FrameError::TooLarge(_) => Self::TooLarge(err.to_string()),
            FrameError::InvalidUtf8 => Self::Decode(err.to_string()),
            FrameError::Io(io) => Self::Connect(format!("stream read failed: {io}")),
        }
    }
}

/// One dispatched SSE event.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SseEvent {
    pub event: Option<String>,
    /// `data:` lines joined with `\n`.
    pub data: String,
    pub id: Option<String>,
    pub retry: Option<u64>,
}

impl SseEvent {
    pub fn data(data: impl Into<String>) -> Self {
        Self {
            data: data.into(),
            ..Self::default()
        }
    }

    pub fn named(event: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            event: Some(event.into()),
            data: data.into(),
            ..Self::default()
        }
    }

    /// True for the OpenAI end-of-stream sentinel `data: [DONE]`.
    pub fn is_done(&self) -> bool {
        self.data.trim() == "[DONE]"
    }
}

/// Decodes `text/event-stream` bytes into [`SseEvent`]s.
#[derive(Debug)]
pub struct SseDecoder {
    lines: LinesCodec,
    max_event_bytes: usize,
    pending: SseEvent,
    pending_bytes: usize,
    has_data: bool,
}

impl SseDecoder {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            lines: LinesCodec::new_with_max_length(max_bytes),
            max_event_bytes: max_bytes,
            pending: SseEvent::default(),
            pending_bytes: 0,
            has_data: false,
        }
    }

    fn take_event(&mut self) -> Option<SseEvent> {
        let had_data = std::mem::take(&mut self.has_data);
        let event = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        had_data.then_some(event)
    }

    /// Applies one line; returns an event when a blank line dispatches it.
    fn apply_line(&mut self, line: &str) -> Result<Option<SseEvent>, FrameError> {
        if line.is_empty() {
            return Ok(self.take_event());
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        self.pending_bytes += line.len() + 1;
        if self.pending_bytes > self.max_event_bytes {
            return Err(FrameError::TooLarge(self.max_event_bytes));
        }
        match field {
            "data" => {
                if self.has_data {
                    self.pending.data.push('\n');
                }
                self.pending.data.push_str(value);
                self.has_data = true;
            }
            "event" => self.pending.event = Some(value.to_owned()),
            "id" if !value.contains('\0') => self.pending.id = Some(value.to_owned()),
            "retry" => self.pending.retry = value.parse().ok(),
            _ => {}
        }
        Ok(None)
    }

    fn map_line_error(&self, err: LinesCodecError) -> FrameError {
        match FrameError::from(err) {
            FrameError::TooLarge(_) => FrameError::TooLarge(self.max_event_bytes),
            other => other,
        }
    }
}

impl Decoder for SseDecoder {
    type Item = SseEvent;
    type Error = FrameError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<SseEvent>, FrameError> {
        loop {
            let line = match self.lines.decode(src) {
                Ok(Some(line)) => line,
                Ok(None) => return Ok(None),
                Err(err) => return Err(self.map_line_error(err)),
            };
            if let Some(event) = self.apply_line(&line)? {
                return Ok(Some(event));
            }
        }
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<SseEvent>, FrameError> {
        if let Some(event) = self.decode(src)? {
            return Ok(Some(event));
        }
        let tail = match self.lines.decode_eof(src) {
            Ok(tail) => tail,
            Err(err) => return Err(self.map_line_error(err)),
        };
        if let Some(line) = tail
            && let Some(event) = self.apply_line(&line)?
        {
            return Ok(Some(event));
        }
        Ok(self.take_event())
    }
}

/// Encodes [`SseEvent`]s; multi-line data becomes several `data:` lines.
#[derive(Debug, Default, Clone, Copy)]
pub struct SseEncoder;

impl Encoder<SseEvent> for SseEncoder {
    type Error = std::io::Error;

    fn encode(&mut self, item: SseEvent, dst: &mut BytesMut) -> Result<(), Self::Error> {
        dst.extend_from_slice(&encode_event(&item));
        Ok(())
    }
}

fn sanitize_field(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}

/// Serializes one SSE event, terminated by a blank line.
pub fn encode_event(event: &SseEvent) -> Bytes {
    let mut out = BytesMut::with_capacity(event.data.len() + 32);
    if let Some(name) = &event.event {
        out.put_slice(b"event: ");
        out.put_slice(sanitize_field(name).as_bytes());
        out.put_u8(b'\n');
    }
    if let Some(id) = &event.id {
        out.put_slice(b"id: ");
        out.put_slice(sanitize_field(id).as_bytes());
        out.put_u8(b'\n');
    }
    if let Some(retry) = event.retry {
        out.put_slice(format!("retry: {retry}\n").as_bytes());
    }
    let normalized = event.data.replace("\r\n", "\n").replace('\r', "\n");
    for line in normalized.split('\n') {
        out.put_slice(b"data: ");
        out.put_slice(line.as_bytes());
        out.put_u8(b'\n');
    }
    out.put_u8(b'\n');
    out.freeze()
}

/// `data: <json>\n\n` for a JSON value.
pub fn encode_json(event: Option<&str>, value: &serde_json::Value) -> Bytes {
    encode_event(&SseEvent {
        event: event.map(str::to_owned),
        data: value.to_string(),
        ..SseEvent::default()
    })
}

/// The OpenAI terminator `data: [DONE]\n\n`.
pub fn done_frame() -> Bytes {
    Bytes::from_static(b"data: [DONE]\n\n")
}

/// A comment line that keeps idle connections open.
pub fn keepalive_frame() -> Bytes {
    Bytes::from_static(b": keepalive\n\n")
}

/// Decodes newline-delimited JSON lines (Ollama); blank lines are skipped.
#[derive(Debug)]
pub struct NdjsonDecoder {
    lines: LinesCodec,
    max_line_bytes: usize,
}

impl NdjsonDecoder {
    pub fn new(max_line_bytes: usize) -> Self {
        Self {
            lines: LinesCodec::new_with_max_length(max_line_bytes),
            max_line_bytes,
        }
    }

    fn map(&self, err: LinesCodecError) -> FrameError {
        match FrameError::from(err) {
            FrameError::TooLarge(_) => FrameError::TooLarge(self.max_line_bytes),
            other => other,
        }
    }
}

impl Decoder for NdjsonDecoder {
    type Item = String;
    type Error = FrameError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<String>, FrameError> {
        loop {
            match self.lines.decode(src) {
                Ok(Some(line)) if line.trim().is_empty() => continue,
                Ok(other) => return Ok(other),
                Err(err) => return Err(self.map(err)),
            }
        }
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<String>, FrameError> {
        loop {
            match self.lines.decode_eof(src) {
                Ok(Some(line)) if line.trim().is_empty() => continue,
                Ok(other) => return Ok(other),
                Err(err) => return Err(self.map(err)),
            }
        }
    }
}

/// A boxed stream of decoded frames.
pub type FrameStream<T> = Pin<Box<dyn Stream<Item = Result<T, FrameError>> + Send>>;

fn reader<S, E>(
    body: S,
) -> StreamReader<Pin<Box<dyn Stream<Item = std::io::Result<Bytes>> + Send>>, Bytes>
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    let mapped: Pin<Box<dyn Stream<Item = std::io::Result<Bytes>> + Send>> =
        Box::pin(body.map_err(std::io::Error::other));
    StreamReader::new(mapped)
}

/// SSE events from a byte stream (for example `reqwest::Response::bytes_stream`).
pub fn sse_stream<S, E>(body: S, max_bytes: usize) -> FrameStream<SseEvent>
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    Box::pin(FramedRead::new(reader(body), SseDecoder::new(max_bytes)))
}

/// NDJSON lines from a byte stream.
pub fn ndjson_stream<S, E>(body: S, max_bytes: usize) -> FrameStream<String>
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    Box::pin(FramedRead::new(reader(body), NdjsonDecoder::new(max_bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{StreamExt, stream};

    fn chunks(
        parts: &[&'static str],
    ) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
        stream::iter(
            parts
                .iter()
                .map(|p| Ok(Bytes::from_static(p.as_bytes())))
                .collect::<Vec<_>>(),
        )
    }

    async fn collect_sse(parts: &[&'static str], max: usize) -> Vec<Result<SseEvent, String>> {
        sse_stream(chunks(parts), max)
            .map(|r| r.map_err(|e| e.to_string()))
            .collect()
            .await
    }

    #[tokio::test]
    async fn parses_events_across_chunk_boundaries() {
        let events = collect_sse(
            &[
                ": comment\n",
                "event: message_start\nda",
                "ta: {\"a\":1}\n\n",
                "data: line1\r\ndata: line2\n\n",
                "data: [DONE]\n\n",
            ],
            1024,
        )
        .await;
        let events: Vec<SseEvent> = events.into_iter().map(|e| e.expect("event")).collect();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].event.as_deref(), Some("message_start"));
        assert_eq!(events[0].data, "{\"a\":1}");
        assert_eq!(events[1].data, "line1\nline2");
        assert!(events[2].is_done());
    }

    #[tokio::test]
    async fn flushes_unterminated_event_at_eof() {
        let events = collect_sse(&["data: tail"], 1024).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].as_ref().expect("event").data, "tail");
    }

    #[tokio::test]
    async fn rejects_oversized_line() {
        let long: &'static str =
            Box::leak(format!("data: {}\n\n", "x".repeat(200)).into_boxed_str());
        let events = collect_sse(&[long], 64).await;
        assert!(matches!(events.last(), Some(Err(msg)) if msg.contains("exceeds 64")));
    }

    #[tokio::test]
    async fn rejects_oversized_multi_line_event() {
        let events = collect_sse(
            &[
                "data: 0123456789\n",
                "data: 0123456789\n",
                "data: 0123456789\n",
                "\n",
            ],
            32,
        )
        .await;
        assert!(matches!(events.first(), Some(Err(msg)) if msg.contains("exceeds 32")));
    }

    #[tokio::test]
    async fn ndjson_lines_and_limits() {
        let lines: Vec<String> =
            ndjson_stream(chunks(&["{\"a\":1}\n\n{\"b\"", ":2}\n{\"c\":3}"]), 64)
                .map(|r| r.expect("line"))
                .collect()
                .await;
        assert_eq!(lines, vec!["{\"a\":1}", "{\"b\":2}", "{\"c\":3}"]);

        let long: &'static str = Box::leak(format!("{}\n", "y".repeat(100)).into_boxed_str());
        let result: Vec<Result<String, FrameError>> =
            ndjson_stream(chunks(&[long]), 16).collect().await;
        assert!(matches!(
            result.first(),
            Some(Err(FrameError::TooLarge(16)))
        ));
    }

    #[test]
    fn encoder_splits_lines_and_sanitizes_names() {
        let bytes = encode_event(&SseEvent::named("delta\nevil", "a\nb"));
        assert_eq!(&bytes[..], b"event: delta evil\ndata: a\ndata: b\n\n");
        assert_eq!(&done_frame()[..], b"data: [DONE]\n\n");
        let json = encode_json(None, &serde_json::json!({"x": 1}));
        assert_eq!(&json[..], b"data: {\"x\":1}\n\n");
    }

    #[test]
    fn encode_then_decode_roundtrip() {
        let original = SseEvent::named("content_block_delta", "{\"t\":\"hi\"}\nsecond");
        let mut buf = BytesMut::from(&encode_event(&original)[..]);
        let mut decoder = SseDecoder::new(1024);
        let decoded = decoder.decode(&mut buf).expect("decode").expect("event");
        assert_eq!(decoded, original);
    }
}
