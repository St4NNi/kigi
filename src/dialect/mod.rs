//! Wire format codecs. `sse` is shared framing; each dialect translates
//! between its JSON and the `llm` IR.

pub mod anthropic;
pub mod openai;
pub mod sse;
