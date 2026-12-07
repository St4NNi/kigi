//! Model catalog, route selection, circuit breaking and discovery.
//! Owned by the routing, discovery and health workstream.

pub mod breaker;
pub mod catalog;
pub mod discovery;
pub mod engine;
pub mod select;
