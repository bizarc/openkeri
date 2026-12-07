//! Parties behind handles.

use serde_json::Value;

use super::Args;
use crate::error::Result;

pub(super) fn run(_operation: &str, _args: &Args) -> Option<Result<Value>> {
    None
}
