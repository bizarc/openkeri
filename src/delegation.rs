//! The delegator's approval of a delegated event.
//!
//! A delegated inception or rotation holds only when its delegator anchors a
//! seal of it. Before it does, the delegator verifies the delegate's
//! signatures and its witnesses' signatures. It approves an event from a
//! local source only, and it does not approve by default a rotation that
//! changes the witness pool by the pool's prior tally or more: an attacker
//! with the delegate's next keys could otherwise move the identifier to
//! witnesses of its own and so pass the checks the witnesses make.
//!
//! [`approve`] gives the seal for the delegator to anchor in an event of its
//! own log. Once that event is in the log, [`approval`] gives the receipt
//! that tells the delegate and its witnesses where the seal is.

use serde_json::Value;

use crate::error::{err, Result};
use crate::event::{self, Event, Message};
use crate::kel::{Log, Source};
use crate::said;

/// What a delegator allows beyond the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    /// Approve a rotation whatever it does to the witness pool. The delegator's operator sets
    /// this for one approval, after checking the change by other means.
    pub any_witness_change: bool,
}

/// Checks a delegated event for approval by the delegator this log's holder controls, and gives
/// the seal to anchor. The delegate's log is not changed: the event enters it once the
/// delegator's log anchors the seal.
pub fn approve(log: &Log, message: &Message, source: Source, policy: Policy) -> Result<Value> {
    let event = &message.event;
    if !matches!(event.ilk(), "dip" | "drt") {
        return err("only a delegated inception or rotation is approved by a delegator");
    }
    let state = log.state_after(message)?;
    let Some(delegator) = state.delegator.as_deref() else {
        return err("the event names no delegator");
    };
    if !log.owns(delegator) {
        return err(format!(
            "the event is delegated by {delegator}, which this log's holder does not control"
        ));
    }
    if source == Source::Remote {
        return err("a delegator does not approve a remote delegated event");
    }
    log.check_delegated(message)?;
    if event.ilk() == "drt" && !policy.any_witness_change {
        let prior = log
            .prior(event.pre(), state.sn)?
            .map_or(0, |s| s.witness_threshold);
        let change = said::texts(&event.ked, "br")?.len() + said::texts(&event.ked, "ba")?.len();
        if change > 0 && change as u64 >= prior {
            return err(format!(
                "the rotation changes {change} witnesses and the pool's prior tally is {prior}: a delegator does not approve that by default"
            ));
        }
    }
    Ok(event::seal(event.pre(), state.sn, event.said()))
}

/// The receipt a delegator passes to the delegate and its witnesses once its log anchors the
/// event: a `rct` of the delegated event that carries the place of the anchoring event. Nothing
/// where the delegator's log does not anchor it.
pub fn approval(log: &Log, delegator: &str, delegated: &Event) -> Result<Option<Message>> {
    let sn = delegated.sn()?;
    let Some(kel) = log.read(delegator)? else {
        return Ok(None);
    };
    let Some(at) = kel.anchor_of(delegated.pre(), sn, delegated.said())? else {
        return Ok(None);
    };
    let mut receipt = Message::new(
        event::receipt_as(delegated.pre(), sn, delegated.said(), delegated.format())?,
        vec![],
    );
    receipt.seal_source = kel.event_at(at)?.map(|e| (at, e.said().to_string()));
    Ok(Some(receipt))
}
