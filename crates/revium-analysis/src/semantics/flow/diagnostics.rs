//! Structured diagnostics for flow-derivation strategies (`Program::build`,
//! `summary_bridge::build_with_summaries`, and `abi_calls::build_abi_program`).
//!
//! Each strategy reports an independent [`StopDiagnostic`] carrying the exact
//! instruction/block/gap virtual address when known (`Some(va)`) or `None` when
//! no specific instruction site applies. Never fabricate a virtual address.
use anyhow::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Single strategy stop reason with an optional exact instruction/block/gap VA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopDiagnostic {
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<u64>,
}

/// Which flow-derivation strategy produced [`super::Flow::Ready`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowStrategy {
    Direct,
    SummaryBridge,
    AbiCalls,
}

/// Per-strategy outcome record retained alongside [`super::Flow`] on [`crate::semantics::Report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowDiagnostics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<FlowStrategy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<StopDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<StopDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<StopDiagnostic>,
}

/// Internal typed error carrying an explicit optional VA inside an [`anyhow::Error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SiteError {
    pub reason: String,
    pub site: Option<u64>,
}

impl fmt::Display for SiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for SiteError {}

impl StopDiagnostic {
    /// Extract a [`StopDiagnostic`] from an [`anyhow::Error`] without guessing
    /// or parsing addresses out of free-form error text.
    pub(super) fn from_error(err: &Error) -> Self {
        for cause in err.chain() {
            if let Some(site_err) = cause.downcast_ref::<SiteError>() {
                return Self {
                    reason: err.to_string(),
                    site: site_err.site,
                };
            }
        }
        Self {
            reason: err.to_string(),
            site: None,
        }
    }
}

/// Create an error with a known exact virtual address.
pub(super) fn stop_at(va: u64, reason: impl Into<String>) -> Error {
    Error::new(SiteError {
        reason: reason.into(),
        site: Some(va),
    })
}

/// Create an error where no specific instruction/block virtual address applies.
pub(super) fn stop_no_site(reason: impl Into<String>) -> Error {
    Error::new(SiteError {
        reason: reason.into(),
        site: None,
    })
}

/// Attach `Some(va)` to an error only if it does not already carry an explicit [`SiteError`].
pub(super) fn at_site<T>(result: Result<T>, va: u64) -> Result<T> {
    result.map_err(|err| {
        if err
            .chain()
            .any(|cause| cause.downcast_ref::<SiteError>().is_some())
        {
            err
        } else {
            stop_at(va, err.to_string())
        }
    })
}
