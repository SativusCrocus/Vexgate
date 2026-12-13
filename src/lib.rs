pub mod callgraph;
pub mod cli;
pub mod digest;
pub mod emitters;
pub mod inventory;
pub mod linter;
pub mod soundness;
pub mod symdb;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum VexgateError {
    #[error("integrity verification failed: {0}")]
    IntegrityFailure(String),
    #[error("fail-closed compliance violation: {0}")]
    ComplianceViolation(String),
    #[error("unsupported ELF or archive format: {0}")]
    UnsupportedFormat(String),
}

/// Returns the current UTC time in RFC 3339 format for generated evidence.
pub(crate) fn current_timestamp() -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("current UTC timestamp should be representable as RFC 3339")
}
