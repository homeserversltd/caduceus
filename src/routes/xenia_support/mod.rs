use serde_json::{json, Value};

pub mod seat;
pub mod store;
pub mod observe;
pub mod remote;
pub mod validation;
pub mod doors;

pub const XENIA: &str = "appliance.xenia.v1";
pub const VERDICT: &str = "caduceus.xenia.verdict.v1";

#[derive(Debug, Clone)]
pub struct Refusal {
    pub check: String,
    pub field: String,
    pub message: String,
    pub suggestion: String,
    pub receipt: Option<Value>,
    pub confirmed_launcher_failure: bool,
}
pub type Result<T> = std::result::Result<T, Refusal>;

impl Refusal {
    pub fn new(check: &str, field: &str, message: impl Into<String>, suggestion: &str) -> Self {
        Self {
            check: check.into(),
            field: field.into(),
            message: message.into(),
            suggestion: suggestion.into(),
            receipt: None,
            confirmed_launcher_failure: false,
        }
    }
    pub fn value(&self) -> Value {
        let mut value = json!({"schema": VERDICT, "ok": false, "verdict": "refused", "check": self.check,
            "field": self.field, "message": self.message, "first_missing_signal": self.message,
            "suggestion": self.suggestion});
        if let Some(receipt) = &self.receipt { value["receipt"] = receipt.clone(); }
        value
    }
}

pub fn observation(check: &str, field: &str, error: impl Into<String>) -> Refusal {
    Refusal::new(
        check,
        field,
        error,
        "Restore the named observation and repeat this door call.",
    )
}

pub fn startup() {
    // Retain startup failure for a named door refusal, not a router panic.
    let _ = seat::startup();
}
