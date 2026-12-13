#![no_main]

use libfuzzer_sys::fuzz_target;
use sigil_session::{
    SignedSessionReceipt, SignedTrustSnapshot, TrustRootPolicy, TrustSnapshot, canonicalize,
    signing_message, validate_body,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = canonicalize(&value);
    }

    if let Ok(receipt) = SignedSessionReceipt::from_json(data) {
        let _ = validate_body(&receipt.body);
        let _ = signing_message(&receipt.body);
        let _ = receipt.digest();
    }

    let _ = SignedTrustSnapshot::from_json(data);
    let _ = TrustSnapshot::from_json(data);
    let _ = TrustRootPolicy::from_json(data);
});
