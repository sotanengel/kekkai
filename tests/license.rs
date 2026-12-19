//! The crate is Apache-2.0: LICENSE text and Cargo.toml must agree.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

#[test]
fn license_file_is_apache_2_0() {
    let text = fs::read_to_string("LICENSE").expect("LICENSE must exist");
    assert!(
        text.contains("Apache License"),
        "LICENSE must be the Apache License text"
    );
    assert!(
        text.contains("Version 2.0, January 2004"),
        "LICENSE must be Apache License Version 2.0"
    );
    assert!(
        text.contains("http://www.apache.org/licenses/"),
        "LICENSE must include the Apache license URL"
    );
    assert!(
        text.contains("TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION"),
        "LICENSE must include the Apache-2.0 terms"
    );
}

#[test]
fn cargo_toml_declares_apache_2_0() {
    let text = fs::read_to_string("Cargo.toml").expect("Cargo.toml must exist");
    assert!(
        text.contains("license = \"Apache-2.0\""),
        "Cargo.toml must declare license = \"Apache-2.0\""
    );
}
