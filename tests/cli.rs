use std::process::Command;
#[test]
fn status_is_explicitly_disabled() {
    let out = Command::new(env!("CARGO_BIN_EXE_gc-keyring"))
        .arg("status")
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("real_operations=disabled"));
    assert!(text.contains("providers=0"));
}
#[test]
fn arbitrary_commands_and_extra_args_are_rejected_without_echo() {
    for args in [
        &["secret"][..],
        &["demo", "synthetic-sensitive-marker"][..],
        &[][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_gc-keyring"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8(out.stderr)
            .unwrap()
            .contains("synthetic-sensitive-marker"));
    }
}
#[test]
fn demo_never_says_authorized() {
    let out = Command::new(env!("CARGO_BIN_EXE_gc-keyring"))
        .arg("demo")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "synthetic eligibility: EligibleFixtureOnly\n"
    );
}
