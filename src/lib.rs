//! Metadata-only model. No cryptography, secret inputs, IPC or real authorization.
#![forbid(unsafe_code)]

#[cfg(test)]
mod envelope_fixture;

#[cfg(all(test, target_os = "linux"))]
mod trust_fixture;

pub mod generation;

#[cfg(target_os = "linux")]
pub mod reservation;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Assurance {
    Unverified,
    Software,
    Virtual,
    Platform,
    Dedicated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Sign,
    Verify,
    Wrap,
    Unwrap,
    ExportPrivate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Active,
    Locked,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant: u64,
    pub principal: u64,
    pub key: u64,
    pub provider: u64,
    pub generation: u64,
}

impl Scope {
    fn valid(self) -> bool {
        [
            self.tenant,
            self.principal,
            self.key,
            self.provider,
            self.generation,
        ]
        .iter()
        .all(|value| *value != 0)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct KeyMetadata {
    pub scope: Scope,
    pub assurance: Assurance,
    pub state: State,
    pub supported: &'static [Operation],
}

#[derive(Clone, Copy, Debug)]
pub struct Grant {
    pub scope: Scope,
    pub operation: Operation,
    pub required_assurance: Assurance,
    pub valid_from: u64,
    pub expires_at: u64,
    pub requires_presence: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct FixtureRequest {
    pub scope: Scope,
    pub operation: Operation,
    pub now: u64,
    pub presence_fixture: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    EligibleFixtureOnly,
    InvalidScope,
    MissingGrant,
    ScopeMismatch,
    OperationMismatch,
    ExportForbidden,
    InactiveKey,
    UnsupportedOperation,
    AssuranceMismatch,
    RevokedGrant,
    InvalidWindow,
    OutsideWindow,
    PresenceRequired,
}

/// Pure synthetic predicate, not a security boundary. All inputs including time,
/// presence and assurance are untrusted until a future independent verifier exists.
/// Assurance matching is intentionally exact, not an invented global ranking.
pub fn evaluate(key: &KeyMetadata, grant: Option<&Grant>, req: FixtureRequest) -> Decision {
    use Decision::*;
    if !key.scope.valid() || !req.scope.valid() {
        return InvalidScope;
    }
    if req.operation == Operation::ExportPrivate {
        return ExportForbidden;
    }
    let Some(grant) = grant else {
        return MissingGrant;
    };
    if !grant.scope.valid() {
        return InvalidScope;
    }
    if key.scope != req.scope || grant.scope != req.scope {
        return ScopeMismatch;
    }
    if grant.operation != req.operation {
        return OperationMismatch;
    }
    if key.state != State::Active {
        return InactiveKey;
    }
    if !key.supported.contains(&req.operation) {
        return UnsupportedOperation;
    }
    if key.assurance == Assurance::Unverified || key.assurance != grant.required_assurance {
        return AssuranceMismatch;
    }
    if grant.revoked {
        return RevokedGrant;
    }
    if grant.valid_from >= grant.expires_at {
        return InvalidWindow;
    }
    if req.now < grant.valid_from || req.now >= grant.expires_at {
        return OutsideWindow;
    }
    if grant.requires_presence && !req.presence_fixture {
        return PresenceRequired;
    }
    EligibleFixtureOnly
}

pub fn demo() -> Decision {
    let scope = Scope {
        tenant: 1,
        principal: 2,
        key: 3,
        provider: 4,
        generation: 1,
    };
    let key = KeyMetadata {
        scope,
        assurance: Assurance::Platform,
        state: State::Active,
        supported: &[Operation::Sign],
    };
    let grant = Grant {
        scope,
        operation: Operation::Sign,
        required_assurance: Assurance::Platform,
        valid_from: 10,
        expires_at: 20,
        requires_presence: true,
        revoked: false,
    };
    evaluate(
        &key,
        Some(&grant),
        FixtureRequest {
            scope,
            operation: Operation::Sign,
            now: 15,
            presence_fixture: true,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (KeyMetadata, Grant, FixtureRequest) {
        let scope = Scope {
            tenant: 1,
            principal: 2,
            key: 3,
            provider: 4,
            generation: 5,
        };
        (
            KeyMetadata {
                scope,
                assurance: Assurance::Platform,
                state: State::Active,
                supported: &[Operation::Sign, Operation::Verify],
            },
            Grant {
                scope,
                operation: Operation::Sign,
                required_assurance: Assurance::Platform,
                valid_from: 10,
                expires_at: 20,
                requires_presence: true,
                revoked: false,
            },
            FixtureRequest {
                scope,
                operation: Operation::Sign,
                now: 15,
                presence_fixture: true,
            },
        )
    }
    #[test]
    fn exact_fixture() {
        assert_eq!(demo(), Decision::EligibleFixtureOnly);
    }
    #[test]
    fn no_grant() {
        let (k, _, r) = fixture();
        assert_eq!(evaluate(&k, None, r), Decision::MissingGrant);
    }
    #[test]
    fn every_scope_field_is_bound() {
        let (k, g, r) = fixture();
        for scope in [
            Scope {
                tenant: 9,
                ..r.scope
            },
            Scope {
                principal: 9,
                ..r.scope
            },
            Scope { key: 9, ..r.scope },
            Scope {
                provider: 9,
                ..r.scope
            },
            Scope {
                generation: 9,
                ..r.scope
            },
        ] {
            assert_eq!(
                evaluate(&k, Some(&g), FixtureRequest { scope, ..r }),
                Decision::ScopeMismatch
            );
            assert_eq!(
                evaluate(&k, Some(&Grant { scope, ..g }), r),
                Decision::ScopeMismatch
            );
            assert_eq!(
                evaluate(&KeyMetadata { scope, ..k }, Some(&g), r),
                Decision::ScopeMismatch
            );
        }
    }
    #[test]
    fn zero_scope_denied() {
        let (k, g, r) = fixture();
        assert_eq!(
            evaluate(
                &k,
                Some(&g),
                FixtureRequest {
                    scope: Scope { key: 0, ..r.scope },
                    ..r
                }
            ),
            Decision::InvalidScope
        );
    }
    #[test]
    fn zero_grant_denied() {
        let (k, g, r) = fixture();
        assert_eq!(
            evaluate(
                &k,
                Some(&Grant {
                    scope: Scope {
                        tenant: 0,
                        ..g.scope
                    },
                    ..g
                }),
                r
            ),
            Decision::InvalidScope
        );
    }
    #[test]
    fn no_export_even_when_supported() {
        let (mut k, mut g, mut r) = fixture();
        k.supported = &[Operation::ExportPrivate];
        g.operation = Operation::ExportPrivate;
        r.operation = Operation::ExportPrivate;
        assert_eq!(evaluate(&k, Some(&g), r), Decision::ExportForbidden);
    }
    #[test]
    fn grant_operation_bound() {
        let (k, g, r) = fixture();
        assert_eq!(
            evaluate(
                &k,
                Some(&g),
                FixtureRequest {
                    operation: Operation::Verify,
                    ..r
                }
            ),
            Decision::OperationMismatch
        );
    }
    #[test]
    fn unsupported_denied() {
        let (mut k, g, r) = fixture();
        k.supported = &[];
        assert_eq!(evaluate(&k, Some(&g), r), Decision::UnsupportedOperation);
    }
    #[test]
    fn inactive_denied() {
        let (mut k, g, r) = fixture();
        for state in [State::Locked, State::Revoked] {
            k.state = state;
            assert_eq!(evaluate(&k, Some(&g), r), Decision::InactiveKey);
        }
    }
    #[test]
    fn revoked_grant() {
        let (k, g, r) = fixture();
        assert_eq!(
            evaluate(&k, Some(&Grant { revoked: true, ..g }), r),
            Decision::RevokedGrant
        );
    }
    #[test]
    fn assurance_no_downgrade_or_implicit_substitution() {
        let (mut k, g, r) = fixture();
        for assurance in [
            Assurance::Software,
            Assurance::Virtual,
            Assurance::Dedicated,
            Assurance::Unverified,
        ] {
            k.assurance = assurance;
            assert_eq!(evaluate(&k, Some(&g), r), Decision::AssuranceMismatch);
        }
    }
    #[test]
    fn unverified_never_eligible() {
        let (mut k, mut g, r) = fixture();
        k.assurance = Assurance::Unverified;
        g.required_assurance = Assurance::Unverified;
        assert_eq!(evaluate(&k, Some(&g), r), Decision::AssuranceMismatch);
    }
    #[test]
    fn time_boundaries() {
        let (k, g, r) = fixture();
        for (now, expected) in [
            (0, Decision::OutsideWindow),
            (9, Decision::OutsideWindow),
            (10, Decision::EligibleFixtureOnly),
            (19, Decision::EligibleFixtureOnly),
            (20, Decision::OutsideWindow),
            (u64::MAX, Decision::OutsideWindow),
        ] {
            assert_eq!(
                evaluate(&k, Some(&g), FixtureRequest { now, ..r }),
                expected
            );
        }
    }
    #[test]
    fn invalid_windows() {
        let (k, g, r) = fixture();
        for expires_at in [0, 9, 10] {
            assert_eq!(
                evaluate(&k, Some(&Grant { expires_at, ..g }), r),
                Decision::InvalidWindow
            );
        }
    }
    #[test]
    fn presence_required() {
        let (k, g, r) = fixture();
        assert_eq!(
            evaluate(
                &k,
                Some(&g),
                FixtureRequest {
                    presence_fixture: false,
                    ..r
                }
            ),
            Decision::PresenceRequired
        );
    }
    #[test]
    fn optional_presence_fixture() {
        let (k, g, r) = fixture();
        assert_eq!(
            evaluate(
                &k,
                Some(&Grant {
                    requires_presence: false,
                    ..g
                }),
                FixtureRequest {
                    presence_fixture: false,
                    ..r
                }
            ),
            Decision::EligibleFixtureOnly
        );
    }
}
