//! Local synthetic one-use reservation model, not an authorization service.
use crate::{evaluate, Assurance, Decision, FixtureRequest, Grant, KeyMetadata, Operation, Scope};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug)]
pub struct ProviderObservation {
    pub scope: Scope,
    pub assurance: Assurance,
    pub operations: &'static [Operation],
    pub ready: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reservation {
    ReservedFixtureOnly,
    PolicyDenied(Decision),
    InvalidGrantId,
    UnknownGrant,
    InvalidCatalog,
    ProviderUnavailable,
    ProviderMismatch,
    ProviderUnsupported,
    AlreadySpent,
    LedgerFailure,
}

/// A trusted test-only directory, with trusted ancestors and no hostile
/// same-UID writer. The directory must already exist; never initialize or
/// repair it automatically. Snapshot rollback and power-loss resistance are
/// not established. Every existing marker, even partial, means spent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LedgerPin {
    pub device: u64,
    pub inode: u64,
}

/// Trusted test issuer snapshot. This is not authenticated or persistent.
/// IDs must never be reassigned across snapshots by the fixture issuer.
pub struct IssuedCatalog<'a> {
    entries: &'a [(u64, Grant)],
}
impl<'a> IssuedCatalog<'a> {
    pub fn new(entries: &'a [(u64, Grant)]) -> Result<Self, Reservation> {
        if entries.is_empty() || entries.len() > 1024 {
            return Err(Reservation::InvalidCatalog);
        }
        let mut ids = std::collections::BTreeSet::new();
        for (id, grant) in entries {
            if *id == 0 || !grant.scope.valid() || !ids.insert(*id) {
                return Err(Reservation::InvalidCatalog);
            }
        }
        Ok(Self { entries })
    }
    fn find(&self, id: u64) -> Option<&Grant> {
        self.entries
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, grant)| grant)
    }
}

pub struct FixtureLedger {
    path: PathBuf,
    dev: u64,
    ino: u64,
    directory: File,
}
impl FixtureLedger {
    pub fn open(path: &Path, pin: LedgerPin) -> Result<Self, Reservation> {
        let meta = fs::symlink_metadata(path).map_err(|_| Reservation::LedgerFailure)?;
        if !path.is_absolute()
            || !meta.is_dir()
            || meta.permissions().mode() & 0o7777 != 0o700
            || meta.dev() != pin.device
            || meta.ino() != pin.inode
        {
            return Err(Reservation::LedgerFailure);
        }
        // Pin the opened directory, not just its name. Recheck both identities
        // before accepting the handle. A trusted Linux procfs is required.
        let directory = File::open(path).map_err(|_| Reservation::LedgerFailure)?;
        let ledger = Self {
            path: path.to_owned(),
            dev: meta.dev(),
            ino: meta.ino(),
            directory,
        };
        ledger.check()?;
        Ok(ledger)
    }
    fn matches(&self, meta: &fs::Metadata) -> bool {
        meta.is_dir()
            && meta.permissions().mode() & 0o7777 == 0o700
            && meta.dev() == self.dev
            && meta.ino() == self.ino
    }
    fn anchored_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()))
    }
    fn check(&self) -> Result<(), Reservation> {
        let named = fs::symlink_metadata(&self.path).map_err(|_| Reservation::LedgerFailure)?;
        let opened = self
            .directory
            .metadata()
            .map_err(|_| Reservation::LedgerFailure)?;
        let anchored =
            fs::metadata(self.anchored_path()).map_err(|_| Reservation::LedgerFailure)?;
        if !self.matches(&named) || !self.matches(&opened) || !self.matches(&anchored) {
            return Err(Reservation::LedgerFailure);
        }
        Ok(())
    }
    fn consume(&self, id: u64) -> Reservation {
        self.consume_after_check(id, || {})
    }
    fn consume_after_check(&self, id: u64, before_create: impl FnOnce()) -> Reservation {
        if self.check().is_err() {
            return Reservation::LedgerFailure;
        }
        before_create();
        // Directory FD stays open. A rename after the preflight cannot redirect
        // marker creation to a replacement at the original pathname.
        let marker = self.anchored_path().join(format!("grant-{id:016x}.spent"));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(marker)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => return Reservation::AlreadySpent,
            Err(_) => return Reservation::LedgerFailure,
        };
        // Burn a marker on uncertainty, sync the pinned FD rather than reopening
        // the name, and reject a changed enrollment pathname.
        if file.write_all(b"synthetic-reserved-v1\n").is_err()
            || file.sync_all().is_err()
            || self.directory.sync_all().is_err()
            || self.check().is_err()
        {
            return Reservation::LedgerFailure;
        }
        Reservation::ReservedFixtureOnly
    }

    /// No actual crypto call follows this reservation. Every identity, ID,
    /// capability, time and presence value comes from trusted synthetic fixtures.
    /// Resolve a caller's ID only through the trusted fixture issuer snapshot.
    /// No caller-provided grant body is accepted by this public entry point.
    pub fn reserve_issued(
        &self,
        catalog: &IssuedCatalog<'_>,
        id: u64,
        key: &KeyMetadata,
        request: FixtureRequest,
        observation: Option<&ProviderObservation>,
    ) -> Reservation {
        let Some(grant) = catalog.find(id) else {
            return Reservation::UnknownGrant;
        };
        self.reserve(id, key, Some(grant), request, observation)
    }

    fn reserve(
        &self,
        id: u64,
        key: &KeyMetadata,
        grant: Option<&Grant>,
        request: FixtureRequest,
        observation: Option<&ProviderObservation>,
    ) -> Reservation {
        let decision = evaluate(key, grant, request);
        if decision != Decision::EligibleFixtureOnly {
            return Reservation::PolicyDenied(decision);
        }
        if id == 0 {
            return Reservation::InvalidGrantId;
        }
        let Some(provider) = observation else {
            return Reservation::ProviderUnavailable;
        };
        if !provider.ready {
            return Reservation::ProviderUnavailable;
        }
        if provider.scope != key.scope || provider.assurance != key.assurance {
            return Reservation::ProviderMismatch;
        }
        if !provider.operations.contains(&request.operation) {
            return Reservation::ProviderUnsupported;
        }
        self.consume(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::State;
    use std::os::unix::fs::{symlink, DirBuilderExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Sandbox(PathBuf, LedgerPin);
    impl Sandbox {
        fn new() -> Self {
            loop {
                let p = std::env::temp_dir().join(format!(
                    "gc-keyring-fixture-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::DirBuilder::new().mode(0o700).create(&p) {
                    Ok(()) => {
                        let m = fs::symlink_metadata(&p).unwrap();
                        return Self(
                            p,
                            LedgerPin {
                                device: m.dev(),
                                inode: m.ino(),
                            },
                        );
                    }
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("fixture directory: {e}"),
                }
            }
        }
        fn ledger(&self) -> FixtureLedger {
            FixtureLedger::open(&self.0, self.1).unwrap()
        }
    }
    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> (KeyMetadata, Grant, FixtureRequest, ProviderObservation) {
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
                supported: &[Operation::Sign],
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
            ProviderObservation {
                scope,
                assurance: Assurance::Platform,
                operations: &[Operation::Sign],
                ready: true,
            },
        )
    }
    #[test]
    fn restart_does_not_refund() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        assert_eq!(
            s.ledger().reserve(1, &k, Some(&g), r, Some(&p)),
            Reservation::ReservedFixtureOnly
        );
        assert_eq!(
            s.ledger().reserve(1, &k, Some(&g), r, Some(&p)),
            Reservation::AlreadySpent
        );
        assert_eq!(
            s.ledger().reserve(2, &k, Some(&g), r, Some(&p)),
            Reservation::ReservedFixtureOnly
        );
    }
    #[test]
    fn partial_marker_denied() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        File::create(s.0.join("grant-0000000000000001.spent")).unwrap();
        assert_eq!(
            s.ledger().reserve(1, &k, Some(&g), r, Some(&p)),
            Reservation::AlreadySpent
        );
    }
    #[test]
    fn symlink_marker_denied() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        symlink(
            s.0.join("missing"),
            s.0.join("grant-0000000000000001.spent"),
        )
        .unwrap();
        assert_eq!(
            s.ledger().reserve(1, &k, Some(&g), r, Some(&p)),
            Reservation::AlreadySpent
        );
        assert!(!s.0.join("missing").exists());
    }
    #[test]
    fn concurrent_reservation_only_one() {
        let s = Sandbox::new();
        let results = std::thread::scope(|t| {
            let threads: Vec<_> = (0..12)
                .map(|_| {
                    t.spawn(|| {
                        let (k, g, r, p) = fixture();
                        s.ledger().reserve(1, &k, Some(&g), r, Some(&p))
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            results
                .iter()
                .filter(|x| **x == Reservation::ReservedFixtureOnly)
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|x| **x == Reservation::AlreadySpent)
                .count(),
            11
        );
    }
    #[test]
    fn revocation_and_expiry_deny_before_consumption() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        let l = s.ledger();
        assert_eq!(
            l.reserve(1, &k, Some(&Grant { revoked: true, ..g }), r, Some(&p)),
            Reservation::PolicyDenied(Decision::RevokedGrant)
        );
        assert_eq!(
            l.reserve(1, &k, Some(&g), FixtureRequest { now: 20, ..r }, Some(&p)),
            Reservation::PolicyDenied(Decision::OutsideWindow)
        );
        assert_eq!(fs::read_dir(&s.0).unwrap().count(), 0);
    }
    #[test]
    fn provider_failure_and_substitution_never_consume() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        let l = s.ledger();
        assert_eq!(
            l.reserve(1, &k, Some(&g), r, None),
            Reservation::ProviderUnavailable
        );
        assert_eq!(
            l.reserve(
                1,
                &k,
                Some(&g),
                r,
                Some(&ProviderObservation { ready: false, ..p })
            ),
            Reservation::ProviderUnavailable
        );
        assert_eq!(
            l.reserve(
                1,
                &k,
                Some(&g),
                r,
                Some(&ProviderObservation {
                    assurance: Assurance::Software,
                    ..p
                })
            ),
            Reservation::ProviderMismatch
        );
        for scope in [
            Scope {
                provider: 9,
                ..p.scope
            },
            Scope {
                generation: 9,
                ..p.scope
            },
            Scope {
                tenant: 9,
                ..p.scope
            },
            Scope {
                principal: 9,
                ..p.scope
            },
            Scope { key: 9, ..p.scope },
        ] {
            assert_eq!(
                l.reserve(
                    1,
                    &k,
                    Some(&g),
                    r,
                    Some(&ProviderObservation { scope, ..p })
                ),
                Reservation::ProviderMismatch
            );
        }
        assert_eq!(
            l.reserve(
                1,
                &k,
                Some(&g),
                r,
                Some(&ProviderObservation {
                    operations: &[],
                    ..p
                })
            ),
            Reservation::ProviderUnsupported
        );
        assert_eq!(fs::read_dir(&s.0).unwrap().count(), 0);
    }
    #[test]
    fn rejects_zero_grant_id() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        assert_eq!(
            s.ledger().reserve(0, &k, Some(&g), r, Some(&p)),
            Reservation::InvalidGrantId
        );
    }
    #[test]
    fn missing_directory_not_recreated() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        let l = s.ledger();
        fs::remove_dir(&s.0).unwrap();
        assert_eq!(
            l.reserve(1, &k, Some(&g), r, Some(&p)),
            Reservation::LedgerFailure
        );
        assert!(!s.0.exists());
        assert!(FixtureLedger::open(&s.0, s.1).is_err());
    }
    #[test]
    fn directory_replacement_denied_for_existing_handle() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        let l = s.ledger();
        let moved = Sandbox::new();
        let old = moved.0.join("old");
        fs::rename(&s.0, &old).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&s.0).unwrap();
        assert_eq!(
            l.reserve(1, &k, Some(&g), r, Some(&p)),
            Reservation::LedgerFailure
        );
    }
    #[test]
    fn unsafe_directory_modes_and_links_denied() {
        let s = Sandbox::new();
        let link = s.0.join("link");
        symlink(&s.0, &link).unwrap();
        assert!(FixtureLedger::open(&link, s.1).is_err());
        fs::set_permissions(&s.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(FixtureLedger::open(&s.0, s.1).is_err());
    }
    #[test]
    fn issued_catalog_rejects_duplicate_zero_and_empty() {
        let (_, g, _, _) = fixture();
        for entries in [
            vec![],
            vec![(0, g)],
            vec![(1, g), (1, g)],
            vec![(
                1,
                Grant {
                    scope: Scope { key: 0, ..g.scope },
                    ..g
                },
            )],
        ] {
            assert!(matches!(
                IssuedCatalog::new(&entries),
                Err(Reservation::InvalidCatalog)
            ));
        }
        let entries = (1..=1025).map(|id| (id, g)).collect::<Vec<_>>();
        assert!(matches!(
            IssuedCatalog::new(&entries),
            Err(Reservation::InvalidCatalog)
        ));
    }
    #[test]
    fn unissued_id_cannot_refresh_spent_grant() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        let entries = [(1, g)];
        let c = IssuedCatalog::new(&entries).unwrap();
        let l = s.ledger();
        assert_eq!(
            l.reserve_issued(&c, 1, &k, r, Some(&p)),
            Reservation::ReservedFixtureOnly
        );
        assert_eq!(
            l.reserve_issued(&c, 2, &k, r, Some(&p)),
            Reservation::UnknownGrant
        );
        assert_eq!(
            l.reserve_issued(&c, 1, &k, r, Some(&p)),
            Reservation::AlreadySpent
        );
        assert_eq!(fs::read_dir(&s.0).unwrap().count(), 1);
    }
    #[test]
    fn catalog_binds_scope_and_revocation() {
        let s = Sandbox::new();
        let (k, g, r, p) = fixture();
        let l = s.ledger();
        let entries = [
            (
                1,
                Grant {
                    scope: Scope { key: 8, ..g.scope },
                    ..g
                },
            ),
            (2, Grant { revoked: true, ..g }),
        ];
        let c = IssuedCatalog::new(&entries).unwrap();
        assert_eq!(
            l.reserve_issued(&c, 1, &k, r, Some(&p)),
            Reservation::PolicyDenied(Decision::ScopeMismatch)
        );
        assert_eq!(
            l.reserve_issued(&c, 2, &k, r, Some(&p)),
            Reservation::PolicyDenied(Decision::RevokedGrant)
        );
        assert_eq!(fs::read_dir(&s.0).unwrap().count(), 0);
    }
    #[test]
    fn reopen_requires_retained_pin() {
        let s = Sandbox::new();
        let other = Sandbox::new();
        assert!(FixtureLedger::open(&other.0, s.1).is_err());
        assert!(FixtureLedger::open(
            &s.0,
            LedgerPin {
                device: s.1.device,
                inode: s.1.inode ^ 1
            }
        )
        .is_err());
        assert!(FixtureLedger::open(&s.0, s.1).is_ok());
    }
    #[test]
    fn replaced_directory_cannot_reopen_with_old_pin() {
        let s = Sandbox::new();
        let moved = Sandbox::new();
        let old = moved.0.join("old");
        fs::rename(&s.0, &old).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&s.0).unwrap();
        assert!(FixtureLedger::open(&s.0, s.1).is_err());
    }
    #[test]
    fn rename_during_reservation_cannot_redirect_marker() {
        let s = Sandbox::new();
        let moved = Sandbox::new();
        let old = moved.0.join("old");
        let l = s.ledger();
        assert_eq!(
            l.consume_after_check(77, || {
                fs::rename(&s.0, &old).unwrap();
                fs::DirBuilder::new().mode(0o700).create(&s.0).unwrap();
            }),
            Reservation::LedgerFailure
        );
        assert!(old.join("grant-000000000000004d.spent").is_file());
        assert_eq!(fs::read_dir(&s.0).unwrap().count(), 0);
        assert_eq!(l.consume(78), Reservation::LedgerFailure);
    }
    #[test]
    fn parent_rename_cannot_redirect_marker() {
        let parent = Sandbox::new();
        let moved = Sandbox::new();
        let path = parent.0.join("ledger");
        let old_parent = moved.0.join("old-parent");
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let m = fs::metadata(&path).unwrap();
        let l = FixtureLedger::open(
            &path,
            LedgerPin {
                device: m.dev(),
                inode: m.ino(),
            },
        )
        .unwrap();
        assert_eq!(
            l.consume_after_check(11, || {
                fs::rename(&parent.0, &old_parent).unwrap();
                fs::DirBuilder::new().mode(0o700).create(&parent.0).unwrap();
                fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            }),
            Reservation::LedgerFailure
        );
        assert!(old_parent
            .join("ledger/grant-000000000000000b.spent")
            .is_file());
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
    }
    #[test]
    fn directory_permission_change_after_preflight_burns_without_success() {
        let s = Sandbox::new();
        let l = s.ledger();
        assert_eq!(
            l.consume_after_check(9, || {
                fs::set_permissions(&s.0, fs::Permissions::from_mode(0o755)).unwrap();
            }),
            Reservation::LedgerFailure
        );
        fs::set_permissions(&s.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(l.consume(9), Reservation::AlreadySpent);
    }
}
