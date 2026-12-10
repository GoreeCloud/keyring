//! Test-only proposal for GoreeCloud Trust operation-ticket interoperability.
//! No real Vault, issuer, clock, identity, key operation or IPC is present.
use crate::reservation::{
    FixtureLedger, IssuedCatalog, LedgerPin, ProviderObservation, Reservation,
};
use crate::{Assurance, FixtureRequest, Grant, KeyMetadata, Operation, Scope, State};
use ring::{
    digest,
    signature::{self, Ed25519KeyPair, KeyPair},
};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const DOMAIN: &[u8] = b"goreecloud/trust/keyring-operation-ticket/v1\0";
const BODY: usize = DOMAIN.len() + 9 * 8 + 3 + 4 * 32;
const WIRE: usize = BODY + 64;
const MAX_LEASE: u64 = 300;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Context {
    audience: [u8; 32],
    policy: [u8; 32],
    request: [u8; 32],
    destination: [u8; 32],
}
#[derive(Clone, Copy)]
struct Ticket {
    epoch: u64,
    id: u64,
    grant: Grant,
    context: Context,
}
#[derive(Clone, Copy)]
struct Pin {
    issuer: [u8; 32],
    epoch: u64,
    context: Context,
    wire_hash: [u8; 32],
}

fn hash(b: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, b)
        .as_ref()
        .try_into()
        .unwrap()
}
fn operation(n: u8) -> Result<Operation, ()> {
    match n {
        1 => Ok(Operation::Sign),
        2 => Ok(Operation::Verify),
        3 => Ok(Operation::Wrap),
        4 => Ok(Operation::Unwrap),
        _ => Err(()),
    }
}
fn assurance(n: u8) -> Result<Assurance, ()> {
    match n {
        1 => Ok(Assurance::Software),
        2 => Ok(Assurance::Virtual),
        3 => Ok(Assurance::Platform),
        4 => Ok(Assurance::Dedicated),
        _ => Err(()),
    }
}
impl Ticket {
    fn canonical(self) -> Result<Vec<u8>, ()> {
        let g = self.grant;
        if self.epoch == 0
            || self.id == 0
            || !g.scope.valid()
            || g.revoked
            || g.expires_at
                .checked_sub(g.valid_from)
                .filter(|n| *n > 0 && *n <= MAX_LEASE)
                .is_none()
            || [
                self.context.audience,
                self.context.policy,
                self.context.request,
                self.context.destination,
            ]
            .contains(&[0; 32])
        {
            return Err(());
        }
        let op = match g.operation {
            Operation::Sign => 1,
            Operation::Verify => 2,
            Operation::Wrap => 3,
            Operation::Unwrap => 4,
            Operation::ExportPrivate => return Err(()),
        };
        let a = match g.required_assurance {
            Assurance::Software => 1,
            Assurance::Virtual => 2,
            Assurance::Platform => 3,
            Assurance::Dedicated => 4,
            Assurance::Unverified => return Err(()),
        };
        let mut b = DOMAIN.to_vec();
        let s = g.scope;
        for n in [
            self.epoch,
            self.id,
            s.tenant,
            s.principal,
            s.key,
            s.provider,
            s.generation,
            g.valid_from,
            g.expires_at,
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&[op, a, u8::from(g.requires_presence)]);
        for h in [
            self.context.audience,
            self.context.policy,
            self.context.request,
            self.context.destination,
        ] {
            b.extend_from_slice(&h);
        }
        Ok(b)
    }
    fn decode(b: &[u8]) -> Result<Self, ()> {
        if b.len() != BODY {
            return Err(());
        }
        let s = b.strip_prefix(DOMAIN).ok_or(())?;
        let number = |n: usize| u64::from_be_bytes(s[n * 8..n * 8 + 8].try_into().unwrap());
        let field = |n: usize| s[75 + n * 32..75 + (n + 1) * 32].try_into().unwrap();
        let presence = match s[74] {
            0 => false,
            1 => true,
            _ => return Err(()),
        };
        let t = Self {
            epoch: number(0),
            id: number(1),
            grant: Grant {
                scope: Scope {
                    tenant: number(2),
                    principal: number(3),
                    key: number(4),
                    provider: number(5),
                    generation: number(6),
                },
                valid_from: number(7),
                expires_at: number(8),
                operation: operation(s[72])?,
                required_assurance: assurance(s[73])?,
                requires_presence: presence,
                revoked: false,
            },
            context: Context {
                audience: field(0),
                policy: field(1),
                request: field(2),
                destination: field(3),
            },
        };
        if t.canonical()? != b {
            return Err(());
        }
        Ok(t)
    }
}
// The caller supplies independently retained, current fixture pin and exact
// observed request context. The ticket cannot select its issuer or audience.
fn authenticate(wire: &[u8], pin: &Pin, observed: Context) -> Result<Ticket, ()> {
    if wire.len() != WIRE
        || hash(wire) != pin.wire_hash
        || observed != pin.context
        || pin.issuer == [0; 32]
    {
        return Err(());
    }
    let t = Ticket::decode(&wire[..BODY])?;
    if t.epoch != pin.epoch || t.context != pin.context {
        return Err(());
    }
    signature::UnparsedPublicKey::new(&signature::ED25519, pin.issuer)
        .verify(&wire[..BODY], &wire[BODY..])
        .map_err(|_| ())?;
    Ok(t)
}
fn reserve(
    wire: &[u8],
    pin: &Pin,
    observed: Context,
    ledger: &FixtureLedger,
    key: &KeyMetadata,
    request: FixtureRequest,
    provider: &ProviderObservation,
) -> Result<Reservation, ()> {
    let t = authenticate(wire, pin, observed)?;
    let entries = [(t.id, t.grant)];
    let catalog = IssuedCatalog::new(&entries).map_err(|_| ())?;
    Ok(ledger.reserve_issued(&catalog, t.id, key, request, Some(provider)))
}
fn sign(t: Ticket, key: &Ed25519KeyPair) -> Vec<u8> {
    let mut b = t.canonical().unwrap();
    b.extend_from_slice(key.sign(&b).as_ref());
    b
}
fn issuer() -> Ed25519KeyPair {
    let rng = ring::rand::SystemRandom::new();
    let p = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    Ed25519KeyPair::from_pkcs8(p.as_ref()).unwrap()
}
fn pin(t: Ticket, wire: &[u8], key: &Ed25519KeyPair) -> Pin {
    Pin {
        issuer: key.public_key().as_ref().try_into().unwrap(),
        epoch: t.epoch,
        context: t.context,
        wire_hash: hash(wire),
    }
}
fn fixture() -> (Ticket, KeyMetadata, FixtureRequest, ProviderObservation) {
    let scope = Scope {
        tenant: 1,
        principal: 2,
        key: 3,
        provider: 4,
        generation: 5,
    };
    let ticket = Ticket {
        epoch: 1,
        id: 42,
        grant: Grant {
            scope,
            operation: Operation::Sign,
            required_assurance: Assurance::Platform,
            valid_from: 10,
            expires_at: 20,
            requires_presence: true,
            revoked: false,
        },
        context: Context {
            audience: [1; 32],
            policy: [2; 32],
            request: [3; 32],
            destination: [4; 32],
        },
    };
    (
        ticket,
        KeyMetadata {
            scope,
            assurance: Assurance::Platform,
            state: State::Active,
            supported: &[Operation::Sign],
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
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Sandbox(PathBuf, LedgerPin);
impl Sandbox {
    fn new() -> Self {
        loop {
            let p = std::env::temp_dir().join(format!(
                "gc-trust-fixture-{}-{}",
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
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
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
#[test]
fn approved_ticket_reserves_only_once_across_reopen() {
    let (t, k, r, p) = fixture();
    let i = issuer();
    let w = sign(t, &i);
    let a = pin(t, &w, &i);
    let s = Sandbox::new();
    assert_eq!(
        reserve(&w, &a, t.context, &s.ledger(), &k, r, &p),
        Ok(Reservation::ReservedFixtureOnly)
    );
    assert_eq!(
        reserve(&w, &a, t.context, &s.ledger(), &k, r, &p),
        Ok(Reservation::AlreadySpent)
    );
}
#[test]
fn each_context_field_is_bound_before_reservation() {
    let (t, k, r, p) = fixture();
    let i = issuer();
    let w = sign(t, &i);
    let a = pin(t, &w, &i);
    let s = Sandbox::new();
    for n in 0..4 {
        let mut c = t.context;
        match n {
            0 => c.audience[0] ^= 1,
            1 => c.policy[0] ^= 1,
            2 => c.request[0] ^= 1,
            _ => c.destination[0] ^= 1,
        }
        assert!(reserve(&w, &a, c, &s.ledger(), &k, r, &p).is_err());
    }
    assert_eq!(fs::read_dir(&s.0).unwrap().count(), 0);
}
#[test]
fn invalid_signer_stale_epoch_and_every_wire_mutation_denied() {
    let (t, _, _, _) = fixture();
    let i = issuer();
    let w = sign(t, &i);
    let a = pin(t, &w, &i);
    let wrong = sign(t, &issuer());
    let wrong_pin = Pin {
        wire_hash: hash(&wrong),
        ..a
    };
    assert!(authenticate(&wrong, &wrong_pin, t.context).is_err());
    assert!(authenticate(&w, &Pin { epoch: 2, ..a }, t.context).is_err());
    for n in 0..w.len() {
        let mut b = w.clone();
        b[n] ^= 1;
        assert!(authenticate(&b, &a, t.context).is_err());
    }
    for n in 0..w.len() {
        assert!(authenticate(&w[..n], &a, t.context).is_err());
    }
    let mut extra = w.clone();
    extra.push(0);
    assert!(authenticate(&extra, &a, t.context).is_err());
}
#[test]
fn valid_signature_cannot_override_retained_ticket_hash_or_reuse_id() {
    let (t, k, r, p) = fixture();
    let i = issuer();
    let w = sign(t, &i);
    let a = pin(t, &w, &i);
    let s = Sandbox::new();
    let mut alt = t;
    alt.context.request = [7; 32];
    let changed = sign(alt, &i);
    assert!(authenticate(&changed, &a, alt.context).is_err());
    assert_eq!(
        reserve(&w, &a, t.context, &s.ledger(), &k, r, &p),
        Ok(Reservation::ReservedFixtureOnly)
    );
    let b = pin(alt, &changed, &i);
    assert_eq!(
        reserve(&changed, &b, alt.context, &s.ledger(), &k, r, &p),
        Ok(Reservation::AlreadySpent)
    );
}
#[test]
fn provider_policy_time_and_presence_denials_do_not_consume() {
    let (t, k, r, p) = fixture();
    let i = issuer();
    let w = sign(t, &i);
    let a = pin(t, &w, &i);
    let s = Sandbox::new();
    let mut bad = r;
    bad.now = 20;
    assert!(matches!(
        reserve(&w, &a, t.context, &s.ledger(), &k, bad, &p),
        Ok(Reservation::PolicyDenied(_))
    ));
    bad = r;
    bad.presence_fixture = false;
    assert!(matches!(
        reserve(&w, &a, t.context, &s.ledger(), &k, bad, &p),
        Ok(Reservation::PolicyDenied(_))
    ));
    bad = r;
    bad.scope.generation += 1;
    assert!(matches!(
        reserve(&w, &a, t.context, &s.ledger(), &k, bad, &p),
        Ok(Reservation::PolicyDenied(_))
    ));
    let mut provider = p;
    provider.ready = false;
    assert_eq!(
        reserve(&w, &a, t.context, &s.ledger(), &k, r, &provider),
        Ok(Reservation::ProviderUnavailable)
    );
    assert_eq!(fs::read_dir(&s.0).unwrap().count(), 0);
    assert_eq!(
        reserve(&w, &a, t.context, &s.ledger(), &k, r, &p),
        Ok(Reservation::ReservedFixtureOnly)
    );
}
#[test]
fn invalid_canonical_fields_and_forbidden_export_rejected() {
    let (t, _, _, _) = fixture();
    let mut bad = t;
    bad.grant.operation = Operation::ExportPrivate;
    assert!(bad.canonical().is_err());
    bad = t;
    bad.grant.required_assurance = Assurance::Unverified;
    assert!(bad.canonical().is_err());
    bad = t;
    bad.grant.revoked = true;
    assert!(bad.canonical().is_err());
    bad = t;
    bad.grant.expires_at = 311;
    assert!(bad.canonical().is_err());
    bad = t;
    bad.id = 0;
    assert!(bad.canonical().is_err());
    let mut b = t.canonical().unwrap();
    b[DOMAIN.len() + 74] = 2;
    assert!(Ticket::decode(&b).is_err());
}
#[test]
fn independent_python_signed_public_vector_verifies() {
    fn hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    let mut lines = include_str!("../tests/fixtures/trust-ticket-v1.hex").lines();
    let public = hex(lines.next().unwrap());
    let wire = hex(lines.next().unwrap());
    assert!(lines.next().is_none());
    let (t, k, r, p) = fixture();
    let a = Pin {
        issuer: public.try_into().unwrap(),
        epoch: t.epoch,
        context: t.context,
        wire_hash: hash(&wire),
    };
    assert_eq!(
        authenticate(&wire, &a, t.context)
            .unwrap()
            .canonical()
            .unwrap(),
        t.canonical().unwrap()
    );
    let s = Sandbox::new();
    assert_eq!(
        reserve(&wire, &a, t.context, &s.ledger(), &k, r, &p),
        Ok(Reservation::ReservedFixtureOnly)
    );
}

mod authority {
    use super::*;

    const STATUS_DOMAIN: &[u8] = b"goreecloud/trust/issuer-status/v1\0";
    const MAX_REVOKED: usize = 64;
    const HEADER: usize = STATUS_DOMAIN.len() + 5 * 8 + 65 + 8;
    const MAX_STATUS: usize = HEADER + MAX_REVOKED * 8 + 64;
    const MAX_FRESHNESS: u64 = 60;

    #[derive(Clone)]
    struct Status {
        sequence: u64,
        epoch: u64,
        tenant: u64,
        start: u64,
        end: u64,
        issuer: [u8; 32],
        audience: [u8; 32],
        active: bool,
        revoked: Vec<u64>,
    }
    #[derive(Clone, Copy)]
    struct StatusPin {
        root: [u8; 32],
        sequence: u64,
        digest: [u8; 32],
    }

    impl Status {
        fn body(&self) -> Result<Vec<u8>, ()> {
            if self.sequence == 0
                || self.epoch == 0
                || self.tenant == 0
                || self.issuer == [0; 32]
                || self.audience == [0; 32]
                || self
                    .end
                    .checked_sub(self.start)
                    .filter(|n| *n > 0 && *n <= MAX_FRESHNESS)
                    .is_none()
                || self.revoked.len() > MAX_REVOKED
                || self.revoked.contains(&0)
                || self.revoked.windows(2).any(|p| p[0] >= p[1])
            {
                return Err(());
            }
            let mut b = STATUS_DOMAIN.to_vec();
            for n in [self.sequence, self.epoch, self.tenant, self.start, self.end] {
                b.extend_from_slice(&n.to_be_bytes());
            }
            b.extend_from_slice(&self.issuer);
            b.extend_from_slice(&self.audience);
            b.push(u8::from(self.active));
            b.extend_from_slice(&(self.revoked.len() as u64).to_be_bytes());
            for id in &self.revoked {
                b.extend_from_slice(&id.to_be_bytes());
            }
            Ok(b)
        }

        fn decode(body: &[u8]) -> Result<Self, ()> {
            if body.len() < HEADER || body.len() > MAX_STATUS - 64 {
                return Err(());
            }
            let raw = body.strip_prefix(STATUS_DOMAIN).ok_or(())?;
            let n = |offset: usize| u64::from_be_bytes(raw[offset..offset + 8].try_into().unwrap());
            let count = usize::try_from(n(105)).map_err(|_| ())?;
            if count > MAX_REVOKED || raw.len() != 113 + count * 8 {
                return Err(());
            }
            let active = match raw[104] {
                0 => false,
                1 => true,
                _ => return Err(()),
            };
            let status = Self {
                sequence: n(0),
                epoch: n(8),
                tenant: n(16),
                start: n(24),
                end: n(32),
                issuer: raw[40..72].try_into().unwrap(),
                audience: raw[72..104].try_into().unwrap(),
                active,
                revoked: (0..count).map(|i| n(113 + i * 8)).collect(),
            };
            if status.body()? != body {
                return Err(());
            }
            Ok(status)
        }
    }

    fn authenticate_status(wire: &[u8], pin: StatusPin, now: u64) -> Result<Status, ()> {
        if !(HEADER + 64..=MAX_STATUS).contains(&wire.len())
            || pin.root == [0; 32]
            || hash(wire) != pin.digest
        {
            return Err(());
        }
        let (body, sig) = wire.split_at(wire.len() - 64);
        let s = Status::decode(body)?;
        if s.sequence != pin.sequence
            || s.issuer == pin.root
            || !s.active
            || !(s.start <= now && now < s.end)
        {
            return Err(());
        }
        signature::UnparsedPublicKey::new(&signature::ED25519, pin.root)
            .verify(body, sig)
            .map_err(|_| ())?;
        Ok(s)
    }

    struct Admission<'a> {
        status: &'a [u8],
        authority: StatusPin,
        ticket: &'a [u8],
        ticket_pin: &'a Pin,
        observed: Context,
    }

    fn reserve_current(
        a: Admission<'_>,
        ledger: &FixtureLedger,
        key: &KeyMetadata,
        request: FixtureRequest,
        provider: &ProviderObservation,
    ) -> Result<Reservation, ()> {
        let s = authenticate_status(a.status, a.authority, request.now)?;
        let t = authenticate(a.ticket, a.ticket_pin, a.observed)?;
        if a.ticket_pin.issuer != s.issuer
            || t.epoch != s.epoch
            || t.grant.scope.tenant != s.tenant
            || t.context.audience != s.audience
            || s.revoked.binary_search(&t.id).is_ok()
        {
            return Err(());
        }
        reserve(
            a.ticket,
            a.ticket_pin,
            a.observed,
            ledger,
            key,
            request,
            provider,
        )
    }

    fn status(t: Ticket, i: &Ed25519KeyPair) -> Status {
        Status {
            sequence: 1,
            epoch: t.epoch,
            tenant: t.grant.scope.tenant,
            start: 10,
            end: 30,
            issuer: i.public_key().as_ref().try_into().unwrap(),
            audience: t.context.audience,
            active: true,
            revoked: vec![],
        }
    }
    fn signed(s: &Status, root: &Ed25519KeyPair) -> (Vec<u8>, StatusPin) {
        let mut b = s.body().unwrap();
        b.extend_from_slice(root.sign(&b).as_ref());
        let p = StatusPin {
            root: root.public_key().as_ref().try_into().unwrap(),
            sequence: s.sequence,
            digest: hash(&b),
        };
        (b, p)
    }
    struct Case {
        t: Ticket,
        k: KeyMetadata,
        r: FixtureRequest,
        p: ProviderObservation,
        root: Ed25519KeyPair,
        issuer: Ed25519KeyPair,
        wire: Vec<u8>,
        pin: Pin,
        dir: Sandbox,
    }
    impl Case {
        fn new() -> Self {
            let (t, k, r, p) = fixture();
            let root = issuer();
            let i = issuer();
            let wire = sign(t, &i);
            let pin = pin(t, &wire, &i);
            Self {
                t,
                k,
                r,
                p,
                root,
                issuer: i,
                wire,
                pin,
                dir: Sandbox::new(),
            }
        }
        fn status(&self) -> Status {
            status(self.t, &self.issuer)
        }
        fn check(&self, wire: &[u8], pin: StatusPin) -> Result<Reservation, ()> {
            reserve_current(
                Admission {
                    status: wire,
                    authority: pin,
                    ticket: &self.wire,
                    ticket_pin: &self.pin,
                    observed: self.t.context,
                },
                &self.dir.ledger(),
                &self.k,
                self.r,
                &self.p,
            )
        }
        fn empty(&self) {
            assert_eq!(fs::read_dir(&self.dir.0).unwrap().count(), 0);
        }
    }
    #[test]
    fn current_enrolled_issuer_reserves_once() {
        let c = Case::new();
        let (w, p) = signed(&c.status(), &c.root);
        assert_eq!(c.check(&w, p), Ok(Reservation::ReservedFixtureOnly));
        assert_eq!(c.check(&w, p), Ok(Reservation::AlreadySpent));
    }
    #[test]
    fn revoked_issuer_and_revoked_ticket_deny_before_consumption() {
        let c = Case::new();
        let mut s = c.status();
        s.active = false;
        let (w, p) = signed(&s, &c.root);
        assert!(c.check(&w, p).is_err());
        s.active = true;
        s.revoked = vec![1, c.t.id, 99];
        let (w, p) = signed(&s, &c.root);
        assert!(c.check(&w, p).is_err());
        c.empty();
    }
    #[test]
    fn stale_status_and_validly_signed_equivocation_denied() {
        let c = Case::new();
        let mut s = c.status();
        let (old, _) = signed(&s, &c.root);
        s.sequence += 1;
        s.revoked = vec![c.t.id];
        let (new, p) = signed(&s, &c.root);
        assert!(c.check(&old, p).is_err());
        assert!(c.check(&new, p).is_err());
        s.revoked.clear();
        let (fork, _) = signed(&s, &c.root);
        assert!(c.check(&fork, p).is_err());
        c.empty();
    }
    #[test]
    fn issuer_epoch_scope_and_audience_substitution_denied() {
        let c = Case::new();
        let mut s = c.status();
        s.issuer = issuer().public_key().as_ref().try_into().unwrap();
        let (w, p) = signed(&s, &c.root);
        assert!(c.check(&w, p).is_err());
        s = c.status();
        s.epoch += 1;
        let (w, p) = signed(&s, &c.root);
        assert!(c.check(&w, p).is_err());
        s = c.status();
        s.tenant += 1;
        let (w, p) = signed(&s, &c.root);
        assert!(c.check(&w, p).is_err());
        s = c.status();
        s.audience = [8; 32];
        let (w, p) = signed(&s, &c.root);
        assert!(c.check(&w, p).is_err());
        c.empty();
    }
    #[test]
    fn wrong_root_role_collision_and_status_mutation_denied() {
        let c = Case::new();
        let (w, p) = signed(&c.status(), &c.root);
        let (wrong, _) = signed(&c.status(), &issuer());
        assert!(c
            .check(
                &wrong,
                StatusPin {
                    digest: hash(&wrong),
                    ..p
                }
            )
            .is_err());
        let (wrong, p2) = signed(&c.status(), &c.issuer);
        assert!(c.check(&wrong, p2).is_err());
        for i in 0..w.len() {
            let mut b = w.clone();
            b[i] ^= 1;
            assert!(c.check(&b, p).is_err());
        }
        for i in 0..w.len() {
            assert!(c.check(&w[..i], p).is_err());
        }
        c.empty();
    }
    #[test]
    fn freshness_and_revocation_inventory_bounds() {
        let c = Case::new();
        let mut s = c.status();
        let (w, p) = signed(&s, &c.root);
        assert!(authenticate_status(&w, p, 9).is_err());
        assert!(authenticate_status(&w, p, 10).is_ok());
        assert!(authenticate_status(&w, p, 30).is_err());
        s.end = 71;
        assert!(s.body().is_err());
        s.end = 30;
        for bad in [vec![0], vec![2, 1], vec![2, 2], (1..=65).collect()] {
            s.revoked = bad;
            assert!(s.body().is_err());
        }
        s.revoked = (100..164).collect();
        let (w, p) = signed(&s, &c.root);
        assert_eq!(w.len(), MAX_STATUS);
        assert!(c.check(&w, p).is_ok());
    }
    #[cfg(target_arch = "x86_64")]
    mod history {
        use super::*;
        use std::fs::{File, OpenOptions};
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        use std::path::Path;

        const LINK: &[u8] = b"goreecloud/trust/issuer-status-history/v1\0";
        const MAX_HISTORY: u64 = 64;
        const MAX_RECORD: usize = LINK.len() + 32 + MAX_STATUS + 64;
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct Head {
            sequence: u64,
            digest: [u8; 32],
        }
        struct History {
            path: PathBuf,
            fd: File,
            pin: LedgerPin,
            root: [u8; 32],
            genesis: [u8; 32],
        }
        impl History {
            fn open(
                path: &Path,
                pin: LedgerPin,
                root: [u8; 32],
                genesis: [u8; 32],
            ) -> Result<Self, ()> {
                if !path.is_absolute() || root == [0; 32] || genesis == [0; 32] {
                    return Err(());
                }
                // Linux x86_64: O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK.
                let fd = OpenOptions::new()
                    .read(true)
                    .custom_flags(65536 | 131072 | 2048)
                    .open(path)
                    .map_err(|_| ())?;
                let h = Self {
                    path: path.to_path_buf(),
                    fd,
                    pin,
                    root,
                    genesis,
                };
                h.check()?;
                Ok(h)
            }
            fn anchored(&self) -> PathBuf {
                PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd()))
            }
            fn check(&self) -> Result<(), ()> {
                for m in [
                    self.fd.metadata(),
                    fs::symlink_metadata(&self.path),
                    fs::metadata(self.anchored()),
                ] {
                    let m = m.map_err(|_| ())?;
                    if !m.is_dir()
                        || m.mode() & 0o7777 != 0o700
                        || m.dev() != self.pin.device
                        || m.ino() != self.pin.inode
                    {
                        return Err(());
                    }
                }
                Ok(())
            }
            fn slot(&self, n: u64) -> PathBuf {
                self.anchored().join(format!("status-{n:016x}.bin"))
            }
            fn inventory(&self, count: u64) -> Result<(), ()> {
                if count > MAX_HISTORY {
                    return Err(());
                }
                self.check()?;
                let mut seen = std::collections::BTreeSet::new();
                for e in fs::read_dir(self.anchored()).map_err(|_| ())? {
                    if seen.len() >= count as usize {
                        return Err(());
                    }
                    let n = e
                        .map_err(|_| ())?
                        .file_name()
                        .into_string()
                        .map_err(|_| ())?;
                    let hex = n
                        .strip_prefix("status-")
                        .and_then(|v| v.strip_suffix(".bin"))
                        .ok_or(())?;
                    let i = u64::from_str_radix(hex, 16).map_err(|_| ())?;
                    if i == 0 || i > count || format!("{i:016x}") != hex || !seen.insert(i) {
                        return Err(());
                    }
                }
                if seen.len() != count as usize {
                    return Err(());
                }
                self.check()
            }
            fn read(&self, n: u64) -> Result<Vec<u8>, ()> {
                self.check()?;
                let path = self.slot(n);
                let f = OpenOptions::new()
                    .read(true)
                    .custom_flags(131072 | 2048)
                    .open(&path)
                    .map_err(|_| ())?;
                let m = f.metadata().map_err(|_| ())?;
                if !m.is_file()
                    || m.mode() & 0o7777 != 0o600
                    || m.nlink() != 1
                    || m.uid() != self.fd.metadata().map_err(|_| ())?.uid()
                    || m.len() > MAX_RECORD as u64
                {
                    return Err(());
                }
                let mut b = Vec::new();
                (&f).take((MAX_RECORD + 1) as u64)
                    .read_to_end(&mut b)
                    .map_err(|_| ())?;
                let same = |x: &fs::Metadata| {
                    x.is_file()
                        && x.dev() == m.dev()
                        && x.ino() == m.ino()
                        && x.mode() == m.mode()
                        && x.uid() == m.uid()
                        && x.nlink() == 1
                        && x.len() == m.len()
                        && x.mtime() == m.mtime()
                        && x.mtime_nsec() == m.mtime_nsec()
                        && x.ctime() == m.ctime()
                        && x.ctime_nsec() == m.ctime_nsec()
                };
                if b.len() as u64 != m.len()
                    || !same(&f.metadata().map_err(|_| ())?)
                    || !same(&fs::symlink_metadata(path).map_err(|_| ())?)
                {
                    return Err(());
                }
                self.check()?;
                Ok(b)
            }
            fn decode_status(&self, wire: &[u8]) -> Result<Status, ()> {
                if !(HEADER + 64..=MAX_STATUS).contains(&wire.len()) {
                    return Err(());
                }
                let (body, sig) = wire.split_at(wire.len() - 64);
                let s = Status::decode(body)?;
                if s.issuer == self.root {
                    return Err(());
                }
                signature::UnparsedPublicKey::new(&signature::ED25519, self.root)
                    .verify(body, sig)
                    .map_err(|_| ())?;
                Ok(s)
            }
            fn transition(prior: &Status, next: &Status) -> Result<(), ()> {
                if prior.sequence.checked_add(1) != Some(next.sequence)
                    || (prior.epoch, prior.tenant, prior.issuer, prior.audience)
                        != (next.epoch, next.tenant, next.issuer, next.audience)
                    || next.start < prior.start
                    || (!prior.active && next.active)
                    || prior
                        .revoked
                        .iter()
                        .any(|id| next.revoked.binary_search(id).is_err())
                {
                    return Err(());
                }
                Ok(())
            }
            fn verify_link<'a>(
                &self,
                record: &'a [u8],
                previous: [u8; 32],
            ) -> Result<&'a [u8], ()> {
                if !(LINK.len() + 32 + HEADER + 128..=MAX_RECORD).contains(&record.len()) {
                    return Err(());
                }
                let (body, sig) = record
                    .split_at_checked(record.len().checked_sub(64).ok_or(())?)
                    .ok_or(())?;
                let rest = body.strip_prefix(LINK).ok_or(())?;
                let (prev, wire) = rest.split_at_checked(32).ok_or(())?;
                if prev != previous {
                    return Err(());
                }
                signature::UnparsedPublicKey::new(&signature::ED25519, self.root)
                    .verify(body, sig)
                    .map_err(|_| ())?;
                Ok(wire)
            }
            fn reconstruct(&self, head: Head) -> Result<Option<(Status, Vec<u8>)>, ()> {
                self.inventory(head.sequence)?;
                let mut previous = self.genesis;
                let mut current: Option<(Status, Vec<u8>)> = None;
                for n in 1..=head.sequence {
                    let record = self.read(n)?;
                    let wire = self.verify_link(&record, previous)?;
                    let s = self.decode_status(wire)?;
                    if s.sequence != n {
                        return Err(());
                    }
                    if let Some((prior, _)) = &current {
                        Self::transition(prior, &s)?;
                    } else if hash(wire) != self.genesis {
                        return Err(());
                    }
                    current = Some((s, wire.to_vec()));
                    previous = hash(&record);
                }
                if previous != head.digest {
                    return Err(());
                }
                self.inventory(head.sequence)?;
                Ok(current)
            }
            fn current(&self, head: Head, now: u64) -> Result<(Vec<u8>, StatusPin), ()> {
                let (s, wire) = self.reconstruct(head)?.ok_or(())?;
                let pin = StatusPin {
                    root: self.root,
                    sequence: s.sequence,
                    digest: hash(&wire),
                };
                authenticate_status(&wire, pin, now)?;
                Ok((wire, pin))
            }
            fn append(
                &self,
                head: Head,
                wire: &[u8],
                now: u64,
                root: &Ed25519KeyPair,
            ) -> Result<Head, ()> {
                self.append_with(head, wire, now, root, |f, b| f.write_all(b).map_err(|_| ()))
            }
            fn append_with(
                &self,
                head: Head,
                wire: &[u8],
                now: u64,
                root: &Ed25519KeyPair,
                write: impl FnOnce(&mut File, &[u8]) -> Result<(), ()>,
            ) -> Result<Head, ()> {
                if root.public_key().as_ref() != self.root {
                    return Err(());
                }
                let current = self.reconstruct(head)?;
                let s = self.decode_status(wire)?;
                if head.sequence.checked_add(1) != Some(s.sequence)
                    || s.sequence > MAX_HISTORY
                    || !(s.start <= now && now < s.end)
                {
                    return Err(());
                }
                if let Some((prior, _)) = current {
                    Self::transition(&prior, &s)?;
                } else if hash(wire) != self.genesis {
                    return Err(());
                }
                let mut b = LINK.to_vec();
                b.extend_from_slice(&head.digest);
                b.extend_from_slice(wire);
                b.extend_from_slice(root.sign(&b).as_ref());
                self.reconstruct(head)?;
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(self.slot(s.sequence))
                    .map_err(|_| ())?;
                write(&mut f, &b)?;
                f.sync_all().map_err(|_| ())?;
                self.fd.sync_all().map_err(|_| ())?;
                let next = Head {
                    sequence: s.sequence,
                    digest: hash(&b),
                };
                self.reconstruct(next)?;
                Ok(next)
            }
            fn reserve_at(&self, head: Head, c: &Case) -> Result<Reservation, ()> {
                if (self.pin.device, self.pin.inode) == (c.dir.1.device, c.dir.1.inode) {
                    return Err(());
                }
                let (wire, pin) = self.current(head, c.r.now)?;
                c.check(&wire, pin)
            }
        }
        fn init(c: &Case, dir: &Sandbox) -> (History, Head, Vec<u8>) {
            let (w, p) = signed(&c.status(), &c.root);
            let h = History::open(&dir.0, dir.1, p.root, p.digest).unwrap();
            (
                h,
                Head {
                    sequence: 0,
                    digest: p.digest,
                },
                w,
            )
        }
        #[test]
        fn history_reopens_and_denies_previous_pin_after_revocation() {
            let c = Case::new();
            let dir = Sandbox::new();
            let (h, zero, w) = init(&c, &dir);
            let one = h.append(zero, &w, 15, &c.root).unwrap();
            let mut s = c.status();
            s.sequence = 2;
            s.revoked = vec![c.t.id];
            let (w, _) = signed(&s, &c.root);
            let two = h.append(one, &w, 15, &c.root).unwrap();
            let reopened = History::open(&dir.0, dir.1, h.root, h.genesis).unwrap();
            assert!(reopened.reserve_at(one, &c).is_err());
            assert!(reopened.reserve_at(two, &c).is_err());
            c.empty();
            assert_eq!(
                reopened.reconstruct(two).unwrap().unwrap().0.revoked,
                vec![c.t.id]
            );
        }
        #[test]
        fn history_prevents_revocation_removal_and_reactivation() {
            let c = Case::new();
            let dir = Sandbox::new();
            let (h, zero, w) = init(&c, &dir);
            let one = h.append(zero, &w, 15, &c.root).unwrap();
            let mut s = c.status();
            s.sequence = 2;
            s.revoked = vec![42];
            s.active = false;
            let (w, _) = signed(&s, &c.root);
            let two = h.append(one, &w, 15, &c.root).unwrap();
            s.sequence = 3;
            s.active = true;
            let (w, _) = signed(&s, &c.root);
            assert!(h.append(two, &w, 15, &c.root).is_err());
            s.active = false;
            s.revoked.clear();
            let (w, _) = signed(&s, &c.root);
            assert!(h.append(two, &w, 15, &c.root).is_err());
            assert!(h.current(two, 15).is_err());
            assert!(h.reconstruct(two).is_ok());
        }
        #[test]
        fn history_rejects_scope_skip_fork_and_time_regression() {
            let c = Case::new();
            let dir = Sandbox::new();
            let (h, zero, w) = init(&c, &dir);
            let one = h.append(zero, &w, 15, &c.root).unwrap();
            let mut s = c.status();
            s.sequence = 3;
            let (w, _) = signed(&s, &c.root);
            assert!(h.append(one, &w, 15, &c.root).is_err());
            s.sequence = 2;
            s.start = 9;
            let (w, _) = signed(&s, &c.root);
            assert!(h.append(one, &w, 15, &c.root).is_err());
            s.start = 10;
            s.epoch = 2;
            let (w, _) = signed(&s, &c.root);
            assert!(h.append(one, &w, 15, &c.root).is_err());
            s.epoch = 1;
            s.tenant = 2;
            let (w, _) = signed(&s, &c.root);
            assert!(h.append(one, &w, 15, &c.root).is_err());
            s.tenant = c.t.grant.scope.tenant;
            s.audience = [8; 32];
            let (w, _) = signed(&s, &c.root);
            assert!(h.append(one, &w, 15, &c.root).is_err());
            assert!(h.current(one, 15).is_ok());
            assert!(h.append(zero, &w, 15, &c.root).is_err());
        }
        #[test]
        fn history_partial_write_and_wrong_authority_fail_closed() {
            let c = Case::new();
            let dir = Sandbox::new();
            let (h, zero, w) = init(&c, &dir);
            assert!(h.append(zero, &w, 15, &issuer()).is_err());
            assert!(h
                .append_with(zero, &w, 15, &c.root, |f, b| {
                    f.write_all(&b[..16]).unwrap();
                    f.sync_all().unwrap();
                    Err(())
                })
                .is_err());
            assert!(h.reconstruct(zero).is_err());
            assert!(h.append(zero, &w, 15, &c.root).is_err());
        }
        #[test]
        fn history_tampering_and_missing_slots_deny() {
            let c = Case::new();
            let dir = Sandbox::new();
            let (h, zero, w) = init(&c, &dir);
            let one = h.append(zero, &w, 15, &c.root).unwrap();
            let mut b = fs::read(h.slot(1)).unwrap();
            let n = b.len() - 1;
            b[n] ^= 1;
            fs::write(h.slot(1), b).unwrap();
            assert!(h.current(one, 15).is_err());
            fs::remove_file(h.slot(1)).unwrap();
            assert!(h.current(one, 15).is_err());
        }
        #[test]
        fn history_competing_publications_one_winner() {
            let c = Case::new();
            let dir = Sandbox::new();
            let (h, zero, w) = init(&c, &dir);
            let one = h.append(zero, &w, 15, &c.root).unwrap();
            let mut a = c.status();
            a.sequence = 2;
            a.revoked = vec![42];
            let (aw, _) = signed(&a, &c.root);
            a.active = false;
            let (bw, _) = signed(&a, &c.root);
            let wins = std::thread::scope(|t| {
                let x = t.spawn(|| h.append(one, &aw, 15, &c.root));
                let y = t.spawn(|| h.append(one, &bw, 15, &c.root));
                [x.join().unwrap(), y.join().unwrap()]
            })
            .into_iter()
            .filter_map(Result::ok)
            .collect::<Vec<_>>();
            assert_eq!(wins.len(), 1);
            assert!(h.reconstruct(wins[0]).is_ok());
            assert!(h.reconstruct(one).is_err());
        }

        #[test]
        fn vault_generated_history_and_ticket_interop() {
            fn hex(s: &str) -> Vec<u8> {
                (0..s.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                    .collect()
            }
            let lines = include_str!("../tests/fixtures/history-issued.hex")
                .lines()
                .map(hex)
                .collect::<Vec<_>>();
            assert_eq!(lines.len(), 6);
            let (t, k, r, p) = fixture();
            let ticket_pin = Pin {
                issuer: lines[0].as_slice().try_into().unwrap(),
                epoch: t.epoch,
                context: t.context,
                wire_hash: hash(&lines[1]),
            };
            let root = lines[2].as_slice().try_into().unwrap();
            let genesis = lines[3].as_slice().try_into().unwrap();
            let dir = Sandbox::new();
            let ledger = Sandbox::new();
            let h = History::open(&dir.0, dir.1, root, genesis).unwrap();
            let one = Head {
                sequence: 1,
                digest: hash(&lines[4]),
            };
            let two = Head {
                sequence: 2,
                digest: hash(&lines[5]),
            };
            let put = |n: u64, b: &[u8]| {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(h.slot(n))
                    .unwrap();
                f.write_all(b).unwrap();
                f.sync_all().unwrap();
            };
            let reserve_at = |head| {
                let (w, pin) = h.current(head, r.now)?;
                reserve_current(
                    Admission {
                        status: &w,
                        authority: pin,
                        ticket: &lines[1],
                        ticket_pin: &ticket_pin,
                        observed: t.context,
                    },
                    &ledger.ledger(),
                    &k,
                    r,
                    &p,
                )
            };
            put(1, &lines[4]);
            assert!(h.reconstruct(one).is_ok());
            assert_eq!(reserve_at(one), Ok(Reservation::ReservedFixtureOnly));
            assert_eq!(reserve_at(one), Ok(Reservation::AlreadySpent));
            put(2, &lines[5]);
            assert!(h.reconstruct(two).is_ok());
            assert!(reserve_at(one).is_err());
            assert!(reserve_at(two).is_err());
            let clean = Sandbox::new();
            let (w, pin) = h.current(two, r.now).unwrap();
            assert!(reserve_current(
                Admission {
                    status: &w,
                    authority: pin,
                    ticket: &lines[1],
                    ticket_pin: &ticket_pin,
                    observed: t.context
                },
                &clean.ledger(),
                &k,
                r,
                &p
            )
            .is_err());
            assert_eq!(fs::read_dir(&clean.0).unwrap().count(), 0);
        }

        #[test]
        fn history_directory_replacement_and_symlink_rejected() {
            let c = Case::new();
            let dir = Sandbox::new();
            let (h, zero, w) = init(&c, &dir);
            let one = h.append(zero, &w, 15, &c.root).unwrap();
            let replacement = Sandbox::new();
            let displaced = dir.0.with_extension("displaced");
            fs::rename(&dir.0, &displaced).unwrap();
            std::os::unix::fs::symlink(&replacement.0, &dir.0).unwrap();
            assert!(h.current(one, 15).is_err());
            assert!(History::open(&dir.0, dir.1, h.root, h.genesis).is_err());
            fs::remove_file(&dir.0).unwrap();
            fs::rename(&displaced, &dir.0).unwrap();
            assert!(h.current(one, 15).is_ok());
        }

        #[test]
        fn history_rejects_valid_outer_signature_over_invalid_inner_status() {
            let c = Case::new();
            let dir = Sandbox::new();
            let (h, zero, w) = init(&c, &dir);
            let one = h.append(zero, &w, 15, &c.root).unwrap();
            let mut next = c.status();
            next.sequence = 2;
            let (mut wire, _) = signed(&next, &c.root);
            let last = wire.len() - 1;
            wire[last] ^= 1;
            let mut record = LINK.to_vec();
            record.extend_from_slice(&one.digest);
            record.extend_from_slice(&wire);
            record.extend_from_slice(c.root.sign(&record).as_ref());
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(h.slot(2))
                .unwrap();
            f.write_all(&record).unwrap();
            f.sync_all().unwrap();
            let two = Head {
                sequence: 2,
                digest: hash(&record),
            };
            assert!(h.reconstruct(two).is_err());
            assert!(h.reserve_at(two, &c).is_err());
            c.empty();
        }

        #[test]
        fn history_rejects_signed_oversize_and_truncated_links() {
            let c = Case::new();
            let dir = Sandbox::new();
            let (h, zero, w) = init(&c, &dir);
            let mut record = LINK.to_vec();
            record.extend_from_slice(&zero.digest);
            record.extend_from_slice(&w);
            record.extend_from_slice(c.root.sign(&record).as_ref());
            assert!(h.verify_link(&record, zero.digest).is_ok());
            for n in 0..record.len() {
                assert!(h.verify_link(&record[..n], zero.digest).is_err());
            }
            let mut oversized = LINK.to_vec();
            oversized.extend_from_slice(&zero.digest);
            oversized.extend_from_slice(&vec![0; MAX_STATUS + 1]);
            oversized.extend_from_slice(c.root.sign(&oversized).as_ref());
            assert!(h.verify_link(&oversized, zero.digest).is_err());
        }

        // Reuse the pinned history directory primitives in a separate
        // receipt directory. Same slot names, disjoint signed wire domain.
        mod custody {
            use super::*;
            const DOMAIN: &[u8] = b"goreecloud/trust/issuer-status-custody/v1\0";
            const BODY: usize = DOMAIN.len() + 8 + 5 * 32;
            const WIRE: usize = BODY + 64;

            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            struct ReceiptPin {
                head: Head,
                receipt: [u8; 32],
            }
            struct Custodian<'a> {
                store: &'a History,
                public: [u8; 32],
            }
            impl Custodian<'_> {
                fn genesis(&self) -> Result<ReceiptPin, ()> {
                    if self.public == [0; 32] || self.public == self.store.root {
                        return Err(());
                    }
                    let mut b = DOMAIN.to_vec();
                    for x in [self.store.root, self.store.genesis, self.public] {
                        b.extend_from_slice(&x);
                    }
                    Ok(ReceiptPin {
                        head: Head {
                            sequence: 0,
                            digest: self.store.genesis,
                        },
                        receipt: hash(&b),
                    })
                }
                fn body(&self, prior: ReceiptPin, next: Head) -> Result<Vec<u8>, ()> {
                    if prior.head.sequence.checked_add(1) != Some(next.sequence)
                        || next.sequence > MAX_HISTORY
                        || next.digest == [0; 32]
                        || prior.receipt == [0; 32]
                        || prior.head.digest == next.digest
                    {
                        return Err(());
                    }
                    let mut b = DOMAIN.to_vec();
                    b.extend_from_slice(&next.sequence.to_be_bytes());
                    for x in [
                        self.store.root,
                        self.store.genesis,
                        prior.receipt,
                        prior.head.digest,
                        next.digest,
                    ] {
                        b.extend_from_slice(&x);
                    }
                    Ok(b)
                }
                fn separate(&self, h: &History) -> Result<(), ()> {
                    if self.store.root != h.root
                        || self.store.genesis != h.genesis
                        || (self.store.pin.device, self.store.pin.inode)
                            == (h.pin.device, h.pin.inode)
                    {
                        return Err(());
                    }
                    self.genesis()?;
                    Ok(())
                }
                // Verify every receipt against the corresponding history
                // record hash. Full history authentication is required by
                // both callers, before and after this bounded prefix check.
                fn receipts(&self, h: &History, expected: ReceiptPin) -> Result<(), ()> {
                    self.separate(h)?;
                    self.store.inventory(expected.head.sequence)?;
                    let mut prior = self.genesis()?;
                    for sequence in 1..=expected.head.sequence {
                        let next = Head {
                            sequence,
                            digest: hash(&h.read(sequence)?),
                        };
                        let wire = self.store.read(sequence)?;
                        let body = self.body(prior, next)?;
                        if wire.len() != WIRE || wire[..BODY] != body {
                            return Err(());
                        }
                        signature::UnparsedPublicKey::new(&signature::ED25519, self.public)
                            .verify(&body, &wire[BODY..])
                            .map_err(|_| ())?;
                        prior = ReceiptPin {
                            head: next,
                            receipt: hash(&wire),
                        };
                    }
                    if prior != expected {
                        return Err(());
                    }
                    self.store.inventory(expected.head.sequence)
                }
                fn verify(&self, h: &History, expected: ReceiptPin) -> Result<(), ()> {
                    self.separate(h)?;
                    let state = h.reconstruct(expected.head)?;
                    if state.as_ref().is_some_and(|(s, _)| s.issuer == self.public) {
                        return Err(());
                    }
                    self.receipts(h, expected)?;
                    h.reconstruct(expected.head)?;
                    Ok(())
                }
                fn publish(
                    &self,
                    h: &History,
                    prior: ReceiptPin,
                    next: Head,
                    authority: &Ed25519KeyPair,
                ) -> Result<ReceiptPin, ()> {
                    self.publish_with(h, prior, next, authority, |f, b| {
                        f.write_all(b).map_err(|_| ())
                    })
                }
                fn publish_with(
                    &self,
                    h: &History,
                    prior: ReceiptPin,
                    next: Head,
                    authority: &Ed25519KeyPair,
                    write: impl FnOnce(&mut File, &[u8]) -> Result<(), ()>,
                ) -> Result<ReceiptPin, ()> {
                    self.separate(h)?;
                    if authority.public_key().as_ref() != self.public {
                        return Err(());
                    }
                    let mut wire = self.body(prior, next)?;
                    let (s, _) = h.reconstruct(next)?.ok_or(())?;
                    if s.issuer == self.public {
                        return Err(());
                    }
                    self.receipts(h, prior)?;
                    wire.extend_from_slice(authority.sign(&wire).as_ref());
                    h.reconstruct(next)?;
                    self.receipts(h, prior)?;
                    let mut f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(self.store.slot(next.sequence))
                        .map_err(|_| ())?;
                    write(&mut f, &wire)?;
                    f.sync_all().map_err(|_| ())?;
                    self.store.fd.sync_all().map_err(|_| ())?;
                    let result = ReceiptPin {
                        head: next,
                        receipt: hash(&wire),
                    };
                    self.verify(h, result)?;
                    Ok(result)
                }
                fn reserve(
                    &self,
                    h: &History,
                    expected: ReceiptPin,
                    c: &Case,
                ) -> Result<Reservation, ()> {
                    let ledger = (c.dir.1.device, c.dir.1.inode);
                    if ledger == (self.store.pin.device, self.store.pin.inode)
                        || ledger == (h.pin.device, h.pin.inode)
                    {
                        return Err(());
                    }
                    self.verify(h, expected)?;
                    let (w, p) = h.current(expected.head, c.r.now)?;
                    self.verify(h, expected)?;
                    c.check(&w, p)
                }
            }
            fn store(h: &History, dir: &Sandbox) -> History {
                History::open(&dir.0, dir.1, h.root, h.genesis).unwrap()
            }
            fn public_key(key: &Ed25519KeyPair) -> [u8; 32] {
                key.public_key().as_ref().try_into().unwrap()
            }
            #[test]
            fn custody_requires_receipt_and_reopens_with_exact_pin() {
                let c = Case::new();
                let dir = Sandbox::new();
                let (h, zero, w) = init(&c, &dir);
                let cd = Sandbox::new();
                let s = store(&h, &cd);
                let owner = issuer();
                let custody = Custodian {
                    store: &s,
                    public: public_key(&owner),
                };
                let start = custody.genesis().unwrap();
                let one = h.append(zero, &w, 15, &c.root).unwrap();
                assert!(custody.reserve(&h, start, &c).is_err());
                c.empty();
                let accepted = custody.publish(&h, start, one, &owner).unwrap();
                let reopened = store(&h, &cd);
                let r = Custodian {
                    store: &reopened,
                    public: public_key(&owner),
                };
                assert_eq!(
                    r.reserve(&h, accepted, &c),
                    Ok(Reservation::ReservedFixtureOnly)
                );
                assert_eq!(r.reserve(&h, accepted, &c), Ok(Reservation::AlreadySpent));
                assert!(r.reserve(&h, start, &c).is_err());
            }
            #[test]
            fn custody_records_revocation_without_reactivating_or_consuming() {
                let c = Case::new();
                let dir = Sandbox::new();
                let (h, zero, w) = init(&c, &dir);
                let cd = Sandbox::new();
                let s = store(&h, &cd);
                let owner = issuer();
                let custody = Custodian {
                    store: &s,
                    public: public_key(&owner),
                };
                let start = custody.genesis().unwrap();
                let one = h.append(zero, &w, 15, &c.root).unwrap();
                let first = custody.publish(&h, start, one, &owner).unwrap();
                let mut status = c.status();
                status.sequence = 2;
                status.active = false;
                status.revoked = vec![c.t.id];
                let (w, _) = signed(&status, &c.root);
                let two = h.append(one, &w, 15, &c.root).unwrap();
                assert!(custody.reserve(&h, first, &c).is_err());
                assert!(custody.publish(&h, start, two, &owner).is_err());
                let second = custody.publish(&h, first, two, &owner).unwrap();
                assert!(custody.verify(&h, second).is_ok());
                assert!(custody.reserve(&h, second, &c).is_err());
                c.empty();
                assert!(custody.verify(&h, first).is_err());
            }
            #[test]
            fn custody_denies_role_collision_wrong_authority_and_partial_write() {
                let c = Case::new();
                let dir = Sandbox::new();
                let (h, zero, w) = init(&c, &dir);
                let cd = Sandbox::new();
                let s = store(&h, &cd);
                let owner = issuer();
                assert!(Custodian {
                    store: &s,
                    public: h.root
                }
                .genesis()
                .is_err());
                let collision = Custodian {
                    store: &s,
                    public: public_key(&c.issuer),
                };
                let one = h.append(zero, &w, 15, &c.root).unwrap();
                assert!(collision
                    .publish(&h, collision.genesis().unwrap(), one, &c.issuer)
                    .is_err());
                let custody = Custodian {
                    store: &s,
                    public: public_key(&owner),
                };
                let start = custody.genesis().unwrap();
                assert!(custody.publish(&h, start, one, &c.root).is_err());
                assert!(Custodian {
                    store: &h,
                    public: public_key(&owner)
                }
                .publish(&h, start, one, &owner)
                .is_err());
                assert!(custody
                    .publish_with(&h, start, one, &owner, |f, b| {
                        f.write_all(&b[..16]).unwrap();
                        f.sync_all().unwrap();
                        Err(())
                    })
                    .is_err());
                assert!(custody.publish(&h, start, one, &owner).is_err());
                c.empty();
            }
            #[test]
            fn custody_rejects_wrong_pin_missing_and_tampered_receipt() {
                let c = Case::new();
                let dir = Sandbox::new();
                let (h, zero, w) = init(&c, &dir);
                let cd = Sandbox::new();
                let s = store(&h, &cd);
                let owner = issuer();
                let custody = Custodian {
                    store: &s,
                    public: public_key(&owner),
                };
                let one = h.append(zero, &w, 15, &c.root).unwrap();
                let accepted = custody
                    .publish(&h, custody.genesis().unwrap(), one, &owner)
                    .unwrap();
                assert!(custody
                    .verify(
                        &h,
                        ReceiptPin {
                            receipt: [8; 32],
                            ..accepted
                        }
                    )
                    .is_err());
                let mut wire = fs::read(s.slot(1)).unwrap();
                wire[BODY] ^= 1;
                fs::write(s.slot(1), wire).unwrap();
                assert!(custody.reserve(&h, accepted, &c).is_err());
                fs::remove_file(s.slot(1)).unwrap();
                assert!(custody.verify(&h, accepted).is_err());
                c.empty();
            }
            #[test]
            fn custody_rejects_alternate_history_prefix_even_with_valid_root_signatures() {
                let c = Case::new();
                let dir = Sandbox::new();
                let (h, zero, w) = init(&c, &dir);
                let cd = Sandbox::new();
                let s = store(&h, &cd);
                let owner = issuer();
                let custody = Custodian {
                    store: &s,
                    public: public_key(&owner),
                };
                let one = h.append(zero, &w, 15, &c.root).unwrap();
                let first = custody
                    .publish(&h, custody.genesis().unwrap(), one, &owner)
                    .unwrap();
                let mut status = c.status();
                status.sequence = 2;
                status.revoked = vec![99];
                let (w, _) = signed(&status, &c.root);
                let two = h.append(one, &w, 15, &c.root).unwrap();
                let second = custody.publish(&h, first, two, &owner).unwrap();
                // Construct a separate valid root-signed fork from the same genesis.
                let fork_dir = Sandbox::new();
                let (fork, z, w) = init(&c, &fork_dir);
                let f1 = fork.append(z, &w, 15, &c.root).unwrap();
                assert_eq!(f1, one);
                status.revoked = vec![42];
                let (w, _) = signed(&status, &c.root);
                let f2 = fork.append(f1, &w, 15, &c.root).unwrap();
                assert_ne!(f2, two);
                assert!(custody
                    .verify(&fork, ReceiptPin { head: f2, ..second })
                    .is_err());
                status.sequence = 3;
                let (w, _) = signed(&status, &c.root);
                let f3 = fork.append(f2, &w, 15, &c.root).unwrap();
                assert!(custody.publish(&fork, second, f3, &owner).is_err());
                c.empty();
            }

            mod coordination {
                use super::*;
                const INTENT: &[u8] = b"goreecloud/trust/issuer-status-intent/v1\0";
                const INTENT_BODY: usize = INTENT.len() + 8 + 5 * 32;
                const INTENT_WIRE: usize = INTENT_BODY + 64;
                #[derive(Clone, Copy)]
                struct Pending<'a> {
                    prior: ReceiptPin,
                    wire: &'a [u8],
                    intent_pin: [u8; 32],
                }
                struct Coordinator<'a> {
                    store: &'a History,
                }
                impl Coordinator<'_> {
                    fn separate(&self, h: &History, c: &Custodian<'_>) -> Result<(), ()> {
                        c.separate(h)?;
                        let id = (self.store.pin.device, self.store.pin.inode);
                        if self.store.root != h.root
                            || self.store.genesis != h.genesis
                            || [
                                (h.pin.device, h.pin.inode),
                                (c.store.pin.device, c.store.pin.inode),
                            ]
                            .contains(&id)
                        {
                            return Err(());
                        }
                        self.store.check()
                    }
                    fn body(
                        c: &Custodian<'_>,
                        prior: ReceiptPin,
                        next: Head,
                    ) -> Result<Vec<u8>, ()> {
                        c.body(prior, next)?;
                        let mut b = INTENT.to_vec();
                        b.extend_from_slice(&next.sequence.to_be_bytes());
                        for x in [
                            c.store.root,
                            c.store.genesis,
                            prior.receipt,
                            prior.head.digest,
                            next.digest,
                        ] {
                            b.extend_from_slice(&x);
                        }
                        Ok(b)
                    }
                    fn verify_intent(
                        &self,
                        c: &Custodian<'_>,
                        prior: ReceiptPin,
                        next: Head,
                    ) -> Result<[u8; 32], ()> {
                        let wire = self.store.read(next.sequence)?;
                        let body = Self::body(c, prior, next)?;
                        if wire.len() != INTENT_WIRE || wire[..INTENT_BODY] != body {
                            return Err(());
                        }
                        signature::UnparsedPublicKey::new(&signature::ED25519, c.public)
                            .verify(&body, &wire[INTENT_BODY..])
                            .map_err(|_| ())?;
                        Ok(hash(&wire))
                    }
                    fn prefix(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        expected: ReceiptPin,
                    ) -> Result<(), ()> {
                        let mut prior = c.genesis()?;
                        for sequence in 1..=expected.head.sequence {
                            let next = Head {
                                sequence,
                                digest: hash(&h.read(sequence)?),
                            };
                            self.verify_intent(c, prior, next)?;
                            let receipt = c.store.read(sequence)?;
                            let body = c.body(prior, next)?;
                            if receipt.len() != WIRE || receipt[..BODY] != body {
                                return Err(());
                            }
                            signature::UnparsedPublicKey::new(&signature::ED25519, c.public)
                                .verify(&body, &receipt[BODY..])
                                .map_err(|_| ())?;
                            prior = ReceiptPin {
                                head: next,
                                receipt: hash(&receipt),
                            };
                        }
                        if prior != expected {
                            return Err(());
                        }
                        Ok(())
                    }
                    fn verify(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        expected: ReceiptPin,
                    ) -> Result<(), ()> {
                        self.separate(h, c)?;
                        self.store.inventory(expected.head.sequence)?;
                        c.verify(h, expected)?;
                        self.prefix(h, c, expected)?;
                        c.verify(h, expected)?;
                        self.store.inventory(expected.head.sequence)
                    }
                    fn reserve(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        expected: ReceiptPin,
                        case: &Case,
                    ) -> Result<Reservation, ()> {
                        if (self.store.pin.device, self.store.pin.inode)
                            == (case.dir.1.device, case.dir.1.inode)
                        {
                            return Err(());
                        }
                        self.verify(h, c, expected)?;
                        c.reserve(h, expected, case)
                    }
                    fn publish(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        prior: ReceiptPin,
                        wire: &[u8],
                        now: u64,
                        keys: (&Ed25519KeyPair, &Ed25519KeyPair),
                    ) -> Result<ReceiptPin, ()> {
                        self.publish_with(h, c, prior, wire, now, keys, |_| Ok(()))
                    }
                    #[allow(clippy::too_many_arguments)]
                    fn publish_with(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        prior: ReceiptPin,
                        wire: &[u8],
                        now: u64,
                        keys: (&Ed25519KeyPair, &Ed25519KeyPair),
                        after_history: impl FnOnce([u8; 32]) -> Result<(), ()>,
                    ) -> Result<ReceiptPin, ()> {
                        let (next, intent_pin) = self.prepare(h, c, prior, wire, now, keys)?;
                        let pending = Pending {
                            prior,
                            wire,
                            intent_pin,
                        };
                        if self.append_intended(h, c, pending, now, keys)? != next {
                            return Err(());
                        }
                        after_history(intent_pin)?;
                        self.finish_receipt(h, c, prior, next, intent_pin, keys.1)
                    }
                    fn predict(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        prior: ReceiptPin,
                        wire: &[u8],
                        now: u64,
                        root: &Ed25519KeyPair,
                    ) -> Result<Head, ()> {
                        let status = h.decode_status(wire)?;
                        if prior.head.sequence.checked_add(1) != Some(status.sequence)
                            || status.sequence > MAX_HISTORY
                            || status.issuer == c.public
                            || !(status.start <= now && now < status.end)
                        {
                            return Err(());
                        }
                        if let Some((s, _)) = h.reconstruct(prior.head)? {
                            History::transition(&s, &status)?;
                        } else if hash(wire) != h.genesis {
                            return Err(());
                        }
                        let mut record = LINK.to_vec();
                        record.extend_from_slice(&prior.head.digest);
                        record.extend_from_slice(wire);
                        record.extend_from_slice(root.sign(&record).as_ref());
                        Ok(Head {
                            sequence: status.sequence,
                            digest: hash(&record),
                        })
                    }
                    fn prepare(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        prior: ReceiptPin,
                        wire: &[u8],
                        now: u64,
                        keys: (&Ed25519KeyPair, &Ed25519KeyPair),
                    ) -> Result<(Head, [u8; 32]), ()> {
                        let (root, owner) = keys;
                        self.verify(h, c, prior)?;
                        if root.public_key().as_ref() != h.root
                            || owner.public_key().as_ref() != c.public
                        {
                            return Err(());
                        }
                        let next = self.predict(h, c, prior, wire, now, root)?;
                        let mut intent = Self::body(c, prior, next)?;
                        intent.extend_from_slice(owner.sign(&intent).as_ref());
                        self.verify(h, c, prior)?;
                        let mut f = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(self.store.slot(next.sequence))
                            .map_err(|_| ())?;
                        f.write_all(&intent).map_err(|_| ())?;
                        f.sync_all().map_err(|_| ())?;
                        self.store.fd.sync_all().map_err(|_| ())?;
                        let expected = hash(&intent);
                        if self.verify_intent(c, prior, next)? != expected {
                            return Err(());
                        }
                        Ok((next, expected))
                    }

                    // Recover only the exact authorized bytes of an intent
                    // with an absent history slot and absent receipt. Freshness
                    // is checked at recovery, never extended or inferred.
                    fn finish_intent(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        pending: Pending<'_>,
                        now: u64,
                        keys: (&Ed25519KeyPair, &Ed25519KeyPair),
                    ) -> Result<ReceiptPin, ()> {
                        let next = self.append_intended(h, c, pending, now, keys)?;
                        self.finish_receipt(h, c, pending.prior, next, pending.intent_pin, keys.1)
                    }
                    fn append_intended(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        pending: Pending<'_>,
                        now: u64,
                        keys: (&Ed25519KeyPair, &Ed25519KeyPair),
                    ) -> Result<Head, ()> {
                        let (root, owner) = keys;
                        self.separate(h, c)?;
                        if root.public_key().as_ref() != h.root
                            || owner.public_key().as_ref() != c.public
                        {
                            return Err(());
                        }
                        // Exact prior history/receipt inventories exclude even
                        // a partial next slot. Intent must be the only extra slot.
                        c.verify(h, pending.prior)?;
                        self.prefix(h, c, pending.prior)?;
                        let next = self.predict(h, c, pending.prior, pending.wire, now, root)?;
                        self.store.inventory(next.sequence)?;
                        if self.verify_intent(c, pending.prior, next)? != pending.intent_pin {
                            return Err(());
                        }
                        c.verify(h, pending.prior)?;
                        self.store.inventory(next.sequence)?;
                        if h.append(pending.prior.head, pending.wire, now, root)? != next {
                            return Err(());
                        }
                        Ok(next)
                    }
                    // Explicit forward-only recovery of a fully published
                    // history with an intact intent and absent receipt.
                    // A partial receipt is evidence and is never overwritten.
                    fn finish_receipt(
                        &self,
                        h: &History,
                        c: &Custodian<'_>,
                        prior: ReceiptPin,
                        next: Head,
                        intent_pin: [u8; 32],
                        owner: &Ed25519KeyPair,
                    ) -> Result<ReceiptPin, ()> {
                        self.separate(h, c)?;
                        self.store.inventory(next.sequence)?;
                        h.reconstruct(next)?.ok_or(())?;
                        c.receipts(h, prior)?;
                        self.prefix(h, c, prior)?;
                        if self.verify_intent(c, prior, next)? != intent_pin {
                            return Err(());
                        }
                        let accepted = c.publish(h, prior, next, owner)?;
                        self.verify(h, c, accepted)?;
                        Ok(accepted)
                    }
                }

                #[test]
                fn coordinated_history_receipt_and_intent_reopen() {
                    let case = Case::new();
                    let dir = Sandbox::new();
                    let (h, _, w) = init(&case, &dir);
                    let cd = Sandbox::new();
                    let s = store(&h, &cd);
                    let owner = issuer();
                    let c = Custodian {
                        store: &s,
                        public: public_key(&owner),
                    };
                    let id = Sandbox::new();
                    let i = store(&h, &id);
                    let o = Coordinator { store: &i };
                    let zero = c.genesis().unwrap();
                    let one = o
                        .publish(&h, &c, zero, &w, 15, (&case.root, &owner))
                        .unwrap();
                    let reopened = store(&h, &id);
                    let r = Coordinator { store: &reopened };
                    assert_eq!(
                        r.reserve(&h, &c, one, &case),
                        Ok(Reservation::ReservedFixtureOnly)
                    );
                    assert_eq!(r.reserve(&h, &c, one, &case), Ok(Reservation::AlreadySpent));
                    let mut status = case.status();
                    status.sequence = 2;
                    status.revoked = vec![case.t.id];
                    let (w, _) = signed(&status, &case.root);
                    let two = r
                        .publish(&h, &c, one, &w, 15, (&case.root, &owner))
                        .unwrap();
                    assert!(r.verify(&h, &c, two).is_ok());
                    assert!(r.reserve(&h, &c, two, &case).is_err());
                    assert!(r.verify(&h, &c, one).is_err());
                }
                #[test]
                fn interrupted_history_can_finish_only_exact_retained_intent() {
                    let case = Case::new();
                    let dir = Sandbox::new();
                    let (h, _, w) = init(&case, &dir);
                    let cd = Sandbox::new();
                    let s = store(&h, &cd);
                    let owner = issuer();
                    let c = Custodian {
                        store: &s,
                        public: public_key(&owner),
                    };
                    let id = Sandbox::new();
                    let i = store(&h, &id);
                    let o = Coordinator { store: &i };
                    let zero = c.genesis().unwrap();
                    let mut pin = [0; 32];
                    assert!(o
                        .publish_with(&h, &c, zero, &w, 15, (&case.root, &owner), |p| {
                            pin = p;
                            Err(())
                        })
                        .is_err());
                    assert!(o.reserve(&h, &c, zero, &case).is_err());
                    case.empty();
                    assert!(o
                        .publish(&h, &c, zero, &w, 15, (&case.root, &owner))
                        .is_err());
                    let next = Head {
                        sequence: 1,
                        digest: hash(&h.read(1).unwrap()),
                    };
                    assert!(o
                        .finish_receipt(&h, &c, zero, next, [8; 32], &owner)
                        .is_err());
                    let accepted = o.finish_receipt(&h, &c, zero, next, pin, &owner).unwrap();
                    assert_eq!(
                        o.reserve(&h, &c, accepted, &case),
                        Ok(Reservation::ReservedFixtureOnly)
                    );
                    assert!(o.finish_receipt(&h, &c, zero, next, pin, &owner).is_err());
                }
                #[test]
                fn bypass_and_tampering_deny_coordinated_acceptance() {
                    let case = Case::new();
                    let dir = Sandbox::new();
                    let (h, z, w) = init(&case, &dir);
                    let cd = Sandbox::new();
                    let s = store(&h, &cd);
                    let owner = issuer();
                    let c = Custodian {
                        store: &s,
                        public: public_key(&owner),
                    };
                    let id = Sandbox::new();
                    let i = store(&h, &id);
                    let o = Coordinator { store: &i };
                    let zero = c.genesis().unwrap();
                    let one = h.append(z, &w, 15, &case.root).unwrap();
                    let accepted = c.publish(&h, zero, one, &owner).unwrap();
                    assert!(c.verify(&h, accepted).is_ok());
                    assert!(o.reserve(&h, &c, accepted, &case).is_err());
                    case.empty();
                    assert!(Coordinator { store: &s }.verify(&h, &c, accepted).is_err());
                    let mut intent = Coordinator::body(&c, zero, one).unwrap();
                    intent.extend_from_slice(owner.sign(&intent).as_ref());
                    intent[INTENT_BODY] ^= 1;
                    let mut f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(i.slot(1))
                        .unwrap();
                    f.write_all(&intent).unwrap();
                    f.sync_all().unwrap();
                    assert!(o.verify(&h, &c, accepted).is_err());
                }
                #[test]
                fn partial_receipt_cannot_be_repaired_by_overwrite() {
                    let case = Case::new();
                    let dir = Sandbox::new();
                    let (h, _, w) = init(&case, &dir);
                    let cd = Sandbox::new();
                    let s = store(&h, &cd);
                    let owner = issuer();
                    let c = Custodian {
                        store: &s,
                        public: public_key(&owner),
                    };
                    let id = Sandbox::new();
                    let i = store(&h, &id);
                    let o = Coordinator { store: &i };
                    let zero = c.genesis().unwrap();
                    let mut pin = [0; 32];
                    assert!(o
                        .publish_with(&h, &c, zero, &w, 15, (&case.root, &owner), |p| {
                            pin = p;
                            Err(())
                        })
                        .is_err());
                    let next = Head {
                        sequence: 1,
                        digest: hash(&h.read(1).unwrap()),
                    };
                    assert!(c
                        .publish_with(&h, zero, next, &owner, |f, b| {
                            f.write_all(&b[..16]).unwrap();
                            f.sync_all().unwrap();
                            Err(())
                        })
                        .is_err());
                    assert!(o.finish_receipt(&h, &c, zero, next, pin, &owner).is_err());
                    assert_eq!(fs::metadata(s.slot(1)).unwrap().len(), 16);
                    case.empty();
                }

                #[test]
                fn intent_only_recovery_reopens_and_completes_exact_publication() {
                    let case = Case::new();
                    let dir = Sandbox::new();
                    let (h, _, w) = init(&case, &dir);
                    let cd = Sandbox::new();
                    let s = store(&h, &cd);
                    let owner = issuer();
                    let c = Custodian {
                        store: &s,
                        public: public_key(&owner),
                    };
                    let id = Sandbox::new();
                    let i = store(&h, &id);
                    let o = Coordinator { store: &i };
                    let zero = c.genesis().unwrap();
                    let (_, pin) = o
                        .prepare(&h, &c, zero, &w, 15, (&case.root, &owner))
                        .unwrap();
                    assert!(h.reconstruct(zero.head).is_ok());
                    assert!(o.reserve(&h, &c, zero, &case).is_err());
                    case.empty();
                    let reopened = store(&h, &id);
                    let r = Coordinator { store: &reopened };
                    let pending = Pending {
                        prior: zero,
                        wire: &w,
                        intent_pin: pin,
                    };
                    let accepted = r
                        .finish_intent(&h, &c, pending, 15, (&case.root, &owner))
                        .unwrap();
                    assert_eq!(
                        r.reserve(&h, &c, accepted, &case),
                        Ok(Reservation::ReservedFixtureOnly)
                    );
                    assert!(r
                        .finish_intent(&h, &c, pending, 15, (&case.root, &owner))
                        .is_err());
                }
                #[test]
                fn intent_only_recovery_rejects_substitution_expiry_and_wrong_authorities() {
                    let case = Case::new();
                    let dir = Sandbox::new();
                    let (h, _, w) = init(&case, &dir);
                    let cd = Sandbox::new();
                    let s = store(&h, &cd);
                    let owner = issuer();
                    let c = Custodian {
                        store: &s,
                        public: public_key(&owner),
                    };
                    let id = Sandbox::new();
                    let i = store(&h, &id);
                    let o = Coordinator { store: &i };
                    let zero = c.genesis().unwrap();
                    let first = o
                        .publish(&h, &c, zero, &w, 15, (&case.root, &owner))
                        .unwrap();
                    let mut status = case.status();
                    status.sequence = 2;
                    status.active = false;
                    status.revoked = vec![case.t.id];
                    let (w, _) = signed(&status, &case.root);
                    let (_, pin) = o
                        .prepare(&h, &c, first, &w, 15, (&case.root, &owner))
                        .unwrap();
                    let pending = Pending {
                        prior: first,
                        wire: &w,
                        intent_pin: pin,
                    };
                    assert!(o
                        .finish_intent(
                            &h,
                            &c,
                            Pending {
                                intent_pin: [7; 32],
                                ..pending
                            },
                            15,
                            (&case.root, &owner)
                        )
                        .is_err());
                    status.revoked.push(99);
                    let (other, _) = signed(&status, &case.root);
                    assert!(o
                        .finish_intent(
                            &h,
                            &c,
                            Pending {
                                wire: &other,
                                ..pending
                            },
                            15,
                            (&case.root, &owner)
                        )
                        .is_err());
                    assert!(o
                        .finish_intent(&h, &c, pending, 30, (&case.root, &owner))
                        .is_err());
                    assert!(o
                        .finish_intent(&h, &c, pending, 15, (&issuer(), &owner))
                        .is_err());
                    assert!(o
                        .finish_intent(&h, &c, pending, 15, (&case.root, &issuer()))
                        .is_err());
                    assert!(h.reconstruct(first.head).is_ok());
                    let two = o
                        .finish_intent(&h, &c, pending, 15, (&case.root, &owner))
                        .unwrap();
                    assert!(o.verify(&h, &c, two).is_ok());
                    assert!(o.reserve(&h, &c, two, &case).is_err());
                    case.empty();
                }
                #[test]
                fn intent_only_recovery_preserves_partial_history_and_receipt() {
                    let case = Case::new();
                    let dir = Sandbox::new();
                    let (h, _, w) = init(&case, &dir);
                    let cd = Sandbox::new();
                    let s = store(&h, &cd);
                    let owner = issuer();
                    let c = Custodian {
                        store: &s,
                        public: public_key(&owner),
                    };
                    let id = Sandbox::new();
                    let i = store(&h, &id);
                    let o = Coordinator { store: &i };
                    let zero = c.genesis().unwrap();
                    let (_, pin) = o
                        .prepare(&h, &c, zero, &w, 15, (&case.root, &owner))
                        .unwrap();
                    let pending = Pending {
                        prior: zero,
                        wire: &w,
                        intent_pin: pin,
                    };
                    for path in [s.slot(1), h.slot(1)] {
                        let mut f = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&path)
                            .unwrap();
                        f.write_all(b"partial").unwrap();
                        f.sync_all().unwrap();
                        assert!(o
                            .finish_intent(&h, &c, pending, 15, (&case.root, &owner))
                            .is_err());
                        assert_eq!(fs::read(&path).unwrap(), b"partial");
                        // Test setup only; no recovery function deletes evidence.
                        fs::remove_file(path).unwrap();
                    }
                    case.empty();
                }
                #[test]
                fn competing_intent_recovery_has_one_winner() {
                    let case = Case::new();
                    let dir = Sandbox::new();
                    let (h, _, w) = init(&case, &dir);
                    let cd = Sandbox::new();
                    let s = store(&h, &cd);
                    let owner = issuer();
                    let c = Custodian {
                        store: &s,
                        public: public_key(&owner),
                    };
                    let id = Sandbox::new();
                    let i = store(&h, &id);
                    let o = Coordinator { store: &i };
                    let zero = c.genesis().unwrap();
                    let (_, pin) = o
                        .prepare(&h, &c, zero, &w, 15, (&case.root, &owner))
                        .unwrap();
                    let pending = Pending {
                        prior: zero,
                        wire: &w,
                        intent_pin: pin,
                    };
                    let wins = std::thread::scope(|t| {
                        let x =
                            t.spawn(|| o.finish_intent(&h, &c, pending, 15, (&case.root, &owner)));
                        let y =
                            t.spawn(|| o.finish_intent(&h, &c, pending, 15, (&case.root, &owner)));
                        [x.join().unwrap(), y.join().unwrap()]
                    })
                    .into_iter()
                    .filter_map(Result::ok)
                    .collect::<Vec<_>>();
                    assert_eq!(wins.len(), 1);
                    assert!(o.verify(&h, &c, wins[0]).is_ok());
                    case.empty();
                }
            }
        }
    }
}
