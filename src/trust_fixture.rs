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
