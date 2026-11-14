//! Orchestration tests; transaction safety also requires the product's database tests.
use identity_core_application::{passkey::*, ports::clock::Clock};
use identity_core_domain::{
    identity::{IdentityId, IdentityRef, IdentityScope},
    passkey::{Ceremony, CeremonyBinding, CeremonyPurpose},
};
use jiff::Timestamp;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use uuid::Uuid;

/// Stable selector with storage independent of any one command.
const CEREMONY_ID: Uuid = Uuid::from_u128(9);

/// Injected deterministic capabilities with observable call/commit boundaries.
struct Harness {
    /// Snapshot captured at trusted begin.
    binding: CeremonyBinding,
    /// Controllable current second.
    now: AtomicUsize,
    /// Required limiter failure.
    limited: AtomicBool,
    /// Storage failure during commit.
    unavailable: AtomicBool,
    /// Simulated concurrent policy/credential change.
    changed: AtomicBool,
    /// Invalid cryptographic proof.
    invalid: AtomicBool,
    /// Completed conditional transition count; mutex models atomic consumption.
    commits: Mutex<usize>,
    /// Successful or rejected terminal completion consumes the challenge once.
    consumed: AtomicBool,
    /// Verification calls, including attempts that fail.
    verifications: AtomicUsize,
    /// Committed begin calls.
    begins: AtomicUsize,
}
impl Harness {
    /// Isolated installation/owner with a fixed ceremony.
    fn new() -> Self {
        Self {
            binding: CeremonyBinding {
                deployment: Uuid::from_u128(1),
                product: Uuid::from_u128(2),
                owner: IdentityRef::new(
                    IdentityId::from_uuid(Uuid::from_u128(3)),
                    IdentityScope::Management,
                ),
                purpose: CeremonyPurpose::Authentication,
                browser_verifier: [4; 32],
                target: Uuid::from_u128(5),
                security_revision: 1,
                policy_revision: 1,
                configuration_revision: 1,
            },
            now: AtomicUsize::new(1000),
            limited: AtomicBool::new(false),
            unavailable: AtomicBool::new(false),
            changed: AtomicBool::new(false),
            invalid: AtomicBool::new(false),
            commits: Mutex::new(0),
            consumed: AtomicBool::new(false),
            verifications: AtomicUsize::new(0),
            begins: AtomicUsize::new(0),
        }
    }
    /// Five-minute lifetime, selector resolved separately from authorization.
    fn ceremony(&self) -> Ceremony {
        Ceremony {
            id: Uuid::from_u128(9),
            binding: self.binding,
            created_at: Timestamp::from_second(1000).unwrap(),
            expires_at: Timestamp::from_second(1300).unwrap(),
        }
    }
    /// Opaque response deliberately has no logging/debug content.
    fn command(&self) -> CompletePasskey<'_> {
        CompletePasskey {
            id: CEREMONY_ID.as_bytes(),
            binding: self.binding,
            credential_id: b"credential",
            response: CredentialResponse::new(vec![1]).unwrap(),
        }
    }
    /// Verifier result is not evidence until commit succeeds.
    fn verify(&self) -> Result<VerifiedCredential, PasskeyError> {
        self.verifications.fetch_add(1, Ordering::SeqCst);
        if self.invalid.load(Ordering::SeqCst) {
            return Err(PasskeyError::Invalid);
        }
        Ok(VerifiedCredential {
            credential_id: b"credential".to_vec(),
            credential: ServerData::new(vec![2]).unwrap(),
            counter: Some(0),
            backup_eligible: Some(true),
            backup_state: Some(true),
        })
    }
    /// Independent begin result keeps public options separate from state.
    fn options(&self) -> Result<StartedCeremony, PasskeyError> {
        Ok(StartedCeremony {
            public_options: b"public".to_vec(),
            state: ServerData::new(b"server secret".to_vec()).unwrap(),
        })
    }
}
impl Clock for Harness {
    /// Deterministic clock for boundary cases.
    fn now(&self) -> Timestamp {
        Timestamp::from_second(self.now.load(Ordering::SeqCst) as i64).unwrap()
    }
}
impl PasskeyAttempts for Harness {
    /// Limiter rejects before snapshot or verifier work.
    async fn consume(&self, _: CeremonyBinding) -> Result<(), PasskeyError> {
        if self.limited.load(Ordering::SeqCst) {
            Err(PasskeyError::RateLimited)
        } else {
            Ok(())
        }
    }
}
impl PasskeyStore for Harness {
    type Output = ();
    /// Simulated product authorization check before public options delivery.
    async fn begin(&self, _: &BeginSnapshot, _: &ServerData) -> Result<(), PasskeyError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(PasskeyError::Unavailable);
        }
        self.begins.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    /// Returns the stored binding, never the caller's binding substituted into it.
    async fn load(
        &self,
        _: &[u8; 16],
        _: CeremonyBinding,
        _: &[u8],
    ) -> Result<CeremonySnapshot, PasskeyError> {
        Ok(CeremonySnapshot {
            ceremony: self.ceremony(),
            state: ServerData::new(vec![1]).unwrap(),
            credential: Some(ServerData::new(vec![2]).unwrap()),
            user_handle: [3; 16],
            credential_revision: 1,
        })
    }
    /// Consumes failure without inventing a credential/session mutation.
    async fn reject(
        &self,
        snapshot: &CeremonySnapshot,
        binding: CeremonyBinding,
    ) -> Result<(), PasskeyError> {
        let _gate = self.commits.lock().unwrap();
        if snapshot.ceremony.binding != binding || self.consumed.swap(true, Ordering::SeqCst) {
            return Err(PasskeyError::StateChanged);
        }
        Ok(())
    }
    /// Serializes current-state validation, consumption and audit-success result.
    async fn commit(
        &self,
        snapshot: &CeremonySnapshot,
        binding: CeremonyBinding,
        _: &VerifiedCredential,
    ) -> Result<(), PasskeyError> {
        let mut count = self.commits.lock().unwrap();
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(PasskeyError::Unavailable);
        }
        if self.consumed.load(Ordering::SeqCst)
            || self.changed.load(Ordering::SeqCst)
            || !snapshot.ceremony.permits(binding, self.now())
        {
            return Err(PasskeyError::StateChanged);
        }
        *count += 1;
        self.consumed.store(true, Ordering::SeqCst);
        Ok(())
    }
}
impl PasskeyVerifier for Harness {
    /// Registration options use the same failure-safe boundary as assertions.
    fn start_registration(
        &self,
        _: &[u8; 16],
        _: &str,
        _: &str,
        _: &[ServerData],
    ) -> Result<StartedCeremony, PasskeyError> {
        self.options()
    }
    /// Fake crypto for orchestration only, not verification coverage.
    fn finish_registration(
        &self,
        _: &CredentialResponse,
        _: &ServerData,
    ) -> Result<VerifiedCredential, PasskeyError> {
        self.verify()
    }
    /// Starts fake assertion options.
    fn start_authentication(&self, _: &[ServerData]) -> Result<StartedCeremony, PasskeyError> {
        self.options()
    }
    /// Fake crypto for orchestration only; real signatures live in adapter tests.
    fn finish_authentication(
        &self,
        _: &CredentialResponse,
        _: &ServerData,
        _: &ServerData,
        _: &[u8; 16],
    ) -> Result<VerifiedCredential, PasskeyError> {
        self.verify()
    }
}

/// Rate limits, expiry, foreign context and invalid crypto never commit.
#[tokio::test]
async fn denials_stop_before_commit() {
    let h = Harness::new();
    h.limited.store(true, Ordering::SeqCst);
    assert_eq!(
        complete(&h, &h, &h, &h, h.command()).await,
        Err(PasskeyError::RateLimited)
    );
    assert_eq!(h.verifications.load(Ordering::SeqCst), 0);
    h.limited.store(false, Ordering::SeqCst);
    for second in [999, 1300] {
        h.now.store(second, Ordering::SeqCst);
        assert_eq!(
            complete(&h, &h, &h, &h, h.command()).await,
            Err(PasskeyError::Invalid)
        );
    }
    h.now.store(1000, Ordering::SeqCst);
    let mut command = h.command();
    command.binding.purpose = CeremonyPurpose::Recovery;
    assert_eq!(
        complete(&h, &h, &h, &h, command).await,
        Err(PasskeyError::Invalid)
    );
    h.invalid.store(true, Ordering::SeqCst);
    assert_eq!(
        complete(&h, &h, &h, &h, h.command()).await,
        Err(PasskeyError::Invalid)
    );
    assert_eq!(*h.commits.lock().unwrap(), 0);
}

/// Concurrent completions and replay have one successful terminal transition.
#[tokio::test]
async fn concurrent_completion_and_replay() {
    let h = Harness::new();
    let (a, b) = tokio::join!(
        complete(&h, &h, &h, &h, h.command()),
        complete(&h, &h, &h, &h, h.command())
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    assert_eq!(
        complete(&h, &h, &h, &h, h.command()).await,
        Err(PasskeyError::StateChanged)
    );
    assert_eq!(*h.commits.lock().unwrap(), 1);
}

/// Failed audit/commit or a concurrent credential change cannot report success.
#[tokio::test]
async fn final_current_state_and_audit_are_required() {
    let h = Harness::new();
    h.unavailable.store(true, Ordering::SeqCst);
    assert_eq!(
        complete(&h, &h, &h, &h, h.command()).await,
        Err(PasskeyError::Unavailable)
    );
    h.unavailable.store(false, Ordering::SeqCst);
    h.changed.store(true, Ordering::SeqCst);
    assert_eq!(
        complete(&h, &h, &h, &h, h.command()).await,
        Err(PasskeyError::StateChanged)
    );
    assert_eq!(*h.commits.lock().unwrap(), 0);
}

/// Public options never escape a failed begin transaction; server data is redacted.
#[tokio::test]
async fn begin_commits_before_public_options() {
    let h = Harness::new();
    let snapshot = || BeginSnapshot {
        ceremony: h.ceremony(),
        user_handle: [3; 16],
        account_name: "test".into(),
        display_name: "Test".into(),
        credentials: vec![ServerData::new(vec![2]).unwrap()],
    };
    h.unavailable.store(true, Ordering::SeqCst);
    assert_eq!(
        begin(&h, &h, &h, &h, snapshot()).await,
        Err(PasskeyError::Unavailable)
    );
    assert_eq!(h.begins.load(Ordering::SeqCst), 0);
    h.unavailable.store(false, Ordering::SeqCst);
    assert_eq!(begin(&h, &h, &h, &h, snapshot()).await.unwrap(), b"public");
    assert_eq!(h.begins.load(Ordering::SeqCst), 1);
    assert!(
        !format!("{:?}", ServerData::new(b"server secret".to_vec()).unwrap())
            .contains("server secret")
    );
}
