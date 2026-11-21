//! Independent product hosts exercise the same orchestration and denial rules.
use identity_core_application::{
    delegation::*,
    ports::{clock::Clock, error::DependencyError},
    vault::*,
};
use identity_core_domain::{
    connection::{CredentialState, RefreshOutcome},
    delegation::*,
    identity::*,
};
use jiff::Timestamp;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use uuid::Uuid;

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_second(100).unwrap()
    }
}
struct Host {
    grant: Mutex<Delegation>,
    binding: ConsentBinding,
    employer_allows: bool,
    operations: Mutex<Vec<(String, [u8; 32])>>,
}
impl DelegationPolicy for Host {
    async fn current_binding(&self, _: DelegationId) -> Result<ConsentBinding, DelegationError> {
        if !self.employer_allows {
            return Err(DelegationError::Denied);
        }
        Ok(self.binding.clone())
    }
}
impl DelegationStore for Host {
    async fn load(&self, id: DelegationId) -> Result<Delegation, DelegationError> {
        let grant = self.grant.lock().unwrap();
        if grant.id != id || grant.binding.context != self.binding.context {
            return Err(DelegationError::Denied);
        }
        Ok(grant.clone())
    }
    async fn admit(
        &self,
        _: &Delegation,
        current: &ConsentBinding,
        scopes: &[String],
        operation: &str,
        digest: &[u8; 32],
        now: Timestamp,
    ) -> Result<Admission, DelegationError> {
        let mut grant = self.grant.lock().unwrap();
        grant
            .check(current, scopes, now)
            .map_err(DelegationError::Rule)?;
        let mut ops = self.operations.lock().unwrap();
        if let Some((_, old)) = ops.iter().find(|(key, _)| key == operation) {
            return if old == digest {
                Ok(Admission::AlreadyRecorded)
            } else {
                Err(DelegationError::Denied)
            };
        }
        grant.admitted_calls += 1;
        ops.push((operation.to_owned(), *digest));
        Ok(Admission::Dispatch)
    }
    async fn finalize_consent(&self, proposed: &Delegation) -> Result<(), DelegationError> {
        if !self.employer_allows || proposed.binding != self.binding {
            return Err(DelegationError::Denied);
        }
        let mut stored = self.grant.lock().unwrap();
        if stored.id != proposed.id || stored.revoked || stored.admitted_calls != 0 {
            return Err(DelegationError::Denied);
        }
        *stored = proposed.clone();
        Ok(())
    }
    async fn revoke(&self, _: DelegationId) -> Result<(), DelegationError> {
        self.grant.lock().unwrap().revoked = true;
        Ok(())
    }
}
fn host(product: u128) -> Host {
    let binding = ConsentBinding {
        context: DelegationContext {
            product: Uuid::from_u128(product),
            deployment: Uuid::from_u128(2),
            owner: IdentityRef::new(
                IdentityId::from_uuid(Uuid::from_u128(3)),
                IdentityScope::Application {
                    directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(4)),
                },
            ),
        },
        agent: AgentId::from_uuid(Uuid::from_u128(5)),
        connection: ConnectionId::from_uuid(Uuid::from_u128(6)),
        connection_generation: 1,
        security_revision: 1,
        mapping_revision: 1,
        audience: "https://executor.test".into(),
        scopes: vec!["calendar.read".into()],
    };
    Host {
        grant: Mutex::new(Delegation {
            id: DelegationId::from_uuid(Uuid::from_u128(7)),
            binding: binding.clone(),
            created_at: Timestamp::from_second(90).unwrap(),
            expires_at: Timestamp::from_second(200).unwrap(),
            call_limit: 2,
            admitted_calls: 0,
            revoked: false,
        }),
        binding,
        employer_allows: true,
        operations: Mutex::new(vec![]),
    }
}
async fn execute(host: &Host, key: &str) -> Result<Admission, DelegationError> {
    authorize_use(
        host,
        host,
        &FixedClock,
        DelegationId::from_uuid(Uuid::from_u128(7)),
        &["calendar.read".into()],
        key,
        &[0; 32],
    )
    .await
}
#[tokio::test]
async fn customer_and_workforce_share_rules_with_independent_policy_and_state() {
    for product in [10, 20] {
        let h = host(product);
        assert_eq!(execute(&h, "one").await, Ok(Admission::Dispatch));
        assert_eq!(execute(&h, "one").await, Ok(Admission::AlreadyRecorded));
        assert_eq!(execute(&h, "two").await, Ok(Admission::Dispatch));
        assert_eq!(
            execute(&h, "three").await,
            Err(DelegationError::Rule(DelegationDenial::BudgetExhausted))
        );
        h.revoke(DelegationId::from_uuid(Uuid::from_u128(7)))
            .await
            .unwrap();
        assert_eq!(
            execute(&h, "four").await,
            Err(DelegationError::Rule(DelegationDenial::Revoked))
        );
    }
    let mut workforce = host(20);
    workforce.employer_allows = false;
    assert_eq!(
        execute(&workforce, "one").await,
        Err(DelegationError::Denied)
    );
    assert_eq!(execute(&host(10), "one").await, Ok(Admission::Dispatch));
}
#[tokio::test]
async fn namespace_revisions_expiry_and_scope_cannot_be_substituted() {
    for product in [10, 20] {
        let mut h = host(product);
        h.binding.context.product = Uuid::from_u128(if product == 10 { 20 } else { 10 });
        assert_eq!(execute(&h, "one").await, Err(DelegationError::Denied));
        let mut h = host(product);
        h.binding.connection_generation += 1;
        assert_eq!(
            execute(&h, "one").await,
            Err(DelegationError::Rule(DelegationDenial::BindingChanged))
        );
        let h = host(product);
        h.grant.lock().unwrap().expires_at = FixedClock.now();
        assert_eq!(
            execute(&h, "one").await,
            Err(DelegationError::Rule(DelegationDenial::InvalidLifetime))
        );
        let h = host(product);
        assert_eq!(
            authorize_use(
                &h,
                &h,
                &FixedClock,
                DelegationId::from_uuid(Uuid::from_u128(7)),
                &["calendar.write".into()],
                "one",
                &[0; 32]
            )
            .await,
            Err(DelegationError::Rule(DelegationDenial::ScopeDenied))
        );
    }
}
struct Vault {
    context: VaultContext,
    state: Mutex<CredentialState>,
    calls: AtomicUsize,
}
impl VaultStore for Vault {
    async fn claim_refresh(&self, context: VaultContext) -> Result<RefreshClaim, DependencyError> {
        if context != self.context {
            return Err(DependencyError::InvalidData);
        }
        let mut state = self.state.lock().unwrap();
        match state.claim_refresh(1) {
            Ok(next) => {
                *state = next;
                Ok(RefreshClaim::Claimed(
                    RefreshFence {
                        context,
                        operation: 1,
                    },
                    RefreshRequest {
                        client_id: "test".into(),
                        client_secret: ProviderSecret::new("secret".into()).unwrap(),
                        refresh_token: ProviderSecret::new("refresh".into()).unwrap(),
                    },
                ))
            }
            Err(_) => Ok(RefreshClaim::Status(match *state {
                CredentialState::Disconnected => RefreshStatus::Disconnected,
                CredentialState::OutcomeUnknown | CredentialState::ReconnectRequired => {
                    RefreshStatus::ReconnectRequired
                }
                _ => RefreshStatus::Busy,
            })),
        }
    }
    async fn finish_refresh(
        &self,
        fence: RefreshFence,
        outcome: RefreshResult,
    ) -> Result<RefreshStatus, DependencyError> {
        if fence.context != self.context {
            return Err(DependencyError::InvalidData);
        }
        let mut state = self.state.lock().unwrap();
        *state = state
            .finish_refresh(fence.operation, outcome.outcome())
            .map_err(|_| DependencyError::InvalidData)?;
        Ok(if *state == CredentialState::Ready {
            RefreshStatus::Ready
        } else {
            RefreshStatus::ReconnectRequired
        })
    }
    async fn disconnect(&self, context: VaultContext) -> Result<(), DependencyError> {
        if context != self.context {
            return Err(DependencyError::InvalidData);
        }
        *self.state.lock().unwrap() = CredentialState::Disconnected;
        Ok(())
    }
}
impl OAuthConnectionProvider for Vault {
    async fn refresh(&self, _: RefreshRequest) -> RefreshResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        RefreshResult::Failure(RefreshOutcome::Uncertain)
    }
}
#[tokio::test]
async fn shared_vault_blocks_replay_and_disconnected_use_in_both_hosts() {
    for product in [10, 20] {
        let h = host(product);
        let context = VaultContext {
            owner: h.binding.context,
            connection: h.binding.connection,
            generation: 1,
        };
        let v = Vault {
            context,
            state: Mutex::new(CredentialState::Ready),
            calls: AtomicUsize::new(0),
        };
        assert_eq!(
            refresh_connection(&v, &v, context).await,
            Ok(RefreshStatus::ReconnectRequired)
        );
        assert_eq!(
            refresh_connection(&v, &v, context).await,
            Ok(RefreshStatus::ReconnectRequired)
        );
        v.disconnect(context).await.unwrap();
        assert_eq!(
            refresh_connection(&v, &v, context).await,
            Ok(RefreshStatus::Disconnected)
        );
        assert_eq!(v.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn consent_finalization_checks_current_host_policy_and_immutable_binding() {
    for product in [10, 20] {
        let mut h = host(product);
        let grant = h.grant.lock().unwrap().clone();
        assert_eq!(finalize_consent(&h, &h, &FixedClock, &grant).await, Ok(()));
        let mut changed = grant.clone();
        changed.binding.connection_generation += 1;
        assert_eq!(
            finalize_consent(&h, &h, &FixedClock, &changed).await,
            Err(DelegationError::Rule(DelegationDenial::BindingChanged))
        );
        changed = grant.clone();
        changed.admitted_calls = 1;
        assert_eq!(
            finalize_consent(&h, &h, &FixedClock, &changed).await,
            Err(DelegationError::Denied)
        );
        h.employer_allows = false;
        assert_eq!(
            finalize_consent(&h, &h, &FixedClock, &grant).await,
            Err(DelegationError::Denied)
        );
    }
}
