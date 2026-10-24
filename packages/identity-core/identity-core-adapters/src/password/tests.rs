//! Password compatibility, preflight and deterministic worker lifecycle tests.
use super::*;
use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

/// Fixed RustCrypto 0.5.3 default-profile vector for exact UTF-8 input.
const FIXTURE: &str = "$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q";
/// Password matching the fixed fixture, including surrounding spaces.
const SECRET: &str = " correct café ";
/// Wraps a bounded test password.
fn password(value: &str) -> Password {
    Password::new(value.into()).unwrap()
}
/// Wraps a bounded test PHC string.
fn hash(value: &str) -> PasswordHash {
    PasswordHash::new(value.into()).unwrap()
}

/// Every configured boundary and checked aggregate allocation is enforced.
#[test]
fn configuration_bounds() {
    for (m, t, p, n) in [
        (19455, 2, 1, 1),
        (65537, 2, 1, 1),
        (19456, 1, 1, 1),
        (19456, 5, 1, 1),
        (19456, 2, 0, 1),
        (19456, 2, 5, 1),
        (19456, 2, 1, 0),
        (65536, 2, 1, 5),
        (19456, 2, 1, usize::MAX),
    ] {
        assert!(Argon2Config::new(m, t, p, n).is_err());
    }
    for (m, t, p, n) in [(19456, 2, 1, 1), (65536, 4, 4, 4)] {
        assert!(Argon2Config::new(m, t, p, n).is_ok());
    }
}

/// Malformed or incompatible records never reach admission or expensive work.
#[tokio::test]
async fn invalid_phc_precedes_work() {
    let config = Argon2Config::default();
    let verifier = Argon2PasswordVerifier {
        config,
        pool: WorkPool::new(1),
        dummy: Arc::new(hash(FIXTURE)),
    };
    verifier.pool.permits.close();
    let mut cases = vec![String::new(), "x".repeat(4097)];
    for (from, to) in [
        ("argon2id", "argon2i"),
        ("v=19", "v=16"),
        ("v=19$", ""),
        ("m=19456", "m=65536"),
        ("m=19456", "m=4294967295"),
        ("t=2", "t=3"),
        ("p=1", "p=2"),
        ("m=19456,", ""),
        ("m=19456", "m=19456,m=19456"),
        ("m=19456", "m=19456,x=1"),
        ("m=19456", "m=oops"),
        ("BwcHBwcHBwcHBwcHBwcHBw", "BwcH"),
        ("BwcHBwcHBwcHBwcHBwcHBw", "!!!!!!!!!!!!!!!!!!!!!!"),
        (
            "oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q",
            "BwcHBwcHBwcHBwcHBwcHBw",
        ),
    ] {
        cases.push(FIXTURE.replace(from, to));
    }
    cases.push(FIXTURE.rsplit_once('$').unwrap().0.into());
    for encoded in cases {
        assert!(matches!(
            preflight(&encoded, config),
            Err(DependencyError::InvalidData)
        ));
        if !encoded.is_empty() && encoded.len() <= PasswordHash::MAX_BYTES {
            assert_eq!(
                verifier.verify(&password(SECRET), &hash(&encoded)).await,
                Err(DependencyError::InvalidData)
            );
        }
    }
    assert_eq!(
        verifier.verify(&password(SECRET), &hash(FIXTURE)).await,
        Err(DependencyError::Unavailable)
    );
}

/// Real hashing preserves UTF-8 bytes, whitespace and mismatch semantics.
#[tokio::test]
async fn fixed_fixture_and_exact_bytes() {
    let verifier = Argon2PasswordVerifier::new(Argon2Config::default())
        .await
        .unwrap();
    for (input, expected) in [
        (SECRET, true),
        ("correct café", false),
        (" correct cafe ", false),
        (" correct cafe\u{301} ", false),
        ("wrong", false),
    ] {
        assert_eq!(
            verifier.verify(&password(input), &hash(FIXTURE)).await,
            Ok(expected)
        );
    }
    let debug = format!("{verifier:?}");
    assert!(!debug.contains(verifier.dummy.expose_secret()));
    assert!(!debug.contains(SECRET));
}

/// Predictable seed used only to prove dummy hashing and verification outcomes.
struct Seed;
/// Supplies ASCII seed bytes so its dummy password can be submitted exactly.
impl Entropy for Seed {
    /// Fills both salt and password with test-only data.
    fn fill(&self, bytes: &mut [u8]) -> Result<(), DependencyError> {
        bytes.fill(b'a');
        Ok(())
    }
}
/// Entropy source that fails after partially writing output.
struct FailedEntropy;
/// Exercises failure before a verifier can be returned.
impl Entropy for FailedEntropy {
    /// Returns failure even though some output bytes changed.
    fn fill(&self, bytes: &mut [u8]) -> Result<(), DependencyError> {
        bytes[0] = 1;
        Err(DependencyError::Unavailable)
    }
}

/// Dummy initialization hashes the configured profile and verification uses real work.
#[tokio::test]
async fn dummy_profile_and_failures() {
    let config = Argon2Config::new(19456, 3, 2, 1).unwrap();
    let verifier = Argon2PasswordVerifier::initialize(config, WorkPool::new(1), &Seed)
        .await
        .unwrap();
    preflight(verifier.dummy.expose_secret(), config).unwrap();
    assert_eq!(
        verifier
            .verify_encoded(&password(&"a".repeat(32)), &verifier.dummy)
            .await,
        Ok(true)
    );
    assert_eq!(
        verifier
            .verify_encoded(&password("wrong"), &verifier.dummy)
            .await,
        Ok(false)
    );
    for input in [&"a".repeat(32), "wrong"] {
        assert_eq!(verifier.verify_dummy(&password(input)).await, Ok(()));
    }
    let permit = verifier.pool.permits.clone().try_acquire_owned().unwrap();
    assert_eq!(
        verifier.clone().verify_dummy(&password("wrong")).await,
        Err(DependencyError::Unavailable)
    );
    drop(permit);
    assert!(
        Argon2PasswordVerifier::initialize(config, WorkPool::new(1), &FailedEntropy)
            .await
            .is_err()
    );
    let pool = WorkPool::new(1);
    pool.permits.close();
    assert!(
        Argon2PasswordVerifier::initialize(config, pool, &Seed)
            .await
            .is_err()
    );
    let fresh = Argon2PasswordVerifier::new(config).await.unwrap();
    let other = Argon2PasswordVerifier::new(config).await.unwrap();
    assert_ne!(fresh.dummy.expose_secret(), other.dummy.expose_secret());
}

/// Missing runtime is an ordinary sanitized failure rather than a panic.
#[test]
fn missing_runtime_fails_closed() {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let pool = WorkPool::new(1);
    let mut future = Box::pin(pool.run(|| Ok(())));
    assert_eq!(
        future.as_mut().poll(&mut context),
        Poll::Ready(Err(DependencyError::Unavailable))
    );
    let mut initialize = Box::pin(Argon2PasswordVerifier::new(Argon2Config::default()));
    assert!(matches!(
        initialize.as_mut().poll(&mut context),
        Poll::Ready(Err(DependencyError::Unavailable))
    ));
}

/// Clone-wide admission stays occupied after caller cancellation until worker exit.
#[tokio::test]
async fn cancellation_retains_capacity() {
    let pool = WorkPool::new(1);
    let worker_pool = pool.clone();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let caller = tokio::spawn(async move {
        worker_pool
            .run(move || {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            })
            .await
    });
    started_rx.await.unwrap();
    assert_eq!(
        pool.clone().run(|| Ok(())).await,
        Err(DependencyError::Unavailable)
    );
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    assert_eq!(
        pool.clone().run(|| Ok(())).await,
        Err(DependencyError::Unavailable)
    );
    release_tx.send(()).unwrap();
    let permit = pool.permits.clone().acquire_owned().await.unwrap();
    drop(permit);
    assert_eq!(pool.run(|| Ok(())).await, Ok(()));
}

/// Blocking worker errors and panics release permits and map to sanitized outcomes.
#[tokio::test]
async fn worker_failure_releases_capacity() {
    let pool = WorkPool::new(1);
    assert_eq!(
        pool.run(|| Err::<(), _>(DependencyError::Unavailable))
            .await,
        Err(DependencyError::Unavailable)
    );
    assert_eq!(
        pool.run(|| -> Result<(), DependencyError> { panic!("test worker failure") })
            .await,
        Err(DependencyError::Unavailable)
    );
    assert_eq!(pool.run(|| Ok(())).await, Ok(()));
}

mod application;

/// Enrollment produces unique supported salts and preserves exact password bytes.
#[tokio::test]
async fn enrollment_matches_profile_and_preserves_bytes() {
    let verifier = Argon2PasswordVerifier::new(Argon2Config::default())
        .await
        .unwrap();
    let first = verifier.hash(&password(SECRET)).await.unwrap();
    let second = verifier.hash(&password(SECRET)).await.unwrap();
    assert_ne!(first.expose_secret(), second.expose_secret());
    verifier.validate_hash(&first).unwrap();
    assert!(verifier.verify(&password(SECRET), &first).await.unwrap());
    assert!(
        !verifier
            .verify(&password(SECRET.trim()), &first)
            .await
            .unwrap()
    );
    assert!(!format!("{first:?}").contains(first.expose_secret()));
}

/// Failed entropy cannot produce a password hash or consume expensive capacity.
#[tokio::test]
async fn enrollment_entropy_failure() {
    /// A failed OS entropy stand-in; partial bytes must be discarded.
    struct Failed;
    /// Always fails after touching the output.
    impl Entropy for Failed {
        /// Simulates an incomplete random fill.
        fn fill(&self, output: &mut [u8]) -> Result<(), DependencyError> {
            output.fill(7);
            Err(DependencyError::Unavailable)
        }
    }
    let verifier = Argon2PasswordVerifier::new(Argon2Config::default())
        .await
        .unwrap();
    assert!(matches!(
        verifier.hash_with(&password(SECRET), &Failed).await,
        Err(DependencyError::Unavailable)
    ));
    verifier.pool.permits.close();
    assert!(matches!(
        verifier.hash(&password(SECRET)).await,
        Err(DependencyError::Unavailable)
    ));
}
