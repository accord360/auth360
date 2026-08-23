//! Identifier normalization and non-enumerating lookup shaping.
//!
//! Both planes resolve a login identifier the same way: normalize it, look it up
//! in *that plane's* table, and then refuse to let the outcome reveal which step
//! failed. The normalization is shared so a value that identifies a User at
//! signup identifies the same User at login. The lookup shaping is shared
//! because "collapse every failure into one response" is easy to write correctly
//! once and easy to get wrong in each of a dozen handlers.

use crate::domain::normalize_email;
use crate::error::KernelError;

/// A login identifier in both the form to display and the form to match on.
///
/// Uniqueness and lookup always use `normalized`; `display` is retained only for
/// presentation and for delivering mail. Which table it is matched against is
/// the caller's concern — this type is plane-neutral and confers nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NormalizedIdentifier {
    display: String,
    normalized: String,
}

impl NormalizedIdentifier {
    /// Normalizes an email identifier, rejecting unsupported forms.
    ///
    /// Validation happens before any lookup so a malformed value never reaches a
    /// query. Note that this returns a *field validation* error rather than an
    /// authentication failure: an unparseable address is a client bug, and it
    /// reveals nothing about whether any User exists.
    pub(crate) fn parse_email(value: &str) -> Result<Self, KernelError> {
        let (display, normalized) = normalize_email(value)?;
        Ok(Self {
            display,
            normalized,
        })
    }

    pub(crate) fn display(&self) -> &str {
        &self.display
    }

    /// The value to match against a stored `normalized_value` column.
    pub(crate) fn normalized(&self) -> &str {
        &self.normalized
    }
}

/// Accumulates the conditions an authentication attempt must satisfy without
/// letting any single one become observable.
///
/// The pattern this replaces is a chain of early returns — one for "no such
/// identifier", one for "wrong password", one for "disabled", one for
/// "throttled" — each of which is a separate observable branch even when every
/// arm returns the same error type, because they return at different times and
/// after different amounts of work.
///
/// [`require`](Self::require) never short-circuits: every condition is folded in
/// and the verdict is only read at [`into_result`](Self::into_result), which
/// always produces the same error.
#[derive(Debug)]
pub(crate) struct BoundedLookup<T> {
    candidate: Option<T>,
    admissible: bool,
}

impl<T> BoundedLookup<T> {
    /// Begins from a lookup that may or may not have found a row.
    ///
    /// A miss is not an error yet, and must not be: the caller still has to
    /// perform a dummy credential verification so that a miss costs the same as
    /// a hit.
    pub(crate) fn found(candidate: Option<T>) -> Self {
        Self {
            candidate,
            admissible: true,
        }
    }

    /// Folds in a condition evaluated by the caller.
    ///
    /// Deliberately takes an already-computed `bool` rather than a closure, so
    /// the work behind it has happened unconditionally by the time it is folded
    /// in. Use this for anything whose cost is observable, such as credential
    /// verification or a throttle decision.
    #[must_use]
    pub(crate) fn require(mut self, condition: bool) -> Self {
        self.admissible &= condition;
        self
    }

    /// Folds in a condition about the candidate row itself.
    ///
    /// Safe to express lazily: it only inspects a row already in memory, so it
    /// adds no measurable work, and on a miss it contributes nothing rather than
    /// defaulting to "satisfied".
    #[must_use]
    pub(crate) fn require_of(mut self, predicate: impl FnOnce(&T) -> bool) -> Self {
        let satisfied = self.candidate.as_ref().is_some_and(predicate);
        self.admissible &= satisfied;
        self
    }

    /// Yields the row, or the single bounded failure.
    ///
    /// Every rejection — unknown identifier, wrong credential, disabled User,
    /// unverified identifier, recovery-required User, foreign-plane credential,
    /// throttled attempt — arrives here as the same error. Callers that need to
    /// distinguish a throttle for backoff purposes must decide that *before*
    /// building the lookup, and must still not vary the response body.
    pub(crate) fn into_result(self) -> Result<T, KernelError> {
        match self.candidate {
            Some(candidate) if self.admissible => Ok(candidate),
            _ => Err(KernelError::invalid_credentials()),
        }
    }

    /// Whether the attempt would succeed, without consuming the lookup.
    ///
    /// For audit and metrics only. Recording *that* an attempt failed is fine;
    /// recording *why* in a public response is what this type prevents.
    pub(crate) fn is_admissible(&self) -> bool {
        self.candidate.is_some() && self.admissible
    }
}

#[cfg(test)]
mod tests {
    use super::{BoundedLookup, NormalizedIdentifier};

    #[derive(Debug, PartialEq, Eq)]
    struct Row {
        active: bool,
        has_credential: bool,
    }

    #[test]
    fn identifiers_normalize_for_matching_and_retain_display_form() {
        let identifier = NormalizedIdentifier::parse_email("  Ada@Example.COM ").expect("valid");
        assert_eq!(identifier.normalized(), "ada@example.com");
        // The trimmed original casing is kept for mail and presentation.
        assert_eq!(identifier.display(), "Ada@Example.COM");

        // Two spellings of one address must match the same stored row, or a User
        // could create a second identity by changing case.
        let other = NormalizedIdentifier::parse_email("ADA@EXAMPLE.COM").expect("valid");
        assert_eq!(identifier.normalized(), other.normalized());
    }

    #[test]
    fn malformed_identifiers_are_rejected_before_any_lookup() {
        for rejected in [
            "",
            "ada",
            "ada@",
            "@example.com",
            "ada@@example.com",
            "ada..cheshire@example.com",
            ".ada@example.com",
            "ada@example..com",
            "ada@-example.com",
        ] {
            assert!(
                NormalizedIdentifier::parse_email(rejected).is_err(),
                "`{rejected}` must be rejected"
            );
        }
    }

    /// The property that matters: no rejection is distinguishable from another.
    /// If this test can tell two failures apart, so can an attacker enumerating
    /// which emails are registered.
    #[test]
    fn every_rejection_produces_one_indistinguishable_failure() {
        let active = || {
            Some(Row {
                active: true,
                has_credential: true,
            })
        };

        let unknown_identifier = BoundedLookup::<Row>::found(None)
            .require(true)
            .require_of(|row| row.active)
            .into_result();
        let wrong_credential = BoundedLookup::found(active())
            .require(false)
            .require_of(|row| row.active)
            .into_result();
        let disabled_user = BoundedLookup::found(Some(Row {
            active: false,
            has_credential: true,
        }))
        .require(true)
        .require_of(|row| row.active)
        .into_result();
        let no_credential = BoundedLookup::found(Some(Row {
            active: true,
            has_credential: false,
        }))
        .require(true)
        .require_of(|row| row.active && row.has_credential)
        .into_result();
        let throttled = BoundedLookup::found(active())
            .require(false) // the throttle verdict
            .require_of(|row| row.active)
            .into_result();

        let rendered = [
            unknown_identifier,
            wrong_credential,
            disabled_user,
            no_credential,
            throttled,
        ]
        .map(|outcome| {
            format!(
                "{:?}",
                outcome.expect_err("every one of these must be refused")
            )
        });

        for failure in &rendered {
            assert_eq!(
                failure, &rendered[0],
                "authentication failures must be indistinguishable"
            );
        }
    }

    #[test]
    fn an_admissible_lookup_yields_its_row() {
        let lookup = BoundedLookup::found(Some(Row {
            active: true,
            has_credential: true,
        }))
        .require(true)
        .require_of(|row| row.active && row.has_credential);
        assert!(lookup.is_admissible());
        assert_eq!(
            lookup.into_result().expect("admissible"),
            Row {
                active: true,
                has_credential: true
            }
        );
    }

    /// A single false condition must sink the attempt no matter what order it
    /// arrives in, and no later `require(true)` may rehabilitate it.
    #[test]
    fn conditions_accumulate_and_cannot_be_rehabilitated() {
        let lookup = BoundedLookup::found(Some(Row {
            active: true,
            has_credential: true,
        }))
        .require(false)
        .require(true)
        .require_of(|row| row.active)
        .require(true);
        assert!(!lookup.is_admissible());
        assert!(lookup.into_result().is_err());

        // A miss stays a miss even when every stated condition holds.
        let missed = BoundedLookup::<Row>::found(None)
            .require(true)
            .require(true);
        assert!(!missed.is_admissible());
        assert!(missed.into_result().is_err());
    }
}
