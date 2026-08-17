//! Identifiers for Auth360's two identity planes.
//!
//! Auth360 keeps management identities and application identities deliberately
//! separate. The management plane administers Tenants and Realms; the
//! application plane authenticates to customer applications inside exactly one
//! Realm. Neither identity may be substituted for the other, so the two planes
//! do not share an identifier type and there is **no conversion** between a
//! management identifier and a Realm identifier — not even a fallible one.
//!
//! Each identifier also carries a distinct textual prefix that is validated on
//! construction and on deserialization. That makes plane confusion fail closed
//! at the wire boundary rather than at a query that happens to return no rows:
//! a `usr_…` value simply cannot deserialize into a [`RealmUserId`].

use serde::{Deserialize, Serialize};

/// Which identity plane an identifier belongs to.
///
/// Audit attribution records this alongside the actor so a management mutation
/// and an application login are never presented as the same kind of event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane {
    /// Auth360 management: Users, Tenants, management Groups, and roles.
    Management,
    /// Realm-local application identity and the OAuth protocol.
    Application,
}

/// An identifier value did not carry the prefix its type requires.
///
/// The message names only the expected prefix, never the rejected value, so a
/// deserialization error cannot echo an attacker-supplied identifier back into
/// logs or responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentifierError {
    expected_prefix: &'static str,
}

impl IdentifierError {
    pub const fn expected_prefix(self) -> &'static str {
        self.expected_prefix
    }
}

impl std::fmt::Display for IdentifierError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "identifier must start with `{}_`",
            self.expected_prefix
        )
    }
}

impl std::error::Error for IdentifierError {}

/// Longest accepted suffix after the prefix and separator.
///
/// Generated identifiers use a 32-character simple UUID; the allowance above
/// that covers descriptive migration-era values such as `wsp_legacy_platform`
/// while still bounding anything that reaches a query parameter.
const MAX_SUFFIX_LEN: usize = 48;

fn is_prefixed(value: &str, prefix: &'static str) -> bool {
    let Some(suffix) = value
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('_'))
    else {
        return false;
    };

    !suffix.is_empty()
        && suffix.len() <= MAX_SUFFIX_LEN
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

macro_rules! prefixed_identifier {
    ($(#[$meta:meta])* $name:ident, $prefix:literal, $plane:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Textual prefix every value of this type carries, without the separator.
            pub const PREFIX: &'static str = $prefix;

            /// Identity plane this identifier belongs to.
            pub const PLANE: Plane = $plane;

            /// Accepts only values carrying this type's prefix.
            ///
            /// This is the sole constructor: there is no `From<String>`, so a
            /// value from another plane cannot be adopted without passing the
            /// check.
            pub fn parse(value: impl Into<String>) -> Result<Self, IdentifierError> {
                let value = value.into();
                if is_prefixed(&value, Self::PREFIX) {
                    Ok(Self(value))
                } else {
                    Err(IdentifierError {
                        expected_prefix: Self::PREFIX,
                    })
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl std::str::FromStr for $name {
            type Err = IdentifierError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::parse(value)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::parse(value).map_err(serde::de::Error::custom)
            }
        }
    };
}

/// Declares the whole identifier inventory in one place.
///
/// Expanding a single list keeps the test-only facts table complete by
/// construction, so a new identifier cannot be added without its prefix and
/// plane being covered by the separation tests below.
macro_rules! identifiers {
    ($( $(#[$meta:meta])* $name:ident => $prefix:literal, $plane:expr ; )*) => {
        $( prefixed_identifier!($(#[$meta])* $name, $prefix, $plane); )*

        #[cfg(test)]
        const INVENTORY: &[IdentifierFacts] = &[
            $( IdentifierFacts {
                type_name: stringify!($name),
                prefix: $name::PREFIX,
                plane: $name::PLANE,
                parses: |value| $name::parse(value).is_ok(),
            }, )*
        ];
    };
}

identifiers! {
    // ----- Management plane: global Auth360 identities -----

    /// A global Auth360 management User. One User administers any number of
    /// Tenants through [`TenantUserMappingId`]; it is never a Realm subject.
    UserId => "usr", Plane::Management;
    /// A verified login identifier belonging to a management User.
    UserIdentifierId => "uid", Plane::Management;
    /// A management password credential. Only its verifier is ever stored.
    UserCredentialId => "ucr", Plane::Management;
    /// A revocable server-side management session.
    UserSessionId => "uss", Plane::Management;
    /// One throttled management authentication attempt.
    UserAuthAttemptId => "uaa", Plane::Management;

    // ----- Management plane: the managed control plane -----

    /// A customer ownership boundary. Replaces the retired Workspace.
    TenantId => "tnt", Plane::Management;
    /// Membership of a global management User in one Tenant. Revocable
    /// independently per Tenant and never an owner of credentials.
    TenantUserMappingId => "tum", Plane::Management;
    /// A pending or settled invitation to join one Tenant.
    TenantInvitationId => "tin", Plane::Management;
    /// Ownership of one managed Realm by exactly one Tenant. A standalone
    /// Realm has no such mapping.
    TenantRealmMappingId => "trm", Plane::Management;
    /// A Tenant-owned management Group. Confers management authority only.
    GroupId => "grp", Plane::Management;
    /// Membership of a management User in a management Group.
    GroupUserMappingId => "gum", Plane::Management;

    // ----- Management plane: authorization -----

    /// A built-in or Tenant-owned management role.
    RoleId => "rol", Plane::Management;
    /// One management permission held by a management role.
    RolePermissionMappingId => "rpm", Plane::Management;
    /// A named collection of Tenant resources a role mapping applies over.
    ResourceSetId => "rst", Plane::Management;
    /// One resource, or one kind-wide selector, inside a resource set.
    ResourceSetResourceMappingId => "rsm", Plane::Management;
    /// A management role mapped directly to a management User.
    UserRoleMappingId => "urm", Plane::Management;
    /// A management role mapped to a management Group.
    GroupRoleMappingId => "grm", Plane::Management;

    // ----- Realm scope shared by both planes as a target -----

    /// An OAuth authorization server. Management operations name a Realm as a
    /// target; Realm-plane records are owned by one.
    RealmId => "rlm", Plane::Management;
    /// An OAuth Client registered in one Realm.
    ClientId => "cli", Plane::Management;

    // ----- Application plane: Realm-local identities -----

    /// An application User owned by exactly one Realm, with independent
    /// identifiers, credentials, sessions, and lifecycle.
    RealmUserId => "rusr", Plane::Application;
    /// A Realm User login identifier, unique only within its Realm.
    RealmUserIdentifierId => "ruid", Plane::Application;
    /// A Realm User password credential. Never valid in another Realm.
    RealmUserCredentialId => "rucr", Plane::Application;
    /// A revocable Realm User session bound to one Realm.
    RealmUserSessionId => "russ", Plane::Application;
    /// One throttled Realm authentication attempt.
    RealmUserAuthAttemptId => "ruaa", Plane::Application;
    /// A Realm-local application Group.
    RealmGroupId => "rgrp", Plane::Application;
    /// Membership of a Realm User in a Realm Group.
    RealmGroupUserMappingId => "rgum", Plane::Application;

    // ----- Application plane: application authorization -----

    /// A Realm-defined application role.
    RealmRoleId => "rrol", Plane::Application;
    /// One application permission held by a Realm role.
    RealmRolePermissionMappingId => "rrpm", Plane::Application;
    /// A Realm role mapped directly to a Realm User.
    RealmUserRoleMappingId => "rurm", Plane::Application;
    /// A Realm role mapped to a Realm Group.
    RealmGroupRoleMappingId => "rgrm", Plane::Application;
    /// Direct Client access held by a Realm User.
    ClientUserMappingId => "cum", Plane::Application;
    /// Client access held by a Realm Group, inherited by its members.
    ClientGroupMappingId => "cgm", Plane::Application;
    /// One scope a Client is allowed to request.
    ClientScopeMappingId => "csm", Plane::Application;

    // ----- Application plane: OAuth protocol state -----

    /// A server-controlled authorization interaction spanning hosted login and
    /// consent. The browser only ever holds its opaque handle.
    AuthorizationInteractionId => "aix", Plane::Application;
    /// A recorded consent decision for one Client and scope set.
    ConsentDecisionId => "cnd", Plane::Application;
    /// A single-use authorization code. Only its verifier digest is stored.
    AuthorizationCodeId => "azc", Plane::Application;
    /// A refresh-token family. Replay of any member revokes the whole family.
    RefreshFamilyId => "rtf", Plane::Application;
    /// One rotation of a refresh token inside its family.
    RefreshTokenId => "rtk", Plane::Application;
    /// Evidence that a token was issued. Carries no token material.
    IssuedTokenId => "itk", Plane::Application;
}

#[cfg(test)]
struct IdentifierFacts {
    type_name: &'static str,
    prefix: &'static str,
    plane: Plane,
    parses: fn(&str) -> bool,
}

#[cfg(test)]
mod tests {
    use super::{INVENTORY, Plane, RealmUserId, TenantId, UserId, UserSessionId};
    use std::collections::HashMap;

    /// Two identifiers sharing a prefix would let a value of one type parse as
    /// the other, which is exactly the plane confusion the prefixes exist to
    /// prevent.
    #[test]
    fn every_identifier_prefix_is_unique() {
        let mut seen: HashMap<&str, &str> = HashMap::new();
        for facts in INVENTORY {
            if let Some(previous) = seen.insert(facts.prefix, facts.type_name) {
                panic!(
                    "{} and {} both claim the `{}_` prefix",
                    previous, facts.type_name, facts.prefix
                );
            }
        }
    }

    /// The load-bearing property of this module: a well-formed identifier from
    /// one type is rejected by every other type, so no management identifier
    /// can be accepted where a Realm identifier is expected, and no Realm
    /// identifier can reach a management query.
    #[test]
    fn an_identifier_never_parses_as_any_other_type() {
        for facts in INVENTORY {
            let value = format!("{}_0190f0c8b1d47c8fa1b2c3d4e5f60718", facts.prefix);
            assert!(
                (facts.parses)(&value),
                "{} must accept its own value",
                facts.type_name
            );

            for other in INVENTORY {
                if other.prefix == facts.prefix {
                    continue;
                }
                assert!(
                    !(other.parses)(&value),
                    "{} accepted a {} value; the planes are no longer separated",
                    other.type_name,
                    facts.type_name
                );
            }
        }
    }

    #[test]
    fn the_inventory_covers_both_planes() {
        assert!(INVENTORY.iter().any(|f| f.plane == Plane::Management));
        assert!(INVENTORY.iter().any(|f| f.plane == Plane::Application));
        assert_eq!(UserId::PLANE, Plane::Management);
        assert_eq!(RealmUserId::PLANE, Plane::Application);
    }

    /// A management User identifier and a Realm User identifier are the pair
    /// most likely to be confused, because both name "a user".
    #[test]
    fn management_and_realm_user_identifiers_do_not_interchange() {
        let management = UserId::parse("usr_0190f0c8b1d47c8fa1b2c3d4e5f60718").expect("management");
        let realm = RealmUserId::parse("rusr_0190f0c8b1d47c8fa1b2c3d4e5f60718").expect("realm");

        assert!(RealmUserId::parse(management.as_str()).is_err());
        assert!(UserId::parse(realm.as_str()).is_err());

        // Round-tripping through the wire cannot launder one into the other.
        let encoded = serde_json::to_string(&management).expect("serialize");
        assert_eq!(encoded, r#""usr_0190f0c8b1d47c8fa1b2c3d4e5f60718""#);
        assert!(serde_json::from_str::<RealmUserId>(&encoded).is_err());
        assert_eq!(
            serde_json::from_str::<UserId>(&encoded).expect("same type round trips"),
            management
        );
    }

    #[test]
    fn malformed_identifiers_fail_closed() {
        for rejected in [
            "",
            "usr",
            "usr_",
            "_usr_1",
            "usr 0190f0c8",
            "USR_0190f0c8",
            "usr_0190f0c8b1d4;drop table users",
            "usr_0190f0c8b1d4'",
        ] {
            assert!(
                UserId::parse(rejected).is_err(),
                "`{rejected}` must be rejected"
            );
        }

        // Bounded so an identifier cannot carry an unbounded payload into a query.
        let overlong = format!("usr_{}", "a".repeat(49));
        assert!(UserId::parse(overlong).is_err());
        let longest = format!("usr_{}", "a".repeat(48));
        assert!(UserId::parse(longest).is_ok());

        // Migration-era descriptive identifiers remain representable.
        assert!(TenantId::parse("tnt_legacy_platform").is_ok());
    }

    /// The error names the expectation without echoing the rejected value.
    #[test]
    fn identifier_errors_do_not_echo_the_rejected_value() {
        let error = UserSessionId::parse("rusr_secret-looking-session").expect_err("wrong plane");
        let rendered = error.to_string();
        assert!(rendered.contains("uss_"));
        assert!(!rendered.contains("secret-looking-session"));
        assert_eq!(error.expected_prefix(), "uss");
    }
}
