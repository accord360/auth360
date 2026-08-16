#![allow(dead_code)]

use dioxus::prelude::*;
use shared::{
    AccountContext, ConsoleCapability, ConsolePermission, ControlErrorBody, FieldError,
    ManagementTarget, WorkspaceMembershipRole,
};

use crate::routes::RealmId;

#[derive(Clone, Copy)]
pub struct RealmContext(pub Signal<Option<RealmId>>);

/// Refreshes the shell's Realm directory.
///
/// The shell and the Realms page each load their own Realm collection, so a
/// mutation on the page would otherwise leave the sidebar selector showing a
/// stale list until a full reload. Anything that creates or renames a Realm
/// calls this so both views agree.
#[derive(Clone, Copy)]
pub struct RealmDirectoryContext(pub Callback<()>);

impl RealmDirectoryContext {
    pub fn refresh(&self) {
        self.0.call(());
    }
}

#[derive(Clone, Copy)]
pub struct CapabilityContext(pub Signal<Vec<ConsoleCapability>>);

impl CapabilityContext {
    pub fn supports(&self, capability: ConsoleCapability) -> bool {
        (self.0)().contains(&capability)
    }
}

#[derive(Clone, Copy)]
pub struct WorkspaceStateContext(pub Signal<Option<AccountContext>>);

impl WorkspaceStateContext {
    pub fn permits(&self, permission: ConsolePermission, realm_id: Option<&str>) -> bool {
        let Some(context) = (self.0)() else {
            return false;
        };
        let Some(selected) = context.selected_workspace else {
            return false;
        };
        if selected.permissions.contains(&permission) {
            return true;
        }
        realm_id.is_some_and(|realm_id| {
            selected
                .targets
                .iter()
                .any(|access| {
                    matches!(&access.target, ManagementTarget::Realm { realm_id: target } if target == realm_id)
                        && access.permissions.contains(&permission)
                })
        })
    }

    /// The Workspace the console is currently acting in.
    ///
    /// Workspace-owned collections are read back scoped to this Workspace, so
    /// anything that creates a Workspace-owned object must target it rather
    /// than an arbitrary Workspace the Account happens to own.
    pub fn selected_workspace_id(&self) -> Option<String> {
        (self.0)().and_then(|context| {
            context
                .selected_workspace
                .map(|selected| selected.workspace.id.0)
        })
    }

    pub fn owner_workspace_id(&self) -> Option<String> {
        (self.0)().and_then(|context| {
            context
                .workspaces
                .into_iter()
                .find(|membership| {
                    membership.user.membership_role == WorkspaceMembershipRole::Owner
                })
                .map(|membership| membership.workspace.id.0)
        })
    }

    pub fn owns_workspace(&self, workspace_id: &str) -> bool {
        (self.0)().is_some_and(|context| {
            context.workspaces.iter().any(|membership| {
                membership.workspace.id.as_ref() == workspace_id
                    && membership.user.membership_role == WorkspaceMembershipRole::Owner
            })
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub title: String,
    pub message: String,
}

#[derive(Clone, Copy)]
pub struct NotificationContext(pub Signal<Vec<Notification>>);

#[derive(Clone, Copy)]
pub struct DirtyStateContext(pub Signal<bool>);

impl DirtyStateContext {
    pub fn set(&mut self, dirty: bool) {
        self.0.set(dirty);
    }

    pub fn is_dirty(&self) -> bool {
        (self.0)()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmOwned<T> {
    pub realm_id: RealmId,
    pub value: T,
}

const CONTROL_ERROR_PREFIX: &str = "AUTH360_CONTROL_ERROR:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormFailure {
    pub code: String,
    pub message: String,
    pub request_id: Option<String>,
    pub field_errors: Vec<FieldError>,
    pub current_revision: Option<i64>,
}

impl FormFailure {
    pub fn field_message(&self, field: &str) -> Option<&str> {
        self.field_errors
            .iter()
            .find(|error| error.field == field)
            .map(|error| error.message.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedFormState<T> {
    initial: T,
    pub value: T,
    pub submitting: bool,
    pub failure: Option<FormFailure>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct OneTimeSecret(Option<String>);

impl OneTimeSecret {
    pub fn new(value: String) -> Self {
        Self(Some(value))
    }

    pub fn expose(&self) -> Option<&str> {
        self.0.as_deref()
    }

    pub fn acknowledge(&mut self) {
        self.0 = None;
    }
}

impl std::fmt::Debug for OneTimeSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(if self.0.is_some() {
            "OneTimeSecret([REDACTED])"
        } else {
            "OneTimeSecret(None)"
        })
    }
}

impl<T: Clone + PartialEq> TypedFormState<T> {
    pub fn new(value: T) -> Self {
        Self {
            initial: value.clone(),
            value,
            submitting: false,
            failure: None,
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.value != self.initial
    }

    pub fn begin_submit(&mut self) {
        self.submitting = true;
        self.failure = None;
    }

    pub fn commit(&mut self, value: T) {
        self.initial = value.clone();
        self.value = value;
        self.submitting = false;
        self.failure = None;
    }

    pub fn fail(&mut self, failure: FormFailure) {
        self.submitting = false;
        self.failure = Some(failure);
    }

    pub fn discard(&mut self) {
        self.value = self.initial.clone();
        self.submitting = false;
        self.failure = None;
    }
}

pub fn decode_control_error(error: &impl std::fmt::Display) -> Option<FormFailure> {
    let rendered = error.to_string();
    let encoded = rendered.split_once(CONTROL_ERROR_PREFIX)?.1;
    let mut deserializer = serde_json::Deserializer::from_str(encoded);
    let body = <ControlErrorBody as serde::Deserialize>::deserialize(&mut deserializer).ok()?;
    Some(FormFailure {
        code: body.code,
        message: body.message,
        request_id: body.request_id,
        field_errors: body.field_errors,
        current_revision: body.current_revision,
    })
}

pub fn safe_error_message(error: &impl std::fmt::Display) -> String {
    let Some(failure) = decode_control_error(error) else {
        return error.to_string();
    };
    let mut message = failure.message;
    for field in failure.field_errors {
        message.push_str(&format!(" {}: {}.", field.field, field.message));
    }
    if let Some(revision) = failure.current_revision {
        message.push_str(&format!(" Current revision: {revision}."));
    }
    if let Some(request_id) = failure.request_id {
        message.push_str(&format!(" Request: {request_id}."));
    }
    message
}

impl<T> RealmOwned<T> {
    pub fn into_current(self, current: &RealmId) -> Option<T> {
        (self.realm_id == *current).then_some(self.value)
    }
}

#[cfg(test)]
mod tests {
    use dioxus::prelude::ServerFnError;
    use shared::{ControlErrorBody, FieldError};

    use super::{
        CONTROL_ERROR_PREFIX, OneTimeSecret, RealmOwned, TypedFormState, decode_control_error,
    };
    use crate::routes::RealmId;

    #[test]
    fn stale_cross_realm_responses_are_discarded() {
        let response = RealmOwned {
            realm_id: RealmId("rlm_old".into()),
            value: "old data",
        };
        assert!(response.into_current(&RealmId("rlm_new".into())).is_none());
    }

    #[test]
    fn typed_forms_track_dirty_submit_commit_and_discard() {
        let mut form = TypedFormState::new("original".to_string());
        form.value = "changed".into();
        assert!(form.is_dirty());
        form.begin_submit();
        assert!(form.submitting);
        form.discard();
        assert_eq!(form.value, "original");
        assert!(!form.is_dirty());
        form.value = "saved".into();
        form.commit("saved".into());
        assert!(!form.is_dirty());
    }

    #[test]
    fn structured_form_errors_preserve_fields_and_conflict_revision() {
        let body = ControlErrorBody {
            code: "REVISION_CONFLICT".into(),
            message: "realm was changed".into(),
            request_id: Some("req_1".into()),
            field_errors: vec![FieldError {
                field: "name".into(),
                code: "INVALID".into(),
                message: "name is invalid".into(),
            }],
            current_revision: Some(7),
        };
        let error = ServerFnError::ServerError {
            message: format!(
                "{CONTROL_ERROR_PREFIX}{}",
                serde_json::to_string(&body).unwrap()
            ),
            code: 409,
            details: None,
        };
        let decoded = decode_control_error(&error).unwrap();
        assert_eq!(decoded.field_message("name"), Some("name is invalid"));
        assert_eq!(decoded.current_revision, Some(7));
    }

    #[test]
    fn one_time_secret_disappears_after_acknowledgement_and_debug_is_redacted() {
        let mut secret = OneTimeSecret::new("plaintext-secret".into());
        assert_eq!(secret.expose(), Some("plaintext-secret"));
        assert!(!format!("{secret:?}").contains("plaintext-secret"));
        secret.acknowledge();
        assert_eq!(secret.expose(), None);
    }
}
