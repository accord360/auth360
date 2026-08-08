#![allow(dead_code)]

use dioxus::prelude::*;
use shared::ConsoleCapability;

use crate::routes::RealmId;

#[derive(Clone, Copy)]
pub struct RealmContext(pub Signal<Option<RealmId>>);

#[derive(Clone, Copy)]
pub struct CapabilityContext(pub Signal<Vec<ConsoleCapability>>);

impl CapabilityContext {
    pub fn supports(&self, capability: ConsoleCapability) -> bool {
        (self.0)().contains(&capability)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub title: String,
    pub message: String,
}

#[derive(Clone, Copy)]
pub struct NotificationContext(pub Signal<Vec<Notification>>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmOwned<T> {
    pub realm_id: RealmId,
    pub value: T,
}

impl<T> RealmOwned<T> {
    pub fn into_current(self, current: &RealmId) -> Option<T> {
        (self.realm_id == *current).then_some(self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::RealmOwned;
    use crate::routes::RealmId;

    #[test]
    fn stale_cross_realm_responses_are_discarded() {
        let response = RealmOwned {
            realm_id: RealmId("rlm_old".into()),
            value: "old data",
        };
        assert!(response.into_current(&RealmId("rlm_new".into())).is_none());
    }
}
