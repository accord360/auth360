//! Shared, context-bound keyset pagination mechanics; authorization stays with each owner.
use crate::error::KernelError;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

#[derive(Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct DirectoryQuery {
    /// Literal, case-insensitive name search (at most 200 characters).
    pub q: Option<String>,
    pub status: Option<String>,
    /// name_asc (default) or name_desc.
    pub sort: Option<String>,
    pub cursor: Option<String>,
    /// Defaults to 25; maximum 100.
    pub limit: Option<u16>,
}
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorContext {
    namespace: String,
    scope: String,
    q: String,
    status: Option<String>,
    descending: bool,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    version: u8,
    context: CursorContext,
    name: String,
    id: String,
}
pub(crate) struct DirectoryPage {
    context: CursorContext,
    after: Option<(String, String)>,
    pub limit: usize,
}
impl DirectoryQuery {
    pub fn validate(
        self,
        namespace: &str,
        scope: &str,
        statuses: &[&str],
    ) -> Result<DirectoryPage, KernelError> {
        let q = self.q.unwrap_or_default().trim().to_lowercase();
        if q.chars().count() > 200 {
            return Err(KernelError::field_validation(
                "q",
                "Search must be at most 200 characters",
            ));
        }
        let limit = self.limit.unwrap_or(25);
        if !(1..=100).contains(&limit) {
            return Err(KernelError::field_validation(
                "limit",
                "Page size must be between 1 and 100",
            ));
        }
        if self
            .status
            .as_deref()
            .is_some_and(|value| !statuses.contains(&value))
        {
            return Err(KernelError::field_validation(
                "status",
                "Unsupported status",
            ));
        }
        let descending = match self.sort.as_deref().unwrap_or("name_asc") {
            "name_asc" => false,
            "name_desc" => true,
            _ => {
                return Err(KernelError::field_validation(
                    "sort",
                    "Unsupported sort order",
                ));
            }
        };
        let context = CursorContext {
            namespace: namespace.into(),
            scope: scope.into(),
            q,
            status: self.status,
            descending,
        };
        let after = if let Some(encoded) = self.cursor {
            let invalid = || {
                KernelError::field_validation(
                    "cursor",
                    "Cursor is invalid for this directory query",
                )
            };
            if encoded.len() > 4096 {
                return Err(invalid());
            }
            let cursor: Cursor =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid())?)
                    .map_err(|_| invalid())?;
            if cursor.version != 1
                || cursor.context != context
                || cursor.name.len() > 1024
                || cursor.id.len() > 256
            {
                return Err(invalid());
            }
            Some((cursor.name, cursor.id))
        } else {
            None
        };
        Ok(DirectoryPage {
            context,
            after,
            limit: usize::from(limit),
        })
    }
}
impl DirectoryPage {
    /// The caller starts with a context-scoped WHERE clause and authorizes independently.
    pub fn append(&self, query: &mut sqlx::QueryBuilder<'_, sqlx::Postgres>) {
        self.append_columns(query, "name", "id");
    }
    /// Column names are trusted constants supplied by the owning handler, never query input.
    pub fn append_columns(
        &self,
        query: &mut sqlx::QueryBuilder<'_, sqlx::Postgres>,
        name: &'static str,
        id: &'static str,
    ) {
        if !self.context.q.is_empty() {
            query
                .push(" AND strpos(lower(")
                .push(name)
                .push("), ")
                .push_bind(self.context.q.clone())
                .push(") > 0");
        }
        if let Some(status) = &self.context.status {
            query.push(" AND status = ").push_bind(status.clone());
        }
        if let Some((last_name, last_id)) = &self.after {
            query
                .push(" AND (")
                .push(name)
                .push(",")
                .push(id)
                .push(if self.context.descending {
                    ") < ("
                } else {
                    ") > ("
                });
            query
                .push_bind(last_name.clone())
                .push(",")
                .push_bind(last_id.clone())
                .push(")");
        }
        query
            .push(" ORDER BY ")
            .push(name)
            .push(if self.context.descending {
                " DESC,"
            } else {
                ","
            })
            .push(id)
            .push(if self.context.descending {
                " DESC LIMIT "
            } else {
                " LIMIT "
            })
            .push_bind((self.limit + 1) as i64);
    }
    pub fn cursor(&self, name: &str, id: &str) -> Result<String, KernelError> {
        let cursor = Cursor {
            version: 1,
            context: self.context.clone(),
            name: name.into(),
            id: id.into(),
        };
        Ok(URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&cursor)
                .map_err(|_| KernelError::validation("Unable to encode directory cursor"))?,
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cursors_cannot_cross_context_collection_filter_or_sort() {
        let page = DirectoryQuery::default()
            .validate("clients", "realm-a", &["active"])
            .unwrap();
        let cursor = page.cursor("same name", "client-a").unwrap();
        for (namespace, scope, q, sort) in [
            ("clients", "realm-b", None, None),
            ("resources", "realm-a", None, None),
            ("clients", "realm-a", Some("changed"), None),
            ("clients", "realm-a", None, Some("name_desc")),
        ] {
            let query = DirectoryQuery {
                cursor: Some(cursor.clone()),
                q: q.map(str::to_owned),
                sort: sort.map(str::to_owned),
                ..Default::default()
            };
            assert!(query.validate(namespace, scope, &["active"]).is_err());
        }
        let restored = DirectoryQuery {
            cursor: Some(cursor),
            ..Default::default()
        }
        .validate("clients", "realm-a", &["active"])
        .unwrap();
        assert_eq!(
            restored.after,
            Some(("same name".into(), "client-a".into()))
        );
    }
    #[test]
    fn pagination_rejects_unbounded_sizes_and_invalid_cursors() {
        for limit in [0, 101, u16::MAX] {
            assert!(
                DirectoryQuery {
                    limit: Some(limit),
                    ..Default::default()
                }
                .validate("clients", "realm", &[])
                .is_err()
            );
        }
        assert!(
            DirectoryQuery {
                cursor: Some("invalid".into()),
                ..Default::default()
            }
            .validate("clients", "realm", &[])
            .is_err()
        );
    }
}
