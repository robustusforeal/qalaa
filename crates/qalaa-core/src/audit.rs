use crate::role::Role;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Denied,
    Failure,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Denied => "denied",
            Outcome::Failure => "failure",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub actor_kind: &'static str, // "user" or "system"
    pub actor_id: String,
    pub actor_role: Option<Role>,
    pub action: String,
    pub resource: String,
    pub outcome: Outcome,
    /// Must never contain secret values; callers pass redacted data only.
    pub detail: serde_json::Value,
}

/// Appends one row. There is intentionally no update or delete API. Takes a pool or an open
/// transaction, so a caller can make the row commit or roll back with its own change.
pub async fn append<'e>(db: impl sqlx::PgExecutor<'e>, e: &AuditEvent) -> Result<i64, sqlx::Error> {
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO audit_log (actor_kind, actor_id, actor_role, action, resource, outcome, detail)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(e.actor_kind)
    .bind(&e.actor_id)
    .bind(e.actor_role.map(Role::as_str))
    .bind(&e.action)
    .bind(&e.resource)
    .bind(e.outcome.as_str())
    .bind(&e.detail)
    .fetch_one(db)
    .await?;
    Ok(id)
}
