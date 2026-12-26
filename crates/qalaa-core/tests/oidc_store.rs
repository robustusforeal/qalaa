//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{pool, vault};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::oidc::store::{
    create_user, find_user_by_email, link_subject, load, load_login, save, set_user_email,
    sync_role,
};
use qalaa_core::oidc::{SettingsInput, rules::Existing};
use qalaa_core::role::Role;
use qalaa_core::store::{InviteOutcome, accept_invite};
use sqlx::PgPool;
use uuid::Uuid;

fn input(secret: &str) -> SettingsInput {
    SettingsInput {
        sync_roles: false,
        enabled: true,
        issuer: "https://login.example.com".into(),
        client_id: "client-1".into(),
        client_secret: secret.into(),
        scopes: "openid email".into(),
        groups_claim: "groups".into(),
        default_role: "viewer".into(),
        domains: "corp.example:on".into(),
        group_roles: "ops=admin".into(),
    }
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn settings_round_trip_and_the_secret_is_sealed_and_kept() {
    let pool = pool().await;
    let vault = vault();
    save(
        &pool,
        &vault,
        &input("first-secret").validate(false).unwrap(),
    )
    .await
    .unwrap();
    let raw: Vec<u8> = sqlx::query_scalar("SELECT client_secret_enc FROM oidc_settings")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!raw.windows(12).any(|w| w == b"first-secret"));
    // A save without a secret keeps the stored one.
    save(&pool, &vault, &input("").validate(true).unwrap())
        .await
        .unwrap();
    let login = load_login(&pool, &vault).await.unwrap().unwrap();
    assert_eq!(login.client_secret.expose(), "first-secret");
    let stored = load(&pool).await.unwrap().unwrap();
    assert_eq!(stored.domains.len(), 1);
    assert_eq!(stored.groups[0].role, Role::Admin);
    // Switched off: no login settings are handed out.
    let off = SettingsInput {
        enabled: false,
        ..input("")
    };
    save(&pool, &vault, &off.validate(true).unwrap())
        .await
        .unwrap();
    assert!(load_login(&pool, &vault).await.unwrap().is_none());
    turning_role_sync_off_and_a_role_write_do_not_overlap(&pool, &vault).await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_invite_cannot_reset_or_take_over_a_provider_user() {
    let pool = pool().await;
    let email = format!("t{}@corp.example", Uuid::new_v4().simple());
    let id = create_user(&pool, &email, Role::Admin)
        .await
        .unwrap()
        .unwrap();
    let name: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let token = Uuid::new_v4();
    let hash: Vec<u8> = [token.as_bytes().as_slice(), token.as_bytes().as_slice()].concat();
    sqlx::query(
        "INSERT INTO invites (token_hash, role, created_by, expires_at)
         VALUES ($1, 'admin', $2, now() + interval '1 day')",
    )
    .bind(&hash)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let out = accept_invite(&pool, &hash, &name, "new-password-hash")
        .await
        .unwrap();
    assert_eq!(out, InviteOutcome::UsernameTaken);
    let after: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(after, "!", "the provider user keeps having no password");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_invite_cannot_reset_a_local_account_that_has_a_linked_email() {
    let pool = pool().await;
    let email = format!("l{}@corp.example", Uuid::new_v4().simple());
    let id = create_user(&pool, &email, Role::Admin)
        .await
        .unwrap()
        .unwrap();
    // A local account with a real password, a linked email and no enrolled second factor.
    sqlx::query("UPDATE users SET password_hash = 'real-hash' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let name: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let token = Uuid::new_v4();
    let hash: Vec<u8> = [token.as_bytes().as_slice(), token.as_bytes().as_slice()].concat();
    sqlx::query(
        "INSERT INTO invites (token_hash, role, created_by, expires_at)
         VALUES ($1, 'viewer', $2, now() + interval '1 day')",
    )
    .bind(&hash)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let out = accept_invite(&pool, &hash, &name, "attacker-hash")
        .await
        .unwrap();
    assert_eq!(out, InviteOutcome::UsernameTaken);
    let (after, role): (String, String) =
        sqlx::query_as("SELECT password_hash, role FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((after.as_str(), role.as_str()), ("real-hash", "admin"));
    let used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM invites WHERE token_hash = $1")
            .bind(&hash)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!used, "the invite is not consumed");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn users_are_found_by_email_and_an_owner_is_never_created() {
    let pool = pool().await;
    let email = format!("u{}@corp.example", Uuid::new_v4().simple());
    assert!(find_user_by_email(&pool, &email).await.unwrap().is_none());
    let id = create_user(&pool, &email, Role::Viewer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        find_user_by_email(&pool, &email).await.unwrap(),
        Some(Existing {
            id,
            role: Role::Viewer,
            disabled: false
        })
    );
    assert_eq!(create_user(&pool, &email, Role::Admin).await.unwrap(), None);
    assert!(create_user(&pool, &email, Role::Owner).await.is_err());
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(hash, "!", "no password can ever match");
    // Another user cannot take the same address.
    let other = create_user(
        &pool,
        &format!("o{}@corp.example", Uuid::new_v4().simple()),
        Role::Viewer,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!set_user_email(&pool, other, Some(&email)).await.unwrap());
    assert!(set_user_email(&pool, other, None).await.unwrap());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_address_that_changed_hands_does_not_open_the_old_account() {
    let pool = pool().await;
    let email = format!("t{}@corp.example", Uuid::new_v4().simple());
    let id = create_user(&pool, &email, Role::Viewer)
        .await
        .unwrap()
        .unwrap();
    let link = async |issuer, sub| link_subject(&pool, id, issuer, sub).await.unwrap();
    assert!(link("https://a.example", "alice").await, "first sign-in");
    assert!(link("https://a.example", "alice").await, "the same person");
    assert!(
        !link("https://a.example", "mallory").await,
        "a new owner of the address"
    );
    assert!(set_user_email(&pool, id, Some(&email)).await.unwrap());
    assert!(
        link("https://a.example", "mallory").await,
        "the Owner cleared the link"
    );
    assert!(
        link("https://b.example", "bob").await,
        "another issuer links afresh"
    );
    assert!(!link("https://b.example", "alice").await);
}

/// Called by the settings test: the settings row is shared, so two tests must not save it.
async fn turning_role_sync_off_and_a_role_write_do_not_overlap(pool: &PgPool, vault: &SecretBox) {
    let pool = pool.clone();
    let settings = |sync_roles| SettingsInput {
        sync_roles,
        ..input("secret")
    };
    let on = settings(true).validate(false).unwrap();
    let off = settings(false).validate(false).unwrap();
    save(&pool, vault, &on).await.unwrap();
    let id = create_user(&pool, "ann@corp.example", Role::Viewer)
        .await
        .unwrap()
        .unwrap();
    assert!(link_subject(&pool, id, "iss", "sub").await.unwrap());
    let sync = |role| sync_role(&pool, id, "ann@corp.example", ("iss", "sub"), role, "x");

    // Hold the user row, so the sync stops after it has locked the settings row.
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *held)
        .await
        .unwrap();
    let pause = || tokio::time::sleep(std::time::Duration::from_millis(300));
    let turn_off = async {
        pause().await;
        let saving = save(&pool, vault, &off);
        tokio::pin!(saving);
        let waited = tokio::select! {
            r = &mut saving => panic!("save did not wait: {}", r.is_ok()),
            () = pause() => true,
        };
        held.commit().await.unwrap();
        saving.await.unwrap();
        waited
    };
    let (synced, waited) = tokio::join!(sync(Role::Admin), turn_off);
    assert!(waited, "the save must wait for the role write");
    assert_eq!(synced.unwrap(), Some((Role::Admin, Some(Role::Viewer))));
    // Off first: nothing is written.
    assert_eq!(sync(Role::Viewer).await.unwrap(), None);
}
