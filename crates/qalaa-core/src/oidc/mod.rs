//! Sign in with an OpenID Connect provider (docs/oidc.md). Pure logic lives here and is
//! unit tested without a database; persistence is in `store`.

pub mod flow;
pub mod pkce;
pub mod rules;
pub mod store;
pub mod token;

use serde::Deserialize;

use crate::monitor::webhook::parse_url;
use crate::role::Role;
use rules::{DomainRule, GroupRule, RulesError, parse_domains, parse_group_roles, parse_role};

/// What the Owner typed on the settings page, before any check.
#[derive(Debug, Clone)]
pub struct SettingsInput {
    pub enabled: bool,
    pub issuer: String,
    pub client_id: String,
    /// Empty means "keep the stored one".
    pub client_secret: String,
    pub scopes: String,
    pub groups_claim: String,
    pub default_role: String,
    pub domains: String,
    pub group_roles: String,
    /// Recompute an existing user's role from the groups at every sign-in.
    pub sync_roles: bool,
}

/// The same, after every check passed.
#[derive(Debug, Clone)]
pub struct Settings {
    pub enabled: bool,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: String,
    pub groups_claim: String,
    pub default_role: Role,
    pub domains: Vec<DomainRule>,
    pub groups: Vec<GroupRule>,
    pub sync_roles: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsError {
    Issuer,
    Client,
    Secret,
    Scopes,
    GroupsClaim,
    Rules(RulesError),
}

impl SettingsError {
    /// Translation key shown to the Owner.
    pub fn key(self) -> &'static str {
        match self {
            SettingsError::Issuer => "oidc.err.issuer",
            SettingsError::Client => "oidc.err.client",
            SettingsError::Secret => "oidc.err.secret",
            SettingsError::Scopes => "oidc.err.scopes",
            SettingsError::GroupsClaim => "oidc.err.claim",
            SettingsError::Rules(e) => e.key(),
        }
    }
}

/// An https address without query or fragment, which is how an issuer is written.
pub fn valid_issuer(s: &str) -> bool {
    !s.contains(['?', '#']) && parse_url(s).is_ok()
}

fn single_line(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.chars().count()) && !s.chars().any(|c| c.is_control() || c == ' ')
}

impl SettingsInput {
    /// `has_secret` is true when a client secret is already stored.
    pub fn validate(&self, has_secret: bool) -> Result<Settings, SettingsError> {
        // Kept exactly as typed: the provider's `iss` claim and discovery `issuer` are compared
        // to it byte for byte, so a trailing slash is part of the identity (RFC 8414).
        let issuer = self.issuer.trim().to_owned();
        if !valid_issuer(&issuer) {
            return Err(SettingsError::Issuer);
        }
        let client_id = self.client_id.trim().to_owned();
        if !single_line(&client_id, 300) {
            return Err(SettingsError::Client);
        }
        let secret = self.client_secret.trim();
        if secret.chars().count() > 1000 || secret.chars().any(char::is_control) {
            return Err(SettingsError::Secret);
        }
        if self.enabled && secret.is_empty() && !has_secret {
            return Err(SettingsError::Secret);
        }
        let scopes = self.scopes.split_whitespace().collect::<Vec<_>>();
        let scope_ok = scopes.contains(&"openid")
            && scopes.len() <= 20
            && scopes.iter().all(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
            });
        // The column allows 200 characters (migration 0035); a longer value would be a 500.
        if !scope_ok || scopes.join(" ").chars().count() > 200 {
            return Err(SettingsError::Scopes);
        }
        let groups_claim = self.groups_claim.trim().to_owned();
        if !single_line(&groups_claim, 100) {
            return Err(SettingsError::GroupsClaim);
        }
        let rules_err = SettingsError::Rules;
        Ok(Settings {
            enabled: self.enabled,
            issuer,
            client_id,
            client_secret: (!secret.is_empty()).then(|| secret.to_owned()),
            scopes: scopes.join(" "),
            groups_claim,
            default_role: parse_role(&self.default_role).map_err(rules_err)?,
            domains: parse_domains(&self.domains).map_err(rules_err)?,
            groups: parse_group_roles(&self.group_roles).map_err(rules_err)?,
            sync_roles: self.sync_roles,
        })
    }
}

/// The three addresses a login needs, from the provider's discovery document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub authorization: String,
    pub token: String,
    pub jwks: String,
    /// How to present the client secret at the token endpoint.
    pub token_auth: TokenAuth,
}

/// RFC 6749 2.3.1: HTTP Basic is the default; the body form only when the provider lists it
/// and does not list Basic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenAuth {
    Basic,
    Post,
}

fn choose_token_auth(supported: Option<&[String]>) -> TokenAuth {
    let has = |m: &str| supported.is_some_and(|l| l.iter().any(|x| x == m));
    match supported {
        Some(_) if has("client_secret_post") && !has("client_secret_basic") => TokenAuth::Post,
        _ => TokenAuth::Basic,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    #[error("the discovery document is not valid")]
    Malformed,
    #[error("the issuer in the document is not the configured one")]
    Issuer,
    #[error("an endpoint is not an https address")]
    Endpoint,
}

#[derive(Deserialize)]
struct RawDiscovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// The issuer must match exactly (RFC 8414 section 3.3) and every endpoint must be https.
pub fn parse_discovery(bytes: &[u8], issuer: &str) -> Result<Endpoints, DiscoveryError> {
    let raw: RawDiscovery = serde_json::from_slice(bytes).map_err(|_| DiscoveryError::Malformed)?;
    if raw.issuer != issuer {
        return Err(DiscoveryError::Issuer);
    }
    let https = |u: &str| parse_url(u).is_ok();
    if !(https(&raw.authorization_endpoint) && https(&raw.token_endpoint) && https(&raw.jwks_uri)) {
        return Err(DiscoveryError::Endpoint);
    }
    Ok(Endpoints {
        token_auth: choose_token_auth(raw.token_endpoint_auth_methods_supported.as_deref()),
        authorization: raw.authorization_endpoint,
        token: raw.token_endpoint,
        jwks: raw.jwks_uri,
    })
}

/// Where the discovery document lives for an issuer.
pub fn discovery_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> SettingsInput {
        SettingsInput {
            sync_roles: false,
            enabled: true,
            issuer: "https://login.example.com/".into(),
            client_id: "abc".into(),
            client_secret: "s3cret".into(),
            scopes: "openid  email profile".into(),
            groups_claim: "groups".into(),
            default_role: "viewer".into(),
            domains: "corp.example:on".into(),
            group_roles: "ops=admin".into(),
        }
    }

    #[test]
    fn a_good_form_is_accepted_and_normalised() {
        let s = input().validate(false).unwrap();
        assert_eq!(s.issuer, "https://login.example.com/");
        assert_eq!(s.scopes, "openid email profile");
        assert_eq!(s.client_secret.as_deref(), Some("s3cret"));
    }

    #[test]
    fn the_issuer_must_be_a_plain_https_address() {
        for bad in [
            "http://login.example.com",
            "login.example.com",
            "https://login.example.com/?x=1",
            "https://login.example.com/#f",
            "https://localhost",
        ] {
            let i = SettingsInput {
                issuer: bad.into(),
                ..input()
            };
            assert_eq!(
                i.validate(true).unwrap_err(),
                SettingsError::Issuer,
                "{bad}"
            );
        }
    }

    #[test]
    fn the_secret_is_required_once_and_kept_afterwards() {
        let none = SettingsInput {
            client_secret: String::new(),
            ..input()
        };
        assert_eq!(none.validate(false).unwrap_err(), SettingsError::Secret);
        assert_eq!(none.validate(true).unwrap().client_secret, None);
    }

    #[test]
    fn scopes_need_openid_and_the_default_role_is_never_owner() {
        let no_openid = SettingsInput {
            scopes: "email".into(),
            ..input()
        };
        assert_eq!(no_openid.validate(true).unwrap_err(), SettingsError::Scopes);
        let owner = SettingsInput {
            default_role: "owner".into(),
            ..input()
        };
        assert_eq!(
            owner.validate(true).unwrap_err(),
            SettingsError::Rules(RulesError::Role)
        );
        let group_owner = SettingsInput {
            group_roles: "ops=owner".into(),
            ..input()
        };
        assert!(group_owner.validate(true).is_err());
    }

    fn doc(issuer: &str, token: &str) -> Vec<u8> {
        format!(
            r#"{{"issuer":"{issuer}","authorization_endpoint":"https://login.example.com/auth","token_endpoint":"{token}","jwks_uri":"https://login.example.com/keys"}}"#
        )
        .into_bytes()
    }

    #[test]
    fn discovery_needs_the_same_issuer_and_https_endpoints() {
        let iss = "https://login.example.com";
        let ok = parse_discovery(&doc(iss, "https://login.example.com/token"), iss).unwrap();
        assert_eq!(ok.jwks, "https://login.example.com/keys");
        assert_eq!(
            parse_discovery(
                &doc("https://evil.example.com", "https://x.example.com/t"),
                iss
            ),
            Err(DiscoveryError::Issuer)
        );
        assert_eq!(
            parse_discovery(&doc(iss, "http://login.example.com/token"), iss),
            Err(DiscoveryError::Endpoint)
        );
        assert_eq!(parse_discovery(b"{}", iss), Err(DiscoveryError::Malformed));
    }

    #[test]
    fn scopes_longer_than_the_column_are_a_field_error() {
        let long = |n: usize| SettingsInput {
            scopes: format!("openid {}", "a".repeat(n)),
            ..input()
        };
        assert!(long(193).validate(true).is_ok()); // 200 characters joined
        assert_eq!(long(194).validate(true).unwrap_err(), SettingsError::Scopes);
    }

    #[test]
    fn the_issuer_keeps_its_trailing_slash_and_discovery_must_match_it_exactly() {
        let slash = "https://login.example.com/";
        let s = SettingsInput {
            issuer: slash.into(),
            ..input()
        }
        .validate(true)
        .unwrap();
        assert_eq!(s.issuer, slash);
        assert!(parse_discovery(&doc(slash, "https://login.example.com/t"), &s.issuer).is_ok());
        assert_eq!(
            parse_discovery(
                &doc("https://login.example.com", "https://login.example.com/t"),
                &s.issuer
            ),
            Err(DiscoveryError::Issuer)
        );
    }

    #[test]
    fn the_token_auth_method_follows_the_provider_and_defaults_to_basic() {
        let m = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(choose_token_auth(None), TokenAuth::Basic);
        assert_eq!(choose_token_auth(Some(&[])), TokenAuth::Basic);
        assert_eq!(
            choose_token_auth(Some(&m(&["client_secret_post"]))),
            TokenAuth::Post
        );
        assert_eq!(
            choose_token_auth(Some(&m(&["client_secret_basic"]))),
            TokenAuth::Basic
        );
        assert_eq!(
            choose_token_auth(Some(&m(&["client_secret_post", "client_secret_basic"]))),
            TokenAuth::Basic
        );
        assert_eq!(
            choose_token_auth(Some(&m(&["private_key_jwt"]))),
            TokenAuth::Basic
        );
    }

    #[test]
    fn the_discovery_address_is_built_from_the_issuer() {
        assert_eq!(
            discovery_url("https://a.example.com/tenant/"),
            "https://a.example.com/tenant/.well-known/openid-configuration"
        );
    }
}
