//! Who may sign in and with which role. Pure logic: the settings text the Owner types is
//! parsed here, and `decide` turns a verified identity into one of three outcomes. An
//! Owner is never created or promoted through this path.

use uuid::Uuid;

use crate::role::Role;

const MAX_DOMAINS: usize = 100;
const MAX_GROUP_RULES: usize = 100;

/// Lowercase `local@domain`, or None when it is not a plausible address.
pub fn normalize_email(raw: &str) -> Option<String> {
    let e = raw.trim().to_ascii_lowercase();
    let (local, domain) = e.split_once('@')?;
    let ok = (3..=254).contains(&e.len())
        && !local.is_empty()
        && local.len() <= 64
        && local.bytes().all(|b| b.is_ascii_graphic() && b != b'@')
        && valid_domain(domain);
    ok.then_some(e)
}

/// A plain host name: letters, digits, hyphens and dots, at least one dot.
pub fn valid_domain(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

fn domain_of(email: &str) -> &str {
    email.rsplit_once('@').map_or("", |(_, d)| d)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRule {
    pub domain: String,
    pub auto_join: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRule {
    pub group: String,
    pub role: Role,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesError {
    Domains,
    Groups,
    Role,
}

impl RulesError {
    pub fn key(self) -> &'static str {
        match self {
            RulesError::Domains => "oidc.err.domains",
            RulesError::Groups => "oidc.err.groups",
            RulesError::Role => "oidc.err.role",
        }
    }
}

/// A role the provider may hand out. Never the Owner.
pub fn parse_role(s: &str) -> Result<Role, RulesError> {
    match Role::parse(s.trim()) {
        Some(r @ (Role::Admin | Role::Viewer)) => Ok(r),
        _ => Err(RulesError::Role),
    }
}

/// One domain per line: `example.com` or `example.com:on` or `example.com:off`. Without a
/// suffix the domain may sign in but unknown users are not created.
pub fn parse_domains(text: &str) -> Result<Vec<DomainRule>, RulesError> {
    let mut out: Vec<DomainRule> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (name, flag) = line.split_once(':').unwrap_or((line, "off"));
        let domain = name.trim().to_ascii_lowercase();
        let auto_join = match flag.trim() {
            "on" => true,
            "off" => false,
            _ => return Err(RulesError::Domains),
        };
        if !valid_domain(&domain) || out.iter().any(|r| r.domain == domain) {
            return Err(RulesError::Domains);
        }
        out.push(DomainRule { domain, auto_join });
    }
    if out.len() > MAX_DOMAINS {
        return Err(RulesError::Domains);
    }
    Ok(out)
}

/// One mapping per line: `group=admin` or `group=viewer`. `owner` is refused.
pub fn parse_group_roles(text: &str) -> Result<Vec<GroupRule>, RulesError> {
    let mut out: Vec<GroupRule> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (group, role) = line.rsplit_once('=').ok_or(RulesError::Groups)?;
        let group = group.trim();
        let ok = (1..=200).contains(&group.chars().count())
            && !group.chars().any(char::is_control)
            && !out.iter().any(|r| r.group == group);
        if !ok {
            return Err(RulesError::Groups);
        }
        let role = parse_role(role)?;
        out.push(GroupRule {
            group: group.to_owned(),
            role,
        });
    }
    if out.len() > MAX_GROUP_RULES {
        return Err(RulesError::Groups);
    }
    Ok(out)
}

/// Text form of the rules, for the settings page.
pub fn domains_text(rules: &[DomainRule]) -> String {
    rules
        .iter()
        .map(|r| format!("{}:{}", r.domain, if r.auto_join { "on" } else { "off" }))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn groups_text(rules: &[GroupRule]) -> String {
    rules
        .iter()
        .map(|r| format!("{}={}", r.group, r.role.as_str()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What the settings say, as `decide` needs it.
#[derive(Debug, Clone)]
pub struct Rules {
    pub domains: Vec<DomainRule>,
    pub groups: Vec<GroupRule>,
    pub default_role: Role,
}

/// A local account found by email.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Existing {
    pub id: Uuid,
    pub role: Role,
    /// Switched off by an Owner.
    pub disabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The account was disabled by an Owner.
    Disabled,
    /// The email's domain is not in the list.
    Domain,
    /// No such user and auto-join is off for the domain.
    Unknown,
    /// Owners are local accounts only.
    Owner,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Disabled => "user_disabled",
            Refusal::Domain => "domain_not_allowed",
            Refusal::Unknown => "unknown_user",
            Refusal::Owner => "owner_is_local_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    SignIn(Uuid),
    /// Create a user with this role. Never `Role::Owner`.
    Create(Role),
    Refuse(Refusal),
}

/// The best role among the user's groups (admin over viewer), else the default. An Owner
/// can come out of neither: a rule or default naming it is ignored.
pub fn resolve_role(rules: &Rules, groups: &[String]) -> Role {
    let allowed = |r: Role| r != Role::Owner;
    let mapped = rules
        .groups
        .iter()
        .filter(|g| groups.contains(&g.group) && allowed(g.role))
        .map(|g| g.role);
    let mut best: Option<Role> = None;
    for r in mapped {
        if r == Role::Admin || best.is_none() {
            best = Some(r);
        }
    }
    best.unwrap_or(if allowed(rules.default_role) {
        rules.default_role
    } else {
        Role::Viewer
    })
}

pub fn decide(
    rules: &Rules,
    email: &str,
    groups: &[String],
    existing: Option<Existing>,
) -> Decision {
    let Some(rule) = rules.domains.iter().find(|d| d.domain == domain_of(email)) else {
        return Decision::Refuse(Refusal::Domain);
    };
    match existing {
        Some(u) if u.role == Role::Owner => Decision::Refuse(Refusal::Owner),
        Some(u) if u.disabled => Decision::Refuse(Refusal::Disabled),
        Some(u) => Decision::SignIn(u.id),
        None if rule.auto_join => Decision::Create(resolve_role(rules, groups)),
        None => Decision::Refuse(Refusal::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Rules {
        Rules {
            domains: parse_domains("corp.example:on\npartner.example:off").unwrap(),
            groups: parse_group_roles("ops=admin\nstaff=viewer").unwrap(),
            default_role: Role::Viewer,
        }
    }

    fn g(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn emails_are_lowercased_and_junk_is_refused() {
        assert_eq!(
            normalize_email(" Ann@Corp.Example ").as_deref(),
            Some("ann@corp.example")
        );
        for bad in [
            "",
            "a@b",
            "@corp.example",
            "a b@corp.example",
            "a@@corp.example",
            "a@-x.example",
        ] {
            assert_eq!(normalize_email(bad), None, "{bad}");
        }
    }

    #[test]
    fn domain_lines_parse_with_a_switch_and_bad_ones_are_refused() {
        let d = parse_domains("Corp.Example:on\n\n x.example \n").unwrap();
        assert_eq!(
            d[0],
            DomainRule {
                domain: "corp.example".into(),
                auto_join: true
            }
        );
        assert!(!d[1].auto_join);
        assert_eq!(parse_domains("a.example:maybe"), Err(RulesError::Domains));
        assert_eq!(parse_domains("nodot"), Err(RulesError::Domains));
        assert_eq!(
            parse_domains("a.example\na.example:on"),
            Err(RulesError::Domains)
        );
        assert_eq!(parse_domains("*.example"), Err(RulesError::Domains));
    }

    #[test]
    fn group_rules_never_name_the_owner() {
        assert_eq!(parse_group_roles("ops=owner"), Err(RulesError::Role));
        assert_eq!(parse_group_roles("ops"), Err(RulesError::Groups));
        assert_eq!(
            parse_group_roles("ops=admin\nops=viewer"),
            Err(RulesError::Groups)
        );
        assert_eq!(parse_role("owner"), Err(RulesError::Role));
        assert_eq!(parse_role(" admin "), Ok(Role::Admin));
    }

    #[test]
    fn the_text_forms_read_back_the_same() {
        let r = rules();
        assert_eq!(parse_domains(&domains_text(&r.domains)).unwrap(), r.domains);
        assert_eq!(
            parse_group_roles(&groups_text(&r.groups)).unwrap(),
            r.groups
        );
    }

    #[test]
    fn an_existing_user_signs_in_and_an_unknown_one_needs_auto_join() {
        let id = Uuid::new_v4();
        let me = Some(Existing {
            id,
            role: Role::Admin,
            disabled: false,
        });
        assert_eq!(
            decide(&rules(), "a@corp.example", &[], me),
            Decision::SignIn(id)
        );
        let off = Some(Existing {
            id,
            role: Role::Admin,
            disabled: true,
        });
        assert_eq!(
            decide(&rules(), "a@corp.example", &[], off),
            Decision::Refuse(Refusal::Disabled)
        );
        assert_eq!(
            decide(&rules(), "a@partner.example", &[], me),
            Decision::SignIn(id)
        );
        assert_eq!(
            decide(&rules(), "a@partner.example", &[], None),
            Decision::Refuse(Refusal::Unknown)
        );
        assert_eq!(
            decide(&rules(), "a@corp.example", &[], None),
            Decision::Create(Role::Viewer)
        );
    }

    #[test]
    fn a_domain_outside_the_list_is_refused_even_for_a_known_user() {
        let me = Some(Existing {
            id: Uuid::new_v4(),
            role: Role::Viewer,
            disabled: false,
        });
        assert_eq!(
            decide(&rules(), "a@elsewhere.example", &[], me),
            Decision::Refuse(Refusal::Domain)
        );
        assert_eq!(
            decide(&rules(), "a@sub.corp.example", &[], None),
            Decision::Refuse(Refusal::Domain)
        );
    }

    #[test]
    fn groups_pick_the_best_role_and_the_default_fills_the_rest() {
        assert_eq!(resolve_role(&rules(), &g(&["staff", "ops"])), Role::Admin);
        assert_eq!(resolve_role(&rules(), &g(&["staff"])), Role::Viewer);
        assert_eq!(resolve_role(&rules(), &g(&["other"])), Role::Viewer);
        let admin_default = Rules {
            default_role: Role::Admin,
            ..rules()
        };
        assert_eq!(resolve_role(&admin_default, &g(&[])), Role::Admin);
    }

    #[test]
    fn oidc_never_creates_or_signs_in_an_owner() {
        // Even rules built by hand with Owner in them cannot produce one.
        let hostile = Rules {
            domains: parse_domains("corp.example:on").unwrap(),
            groups: vec![GroupRule {
                group: "root".into(),
                role: Role::Owner,
            }],
            default_role: Role::Owner,
        };
        assert_eq!(
            decide(&hostile, "a@corp.example", &g(&["root"]), None),
            Decision::Create(Role::Viewer)
        );
        let owner = Some(Existing {
            id: Uuid::new_v4(),
            role: Role::Owner,
            disabled: false,
        });
        assert_eq!(
            decide(&rules(), "boss@corp.example", &g(&["ops"]), owner),
            Decision::Refuse(Refusal::Owner)
        );
        for groups in [g(&[]), g(&["ops"]), g(&["staff"]), g(&["root"])] {
            assert_ne!(resolve_role(&hostile, &groups), Role::Owner);
            assert_ne!(resolve_role(&rules(), &groups), Role::Owner);
        }
    }
}
