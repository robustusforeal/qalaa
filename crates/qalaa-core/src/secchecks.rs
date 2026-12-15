//! Server security and updates checks. Read-only: one script of read commands runs over
//! SSH as the panel's own user, and the text it prints is judged here, by pure functions
//! tested on sample output. A check that cannot run (no `apt-get`, no permission) is
//! `Unknown`, never `Pass`.
//!
//! The details are language-neutral facts (numbers, ports, option values); the page adds
//! the translated name and fix.

use std::collections::{BTreeSet, HashMap};

/// The Docker engine major version below which the check warns. Update it when Docker
/// ends support for a release line.
pub const DOCKER_MIN_MAJOR: u32 = 28;
/// Ports that are expected to listen on every interface. The server's own SSH port is
/// added by the caller.
pub const EXPECTED_PORTS: [u16; 3] = [22, 80, 443];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Unknown,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Warn => "warn",
            Status::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pass" => Some(Status::Pass),
            "warn" => Some(Status::Warn),
            "unknown" => Some(Status::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub id: &'static str,
    pub status: Status,
    pub detail: String,
}

/// Every check, in the order the page shows them. The id is also the translation key
/// suffix (`security.check.<id>`, `security.fix.<id>`).
pub const IDS: [&str; 7] = [
    "updates",
    "reboot",
    "firewall",
    "ports",
    "ssh_password",
    "ssh_root",
    "docker",
];

/// One section of the script's output: its lines and the exit status of its command.
pub(crate) type Sections = HashMap<String, (Vec<String>, Option<i32>)>;

/// Splits the output at `@@name` lines. `@@rc N` closes a section with its exit status.
pub(crate) fn sections(out: &str) -> Sections {
    let mut map = Sections::new();
    let mut cur: Option<String> = None;
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("@@") {
            if let Some(code) = rest.strip_prefix("rc ") {
                if let Some(entry) = cur.as_ref().and_then(|n| map.get_mut(n)) {
                    entry.1 = code.trim().parse().ok();
                }
                cur = None;
            } else {
                let name = rest.trim().to_owned();
                map.insert(name.clone(), (Vec::new(), None));
                cur = Some(name);
            }
        } else if let Some(entry) = cur.as_ref().and_then(|n| map.get_mut(n)) {
            entry.0.push(line.to_owned());
        }
    }
    map
}

fn check(id: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        id,
        status,
        detail: detail.into(),
    }
}

fn unknown(id: &'static str, why: &str) -> Check {
    check(id, Status::Unknown, why)
}

/// `apt-get -s upgrade` lines: `Inst pkg [old] (new Origin:Suite, Origin:Suite [arch])`.
/// Counts the updates that come from a security archive.
pub fn parse_updates(lines: &[String]) -> (u32, u32) {
    let inst = lines.iter().filter(|l| l.starts_with("Inst "));
    let (mut security, mut total) = (0, 0);
    for l in inst {
        total += 1;
        if l.to_ascii_lowercase().contains("security") {
            security += 1;
        }
    }
    (security, total)
}

fn updates(s: &Sections) -> Check {
    let Some((lines, Some(0))) = s.get("updates") else {
        return unknown("updates", "apt");
    };
    let (security, total) = parse_updates(lines);
    let status = if security > 0 {
        Status::Warn
    } else {
        Status::Pass
    };
    check("updates", status, format!("{security} / {total}"))
}

/// `required` or `none` on the first line, then the packages, then an optional
/// `NEEDRESTART-KSTA: n` line (3 means a newer kernel is waiting).
fn reboot(s: &Sections) -> Check {
    let Some((lines, Some(0))) = s.get("reboot") else {
        return unknown("reboot", "apt");
    };
    let first = lines.first().map_or("", |l| l.trim());
    let kernel_waiting = lines
        .iter()
        .filter_map(|l| l.trim().strip_prefix("NEEDRESTART-KSTA:"))
        .any(|v| v.trim() == "3");
    match first {
        "required" => {
            let pkgs: Vec<&str> = lines[1..]
                .iter()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with("NEEDRESTART"))
                .take(5)
                .collect();
            check("reboot", Status::Warn, pkgs.join(", "))
        }
        "none" if kernel_waiting => check("reboot", Status::Warn, "kernel"),
        "none" => check("reboot", Status::Pass, ""),
        _ => unknown("reboot", "output"),
    }
}

/// `ufw status` text, then `SYS name=state` lines from `systemctl is-active`.
fn firewall(s: &Sections) -> Check {
    let Some((lines, _)) = s.get("firewall") else {
        return unknown("firewall", "missing");
    };
    let mut active: Vec<&str> = Vec::new();
    let mut inactive = 0;
    let mut ufw_inactive = false;
    for l in lines {
        let l = l.trim();
        if l.eq_ignore_ascii_case("status: active") {
            active.push("ufw");
        } else if l.eq_ignore_ascii_case("status: inactive") {
            ufw_inactive = true;
        } else if let Some((name, state)) = l.strip_prefix("SYS ").and_then(|r| r.split_once('=')) {
            match state.trim() {
                "active" => active.push(match name {
                    "firewalld" => "firewalld",
                    "nftables" => "nftables",
                    _ => "ufw",
                }),
                "inactive" | "failed" | "unknown" => inactive += 1,
                _ => {}
            }
        }
    }
    let names: BTreeSet<&str> = active.into_iter().collect();
    if !names.is_empty() {
        return check(
            "firewall",
            Status::Pass,
            names.into_iter().collect::<Vec<_>>().join(", "),
        );
    }
    if ufw_inactive || inactive > 0 {
        return check("firewall", Status::Warn, "inactive");
    }
    unknown("firewall", "systemctl")
}

/// Ports that listen on a non-loopback address, from `ss -ltnH`.
pub fn public_ports(lines: &[String]) -> BTreeSet<u16> {
    lines
        .iter()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.first() != Some(&"LISTEN") {
                return None;
            }
            let local = f.get(3)?;
            let (host, port) = local.rsplit_once(':')?;
            let host = host.trim_matches(['[', ']']);
            let host = host.split('%').next().unwrap_or(host);
            let loopback = host.starts_with("127.") || host == "::1";
            (!loopback).then(|| port.parse::<u16>().ok()).flatten()
        })
        .collect()
}

fn ports(s: &Sections, ssh_port: u16) -> Check {
    let Some((lines, Some(0))) = s.get("ports") else {
        return unknown("ports", "ss");
    };
    let open = public_ports(lines);
    let expected = |p: &u16| EXPECTED_PORTS.contains(p) || *p == ssh_port;
    let odd: Vec<String> = open
        .iter()
        .filter(|p| !expected(p))
        .map(u16::to_string)
        .collect();
    if odd.is_empty() {
        let all: Vec<String> = open.iter().map(u16::to_string).collect();
        check("ports", Status::Pass, all.join(", "))
    } else {
        check("ports", Status::Warn, odd.join(", "))
    }
}

/// Effective sshd options. `sshd -T` prints one lower-case `key value` per line; the
/// fallback prints `FILES` and then the config files, where the first value of an option
/// wins and the options after a `Match` line do not apply to everyone.
fn sshd_options(lines: &[String]) -> Option<(HashMap<String, String>, bool)> {
    let from_files = lines.first().is_some_and(|l| l.trim() == "FILES");
    let mut opts = HashMap::new();
    let mut real = 0;
    for l in lines.iter().skip(usize::from(from_files)) {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        real += 1;
        let mut it = l.splitn(2, char::is_whitespace);
        let (Some(key), Some(value)) = (it.next(), it.next()) else {
            continue;
        };
        let key = key.to_ascii_lowercase();
        if key == "match" {
            break;
        }
        opts.entry(key)
            .or_insert_with(|| value.trim().to_ascii_lowercase());
    }
    (real > 0).then_some((opts, from_files))
}

fn ssh(s: &Sections, id: &'static str, key: &str, default: &str, safe: &[&str]) -> Check {
    let Some((lines, _)) = s.get("sshd") else {
        return unknown(id, "sshd");
    };
    let Some((opts, from_files)) = sshd_options(lines) else {
        return unknown(id, "sshd");
    };
    let (value, shown) = match opts.get(key) {
        Some(v) => (v.as_str(), v.clone()),
        // `sshd -T` always prints the option; only the files can leave it out.
        None if from_files => (default, "default".to_owned()),
        None => return unknown(id, "sshd"),
    };
    let status = if safe.contains(&value) {
        Status::Pass
    } else {
        Status::Warn
    };
    check(id, status, shown)
}

fn docker(s: &Sections) -> Check {
    let Some((lines, Some(0))) = s.get("docker") else {
        return unknown("docker", "docker");
    };
    let version = lines.first().map_or("", |l| l.trim());
    let major = version
        .split('.')
        .next()
        .and_then(|m| m.parse::<u32>().ok());
    let numeric = version
        .split('.')
        .nth(1)
        .is_some_and(|m| m.parse::<u32>().is_ok());
    match major {
        Some(m) if numeric => check(
            "docker",
            if m >= DOCKER_MIN_MAJOR {
                Status::Pass
            } else {
                Status::Warn
            },
            version,
        ),
        _ => unknown("docker", "output"),
    }
}

/// Judges the output of the security script. Always returns every check, in `IDS` order.
/// `ssh_port` is the port the server's SSH daemon listens on, which counts as expected.
pub fn evaluate(out: &str, ssh_port: u16) -> Vec<Check> {
    let s = sections(out);
    vec![
        updates(&s),
        reboot(&s),
        firewall(&s),
        ports(&s, ssh_port),
        ssh(&s, "ssh_password", "passwordauthentication", "yes", &["no"]),
        ssh(
            &s,
            "ssh_root",
            "permitrootlogin",
            "prohibit-password",
            &[
                "no",
                "prohibit-password",
                "without-password",
                "forced-commands-only",
            ],
        ),
        docker(&s),
    ]
}

/// Checks that turned from pass to warn between two results, by id.
pub fn newly_warn(before: &[(String, Status)], after: &[Check]) -> Vec<&'static str> {
    after
        .iter()
        .filter(|c| c.status == Status::Warn)
        .filter(|c| {
            before
                .iter()
                .any(|(id, s)| id == c.id && *s == Status::Pass)
        })
        .map(|c| c.id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(parts: &[&str]) -> Vec<Check> {
        evaluate(&parts.concat(), 22)
    }

    fn by<'a>(v: &'a [Check], id: &str) -> &'a Check {
        v.iter().find(|c| c.id == id).unwrap()
    }

    const APT_SECURITY: &str = "@@updates\n\
Reading package lists...\n\
Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\n\
Inst tzdata [2024a-0+deb12u1] (2024b-0+deb12u1 Debian:12.7/stable-updates [all])\n\
Inst openssl [3.0.2-0ubuntu1.12] (3.0.2-0ubuntu1.13 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])\n\
Conf libssl3 (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\n\
@@rc 0\n";

    #[test]
    fn pending_security_updates_warn_and_are_counted() {
        let c = run(&[APT_SECURITY]);
        let u = by(&c, "updates");
        assert_eq!(u.status, Status::Warn);
        assert_eq!(u.detail, "2 / 3");
    }

    #[test]
    fn only_non_security_updates_pass() {
        let c = run(&["@@updates\nInst tzdata [1] (2 Debian:12.7/stable-updates [all])\n@@rc 0\n"]);
        assert_eq!(by(&c, "updates").status, Status::Pass);
        assert_eq!(by(&c, "updates").detail, "0 / 1");
        let none = run(&["@@updates\nReading package lists...\n@@rc 0\n"]);
        assert_eq!(by(&none, "updates").detail, "0 / 0");
    }

    #[test]
    fn a_missing_apt_is_unknown_never_pass() {
        let c = run(&["@@updates\n\n@@rc 127\n"]);
        assert_eq!(by(&c, "updates").status, Status::Unknown);
        let c = run(&["@@updates\nInst a [1] (2 Debian-Security:12/x [all])\n"]);
        assert_eq!(by(&c, "updates").status, Status::Unknown, "no exit status");
    }

    #[test]
    fn reboot_required_lists_packages_and_none_passes() {
        let c = run(&["@@reboot\nrequired\nlinux-image-6.1.0-25-amd64\nlibc6\n@@rc 0\n"]);
        assert_eq!(by(&c, "reboot").status, Status::Warn);
        assert_eq!(by(&c, "reboot").detail, "linux-image-6.1.0-25-amd64, libc6");
        let c = run(&["@@reboot\nnone\n@@rc 0\n"]);
        assert_eq!(by(&c, "reboot").status, Status::Pass);
        let c = run(&["@@reboot\nnone\nNEEDRESTART-KSTA: 1\n@@rc 0\n"]);
        assert_eq!(by(&c, "reboot").status, Status::Pass);
        let c = run(&["@@reboot\nnone\nNEEDRESTART-KSTA: 3\n@@rc 0\n"]);
        assert_eq!(by(&c, "reboot").status, Status::Warn);
        let c = run(&["@@reboot\n\n@@rc 127\n"]);
        assert_eq!(by(&c, "reboot").status, Status::Unknown);
    }

    #[test]
    fn an_active_firewall_passes_from_ufw_or_the_service() {
        let c = run(&[
            "@@firewall\nStatus: active\n\nTo Action From\nSYS ufw=active\nSYS firewalld=inactive\nSYS nftables=inactive\n@@rc 0\n",
        ]);
        assert_eq!(by(&c, "firewall").status, Status::Pass);
        assert_eq!(by(&c, "firewall").detail, "ufw");
        // Not root: ufw cannot print its status, the service still says it is running.
        let c = run(&[
            "@@firewall\nERROR: You need to be root to run this script\nSYS ufw=active\nSYS firewalld=inactive\nSYS nftables=inactive\n@@rc 0\n",
        ]);
        assert_eq!(by(&c, "firewall").status, Status::Pass);
        let c = run(&[
            "@@firewall\nSYS ufw=inactive\nSYS firewalld=active\nSYS nftables=active\n@@rc 0\n",
        ]);
        assert_eq!(by(&c, "firewall").detail, "firewalld, nftables");
    }

    #[test]
    fn no_active_firewall_warns_and_no_systemctl_is_unknown() {
        let c = run(&[
            "@@firewall\nStatus: inactive\nSYS ufw=inactive\nSYS firewalld=inactive\nSYS nftables=inactive\n@@rc 0\n",
        ]);
        assert_eq!(by(&c, "firewall").status, Status::Warn);
        let c = run(&["@@firewall\nsh: 1: ufw: not found\nsh: 1: systemctl: not found\n@@rc 0\n"]);
        assert_eq!(by(&c, "firewall").status, Status::Unknown);
    }

    const SS: &str = "@@ports\n\
LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*\n\
LISTEN 0      4096         0.0.0.0:80         0.0.0.0:*\n\
LISTEN 0      4096            [::]:443           [::]:*\n\
LISTEN 0      4096       127.0.0.53%lo:53        0.0.0.0:*\n\
LISTEN 0      4096           [::1]:5432          [::]:*\n\
@@rc 0\n";

    #[test]
    fn loopback_listeners_are_not_public_ports() {
        let c = run(&[SS]);
        assert_eq!(by(&c, "ports").status, Status::Pass);
        assert_eq!(by(&c, "ports").detail, "22, 80, 443");
    }

    #[test]
    fn an_unexpected_public_port_warns_and_the_ssh_port_is_expected() {
        let out = format!(
            "{}LISTEN 0 4096 0.0.0.0:3306 0.0.0.0:*\nLISTEN 0 128 *:2222 *:*\n",
            SS.replace("@@rc 0\n", "")
        );
        let c = evaluate(&format!("{out}@@rc 0\n"), 2222);
        assert_eq!(by(&c, "ports").status, Status::Warn);
        assert_eq!(by(&c, "ports").detail, "3306");
    }

    #[test]
    fn ss_failures_are_unknown() {
        let c = run(&["@@ports\nsh: ss: not found\n@@rc 127\n"]);
        assert_eq!(by(&c, "ports").status, Status::Unknown);
    }

    #[test]
    fn sshd_t_output_decides_both_options() {
        let c = run(&["@@sshd\nport 22\npermitrootlogin no\npasswordauthentication no\n@@rc 0\n"]);
        assert_eq!(by(&c, "ssh_password").status, Status::Pass);
        assert_eq!(by(&c, "ssh_root").status, Status::Pass);
        let c = run(&["@@sshd\npermitrootlogin yes\npasswordauthentication yes\n@@rc 0\n"]);
        assert_eq!(by(&c, "ssh_password").status, Status::Warn);
        assert_eq!(by(&c, "ssh_root").status, Status::Warn);
        let c = run(&[
            "@@sshd\npermitrootlogin prohibit-password\npasswordauthentication no\n@@rc 0\n",
        ]);
        assert_eq!(by(&c, "ssh_root").status, Status::Pass);
        assert_eq!(by(&c, "ssh_root").detail, "prohibit-password");
    }

    #[test]
    fn the_config_files_fallback_takes_the_first_value_and_stops_at_match() {
        let files = "@@sshd\nFILES\n\
PasswordAuthentication no\n\
\n# a comment\n\
Include /etc/ssh/sshd_config.d/*.conf\n\
PasswordAuthentication yes\n\
Match User deploy\n\
PermitRootLogin yes\n\
@@rc 0\n";
        let c = run(&[files]);
        assert_eq!(
            by(&c, "ssh_password").status,
            Status::Pass,
            "first value wins"
        );
        // PermitRootLogin only appears after Match, so the default applies.
        assert_eq!(by(&c, "ssh_root").status, Status::Pass);
        assert_eq!(by(&c, "ssh_root").detail, "default");
    }

    #[test]
    fn the_password_default_warns_and_unreadable_config_is_unknown() {
        let c = run(&["@@sshd\nFILES\nPort 22\nUsePAM yes\n@@rc 0\n"]);
        assert_eq!(by(&c, "ssh_password").status, Status::Warn);
        assert_eq!(by(&c, "ssh_password").detail, "default");
        let c = run(&["@@sshd\nFILES\n@@rc 0\n"]);
        assert_eq!(by(&c, "ssh_password").status, Status::Unknown);
        assert_eq!(by(&c, "ssh_root").status, Status::Unknown);
    }

    #[test]
    fn the_docker_version_is_compared_with_the_minimum() {
        let c = run(&["@@docker\n28.0.1\n@@rc 0\n"]);
        assert_eq!(by(&c, "docker").status, Status::Pass);
        assert_eq!(by(&c, "docker").detail, "28.0.1");
        let c = run(&["@@docker\n24.0.7\n@@rc 0\n"]);
        assert_eq!(by(&c, "docker").status, Status::Warn);
        let c = run(&["@@docker\npermission denied while trying to connect\n@@rc 1\n"]);
        assert_eq!(by(&c, "docker").status, Status::Unknown);
        let c = run(&["@@docker\nweird\n@@rc 0\n"]);
        assert_eq!(by(&c, "docker").status, Status::Unknown);
    }

    #[test]
    fn empty_output_gives_every_check_as_unknown_in_order() {
        let c = evaluate("", 22);
        assert_eq!(c.iter().map(|c| c.id).collect::<Vec<_>>(), IDS);
        assert!(c.iter().all(|c| c.status == Status::Unknown));
    }

    #[test]
    fn only_a_pass_to_warn_turn_counts() {
        let after = run(&[
            "@@updates\nInst a [1] (2 Debian-Security:12/x [all])\n@@rc 0\n",
            "@@reboot\nrequired\n@@rc 0\n",
            "@@docker\n24.0.7\n@@rc 0\n",
        ]);
        let before = vec![
            ("updates".to_owned(), Status::Pass),
            ("reboot".to_owned(), Status::Warn),
            ("docker".to_owned(), Status::Unknown),
        ];
        assert_eq!(newly_warn(&before, &after), ["updates"]);
        assert!(
            newly_warn(&[], &after).is_empty(),
            "the first run is not a turn"
        );
    }

    #[test]
    fn status_text_round_trips() {
        for s in [Status::Pass, Status::Warn, Status::Unknown] {
            assert_eq!(Status::parse(s.as_str()), Some(s));
        }
        assert_eq!(Status::parse("ok"), None);
    }
}
