//! Hand-rolled argument parsing: five commands do not need a parser dependency.

use crate::CliError;
use crate::config::Store;
use std::collections::HashMap;
use std::time::Duration;

pub const USAGE: &str = "\
qalaa: command line for the Qalaa /api/v1

Usage:
  qalaa login [--url URL] [--store file|keychain]
                                          read a token from stdin, check it, save it
  qalaa logout                            remove the saved login (file and keychain)
  qalaa apps [--json]                     list apps
  qalaa status APP [DEPLOYMENT] [--json]  an app with its latest deployments, or one deployment
  qalaa logs APP [--tail N] [--json]      the last log lines of the running container
  qalaa deploy APP --digest sha256:HEX [--key KEY] [--wait [--timeout SECS]] [--json]
  qalaa rollback APP --deployment ID [--key KEY] [--wait [--timeout SECS]] [--json]
  qalaa --version                         print the version of this tool (also -V)

Environment:
  QALAA_URL      panel address, e.g. https://panel.example.com
  QALAA_TOKEN    API token (takes precedence over the saved one)
  QALAA_CONFIG_DIR  where `login` saves the token

Exit code: 0 success, 1 failure, 2 wrong usage.
";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Login {
        url: Option<String>,
        store: Store,
    },
    Logout,
    Apps {
        json: bool,
    },
    Status {
        app: String,
        deployment: Option<String>,
        json: bool,
    },
    Logs {
        app: String,
        tail: Option<u16>,
        json: bool,
    },
    Deploy {
        app: String,
        digest: String,
        key: Option<String>,
        wait: Option<Duration>,
        json: bool,
    },
    Rollback {
        app: String,
        deployment: String,
        key: Option<String>,
        wait: Option<Duration>,
        json: bool,
    },
}

struct Parsed {
    pos: Vec<String>,
    opts: HashMap<String, String>,
}

impl Parsed {
    fn flag(&self, name: &str) -> bool {
        self.opts.contains_key(name)
    }
    fn value(&self, name: &str) -> Option<String> {
        self.opts.get(name).cloned()
    }
    fn required(&self, name: &str) -> Result<String, CliError> {
        self.value(name)
            .ok_or_else(|| CliError::Usage(format!("--{name} is required")))
    }
    /// `Some(timeout)` when `--wait` was given.
    fn wait(&self) -> Result<Option<Duration>, CliError> {
        if !self.flag("wait") {
            if self.flag("timeout") {
                return Err(CliError::Usage("--timeout needs --wait".into()));
            }
            return Ok(None);
        }
        let secs = match self.value("timeout") {
            None => 600,
            Some(t) => t
                .parse::<u64>()
                .ok()
                .filter(|s| *s > 0)
                .ok_or_else(|| CliError::Usage("--timeout is a number of seconds".into()))?,
        };
        Ok(Some(Duration::from_secs(secs)))
    }
    fn positionals(&self, min: usize, max: usize, what: &str) -> Result<&[String], CliError> {
        if self.pos.len() < min || self.pos.len() > max {
            return Err(CliError::Usage(format!("expected {what}")));
        }
        Ok(&self.pos)
    }
}

/// `valued` options take a value (`--x v` or `--x=v`), `bools` do not.
fn split(args: &[String], valued: &[&str], bools: &[&str]) -> Result<Parsed, CliError> {
    let mut p = Parsed {
        pos: Vec::new(),
        opts: HashMap::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let Some(rest) = a.strip_prefix("--") else {
            p.pos.push(a.clone());
            continue;
        };
        let (name, inline) = match rest.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (rest, None),
        };
        if valued.contains(&name) {
            let v = match inline {
                Some(v) => v,
                None => it
                    .next()
                    .cloned()
                    .ok_or_else(|| CliError::Usage(format!("--{name} needs a value")))?,
            };
            p.opts.insert(name.to_string(), v);
        } else if bools.contains(&name) && inline.is_none() {
            p.opts.insert(name.to_string(), String::new());
        } else {
            return Err(CliError::Usage(format!("unknown option --{name}")));
        }
    }
    Ok(p)
}

pub fn parse(args: &[String]) -> Result<Command, CliError> {
    let Some((cmd, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    let known = matches!(
        cmd.as_str(),
        "login" | "logout" | "apps" | "status" | "logs" | "deploy" | "rollback"
    );
    if known && rest.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(Command::Help);
    }
    match cmd.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" => Ok(Command::Version),
        "login" => {
            let p = split(rest, &["url", "store"], &[])?;
            p.positionals(0, 0, "no arguments (the token is read from stdin)")?;
            let store = match p.value("store") {
                None => Store::File,
                Some(s) => Store::parse(&s)
                    .ok_or_else(|| CliError::Usage("--store is file or keychain".into()))?,
            };
            Ok(Command::Login {
                url: p.value("url"),
                store,
            })
        }
        "logout" => {
            let p = split(rest, &[], &[])?;
            p.positionals(0, 0, "no arguments")?;
            Ok(Command::Logout)
        }
        "apps" => {
            let p = split(rest, &[], &["json"])?;
            p.positionals(0, 0, "no arguments")?;
            Ok(Command::Apps {
                json: p.flag("json"),
            })
        }
        "status" => {
            let p = split(rest, &[], &["json"])?;
            let pos = p.positionals(1, 2, "APP [DEPLOYMENT]")?;
            Ok(Command::Status {
                app: pos[0].clone(),
                deployment: pos.get(1).cloned(),
                json: p.flag("json"),
            })
        }
        "logs" => {
            let p = split(rest, &["tail"], &["json"])?;
            let pos = p.positionals(1, 1, "APP")?;
            let tail = p
                .value("tail")
                .map(|t| {
                    t.parse::<u16>()
                        .ok()
                        .filter(|n| (1..=2000).contains(n))
                        .ok_or_else(|| CliError::Usage("--tail is a number from 1 to 2000".into()))
                })
                .transpose()?;
            Ok(Command::Logs {
                app: pos[0].clone(),
                tail,
                json: p.flag("json"),
            })
        }
        "deploy" => {
            let p = split(rest, &["digest", "key", "timeout"], &["wait", "json"])?;
            let pos = p.positionals(1, 1, "APP")?;
            Ok(Command::Deploy {
                app: pos[0].clone(),
                digest: p.required("digest")?,
                key: p.value("key"),
                wait: p.wait()?,
                json: p.flag("json"),
            })
        }
        "rollback" => {
            let p = split(rest, &["deployment", "key", "timeout"], &["wait", "json"])?;
            let pos = p.positionals(1, 1, "APP")?;
            Ok(Command::Rollback {
                app: pos[0].clone(),
                deployment: p.required("deployment")?,
                key: p.value("key"),
                wait: p.wait()?,
                json: p.flag("json"),
            })
        }
        other => Err(CliError::Usage(format!("unknown command {other}"))),
    }
}
