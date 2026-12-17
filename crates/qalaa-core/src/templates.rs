//! Built-in one-click app templates. Compiled in, never fetched. A template only
//! pre-fills the normal new-app form: the operator still picks the server and enters the
//! image digest, so a template can never deploy anything the manual form could not.
//!
//! Most entries are stateless apps that are fine to replace on each deploy. An entry with
//! `volumes` gets those named volumes when the app is created (see `volumes`), so its data
//! survives deploys and rollbacks. The three
//! database engines are the exception: they are templates too, created by the managed
//! database path (`database::Engine`), which gives each a named volume and a generated
//! password. The template page lists both.
//!
//! To add an app: one entry in `TEMPLATES`, its description under `template.<id>.desc` in
//! both catalogs, and an image tag that is pinned (never `latest`). The tests below check
//! the entry, so a bad one fails CI.

/// How an environment variable is filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvKind {
    /// Pre-filled with a default the operator may change.
    Plain(&'static str),
    /// A secret the operator must type. Left empty in the form.
    Secret,
    /// A secret Qalaa generates when the app is created. Never shown, never echoed.
    Generated,
}

#[derive(Debug, Clone, Copy)]
pub struct EnvVar {
    pub key: &'static str,
    pub kind: EnvKind,
}

/// What an app is for, as the store page groups it. The names are catalog keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Web,
    Cms,
    Analytics,
    Monitoring,
    DevTools,
    Automation,
}

impl Category {
    pub const ALL: [Category; 6] = [
        Category::Web,
        Category::Cms,
        Category::Analytics,
        Category::Monitoring,
        Category::DevTools,
        Category::Automation,
    ];

    /// The value of the `category` query parameter.
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Web => "web",
            Category::Cms => "cms",
            Category::Analytics => "analytics",
            Category::Monitoring => "monitoring",
            Category::DevTools => "devtools",
            Category::Automation => "automation",
        }
    }

    pub fn parse(s: &str) -> Option<Category> {
        Category::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// The catalog key of the category name.
    pub fn key(self) -> &'static str {
        match self {
            Category::Web => "store.cat.web",
            Category::Cms => "store.cat.cms",
            Category::Analytics => "store.cat.analytics",
            Category::Monitoring => "store.cat.monitoring",
            Category::DevTools => "store.cat.devtools",
            Category::Automation => "store.cat.automation",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Template {
    pub id: &'static str,
    pub name: &'static str,
    /// Catalog key of the description, `template.<id>.desc`.
    pub desc_key: &'static str,
    pub category: Category,
    pub repo: &'static str,
    /// The version to resolve to a digest. The deploy itself is always by digest.
    pub tag: &'static str,
    pub port: u16,
    pub health: &'static str,
    pub env: &'static [EnvVar],
    /// Named volumes to create and mount, as (name, path in the container).
    pub volumes: &'static [(&'static str, &'static str)],
    /// The license of the upstream project, as its authors name it.
    pub license: &'static str,
    /// The upstream project page.
    pub url: &'static str,
    /// What the app needs to run comfortably, in megabytes.
    pub min_ram_mb: u32,
    pub min_disk_mb: u32,
}

pub const TEMPLATES: &[Template] = &[
    Template {
        id: "whoami",
        name: "whoami",
        desc_key: "template.whoami.desc",
        category: Category::DevTools,
        repo: "traefik/whoami",
        tag: "v1.12.0",
        port: 80,
        health: "/health",
        volumes: &[],
        env: &[],
        license: "Apache-2.0",
        url: "https://github.com/traefik/whoami",
        min_ram_mb: 16,
        min_disk_mb: 20,
    },
    Template {
        id: "nginx",
        name: "Nginx",
        desc_key: "template.nginx.desc",
        category: Category::Web,
        repo: "nginxinc/nginx-unprivileged",
        tag: "1.31.7-alpine",
        port: 8080,
        health: "/",
        volumes: &[],
        env: &[],
        license: "BSD-2-Clause",
        url: "https://nginx.org",
        min_ram_mb: 64,
        min_disk_mb: 100,
    },
    Template {
        id: "it-tools",
        name: "IT-Tools",
        desc_key: "template.it-tools.desc",
        category: Category::DevTools,
        repo: "corentinth/it-tools",
        tag: "2024.10.22-7ca5933",
        port: 80,
        health: "/",
        volumes: &[],
        env: &[],
        license: "GPL-3.0",
        url: "https://github.com/CorentinTh/it-tools",
        min_ram_mb: 64,
        min_disk_mb: 100,
    },
    Template {
        id: "drawio",
        name: "draw.io",
        desc_key: "template.drawio.desc",
        category: Category::DevTools,
        repo: "jgraph/drawio",
        tag: "32.8.3",
        port: 8080,
        health: "/",
        volumes: &[],
        env: &[],
        license: "Apache-2.0",
        url: "https://github.com/jgraph/drawio",
        min_ram_mb: 512,
        min_disk_mb: 500,
    },
    Template {
        id: "go-httpbin",
        name: "go-httpbin",
        desc_key: "template.go-httpbin.desc",
        category: Category::DevTools,
        repo: "mccutchen/go-httpbin",
        tag: "2.26.0",
        port: 8080,
        health: "/status/200",
        volumes: &[],
        env: &[],
        license: "MIT",
        url: "https://github.com/mccutchen/go-httpbin",
        min_ram_mb: 32,
        min_disk_mb: 50,
    },
    Template {
        id: "mailpit",
        name: "Mailpit",
        desc_key: "template.mailpit.desc",
        category: Category::DevTools,
        repo: "axllent/mailpit",
        tag: "v1.34.1",
        port: 8025,
        health: "/livez",
        volumes: &[],
        env: &[EnvVar {
            key: "MP_UI_AUTH",
            kind: EnvKind::Secret,
        }],
        license: "MIT",
        url: "https://github.com/axllent/mailpit",
        min_ram_mb: 64,
        min_disk_mb: 100,
    },
    Template {
        id: "searxng",
        name: "SearXNG",
        desc_key: "template.searxng.desc",
        category: Category::Web,
        repo: "searxng/searxng",
        tag: "2026.12.6-410179429",
        port: 8080,
        health: "/healthz",
        volumes: &[],
        env: &[
            EnvVar {
                key: "SEARXNG_SECRET",
                kind: EnvKind::Generated,
            },
            EnvVar {
                key: "SEARXNG_LIMITER",
                kind: EnvKind::Plain("false"),
            },
        ],
        license: "AGPL-3.0",
        url: "https://github.com/searxng/searxng",
        min_ram_mb: 256,
        min_disk_mb: 500,
    },
    Template {
        id: "wordpress",
        name: "WordPress",
        desc_key: "template.wordpress.desc",
        category: Category::Cms,
        repo: "wordpress",
        tag: "6.8-apache",
        port: 80,
        health: "/wp-login.php",
        volumes: &[("content", "/var/www/html/wp-content")],
        env: &[
            EnvVar {
                key: "WORDPRESS_DB_HOST",
                kind: EnvKind::Plain("qalaa-db-wp-db"),
            },
            EnvVar {
                key: "WORDPRESS_DB_NAME",
                kind: EnvKind::Plain("wp"),
            },
            EnvVar {
                key: "WORDPRESS_DB_USER",
                kind: EnvKind::Plain("wp"),
            },
            EnvVar {
                key: "WORDPRESS_DB_PASSWORD",
                kind: EnvKind::Secret,
            },
        ],
        license: "GPL-2.0",
        url: "https://wordpress.org",
        min_ram_mb: 512,
        min_disk_mb: 2000,
    },
    Template {
        id: "ghost",
        name: "Ghost",
        desc_key: "template.ghost.desc",
        category: Category::Cms,
        repo: "ghost",
        tag: "6.22.1-alpine",
        port: 2368,
        health: "/",
        volumes: &[("content", "/var/lib/ghost/content")],
        env: &[
            EnvVar {
                key: "url",
                kind: EnvKind::Plain("http://localhost:2368"),
            },
            EnvVar {
                key: "database__client",
                kind: EnvKind::Plain("sqlite3"),
            },
            EnvVar {
                key: "database__connection__filename",
                kind: EnvKind::Plain("/var/lib/ghost/content/data/ghost.db"),
            },
        ],
        license: "MIT",
        url: "https://github.com/TryGhost/Ghost",
        min_ram_mb: 512,
        min_disk_mb: 1000,
    },
    Template {
        id: "umami",
        name: "Umami",
        desc_key: "template.umami.desc",
        category: Category::Analytics,
        repo: "ghcr.io/umami-software/umami",
        tag: "postgresql-v2.20.2",
        port: 3000,
        health: "/api/heartbeat",
        volumes: &[],
        env: &[
            EnvVar {
                key: "DATABASE_URL",
                kind: EnvKind::Secret,
            },
            EnvVar {
                key: "APP_SECRET",
                kind: EnvKind::Generated,
            },
        ],
        license: "MIT",
        url: "https://github.com/umami-software/umami",
        min_ram_mb: 512,
        min_disk_mb: 200,
    },
    Template {
        id: "grafana",
        name: "Grafana",
        desc_key: "template.grafana.desc",
        category: Category::Monitoring,
        repo: "grafana/grafana",
        tag: "13.4.0",
        port: 3000,
        health: "/api/health",
        volumes: &[("data", "/var/lib/grafana")],
        env: &[
            EnvVar {
                key: "GF_SECURITY_ADMIN_PASSWORD",
                kind: EnvKind::Secret,
            },
            EnvVar {
                key: "GF_USERS_ALLOW_SIGN_UP",
                kind: EnvKind::Plain("false"),
            },
        ],
        license: "AGPL-3.0",
        url: "https://github.com/grafana/grafana",
        min_ram_mb: 256,
        min_disk_mb: 500,
    },
    Template {
        id: "uptime-kuma",
        name: "Uptime Kuma",
        desc_key: "template.uptime-kuma.desc",
        category: Category::Monitoring,
        repo: "louislam/uptime-kuma",
        tag: "2.5.13",
        port: 3001,
        health: "/",
        volumes: &[("data", "/app/data")],
        env: &[],
        license: "MIT",
        url: "https://github.com/louislam/uptime-kuma",
        min_ram_mb: 256,
        min_disk_mb: 500,
    },
    Template {
        id: "gitea",
        name: "Gitea",
        desc_key: "template.gitea.desc",
        category: Category::DevTools,
        repo: "gitea/gitea",
        tag: "1.27.3-rootless",
        port: 3000,
        health: "/api/healthz",
        volumes: &[("data", "/var/lib/gitea"), ("config", "/etc/gitea")],
        env: &[EnvVar {
            key: "GITEA__database__DB_TYPE",
            kind: EnvKind::Plain("sqlite3"),
        }],
        license: "MIT",
        url: "https://github.com/go-gitea/gitea",
        min_ram_mb: 256,
        min_disk_mb: 2000,
    },
    Template {
        id: "n8n",
        name: "n8n",
        desc_key: "template.n8n.desc",
        category: Category::Automation,
        repo: "n8nio/n8n",
        tag: "2.19.5",
        port: 5678,
        health: "/healthz",
        volumes: &[("data", "/home/node/.n8n")],
        env: &[
            EnvVar {
                key: "N8N_ENCRYPTION_KEY",
                kind: EnvKind::Generated,
            },
            EnvVar {
                key: "N8N_PROXY_HOPS",
                kind: EnvKind::Plain("1"),
            },
            EnvVar {
                key: "WEBHOOK_URL",
                kind: EnvKind::Plain("http://localhost:5678/"),
            },
        ],
        license: "Sustainable Use License",
        url: "https://github.com/n8n-io/n8n",
        min_ram_mb: 512,
        min_disk_mb: 1000,
    },
];
pub fn find(id: &str) -> Option<&'static Template> {
    TEMPLATES.iter().find(|t| t.id == id)
}

impl Template {
    /// The `KEY=value` lines to pre-fill. Generated secrets are left out: they are
    /// created on submit and never shown.
    pub fn env_lines(&self) -> String {
        self.env
            .iter()
            .filter_map(|v| match v.kind {
                EnvKind::Plain(d) => Some(format!("{}={d}\n", v.key)),
                EnvKind::Secret => Some(format!("{}=\n", v.key)),
                EnvKind::Generated => None,
            })
            .collect()
    }

    pub fn generated_keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.env
            .iter()
            .filter(|v| v.kind == EnvKind::Generated)
            .map(|v| v.key)
    }

    /// The submitted env with this template's rules applied: a required secret must be
    /// non-empty, and every generated key gets a fresh value from `gen_secret`, replacing
    /// whatever was submitted for it. The error is the i18n key to show.
    pub fn complete_env(
        &self,
        submitted: &[(String, String)],
        mut gen_secret: impl FnMut() -> Option<String>,
    ) -> Result<Vec<(String, String)>, &'static str> {
        let missing = self.env.iter().any(|v| {
            v.kind == EnvKind::Secret
                && !submitted
                    .iter()
                    .any(|(k, val)| k == v.key && !val.trim().is_empty())
        });
        if missing {
            return Err("templates.missing_secret");
        }
        let mut out: Vec<(String, String)> = submitted
            .iter()
            .filter(|(k, _)| !self.generated_keys().any(|g| g == k))
            .cloned()
            .collect();
        for key in self.generated_keys() {
            out.push((
                key.to_owned(),
                gen_secret().ok_or("templates.generate_failed")?,
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deploy::{ImageRepo, parse_health_path};

    #[test]
    fn every_entry_is_valid() {
        let mut ids = std::collections::HashSet::new();
        for t in TEMPLATES {
            assert!(ids.insert(t.id), "duplicate id {}", t.id);
            assert!(ImageRepo::parse(t.repo).is_ok(), "{} repo", t.id);
            assert!(
                !t.tag.is_empty() && !t.tag.contains(['@', ' ']),
                "{} tag",
                t.id
            );
            assert!(t.port >= 1, "{} port", t.id);
            assert!(t.health.starts_with('/'), "{} health", t.id);
            assert!(parse_health_path(t.health).is_ok(), "{} health path", t.id);
            assert_eq!(t.desc_key, format!("template.{}.desc", t.id));
            assert!(crate::deploy::AppName::parse(t.id).is_ok(), "{} name", t.id);
            assert!(
                crate::deploy::parse_env(&t.env_lines()).is_ok(),
                "{} env",
                t.id
            );
        }
        assert!(TEMPLATES.len() >= 7);
    }

    #[test]
    fn template_volumes_are_valid_and_wordpress_is_stateful() {
        for t in TEMPLATES {
            let mut names = std::collections::HashSet::new();
            for (name, path) in t.volumes {
                assert!(
                    crate::volumes::parse_volume_name(name).is_ok(),
                    "{} volume",
                    t.id
                );
                assert!(
                    crate::volumes::parse_mount_path(path).is_ok(),
                    "{} path",
                    t.id
                );
                assert!(names.insert(*name), "{} repeats a volume", t.id);
            }
        }
        assert_eq!(find("wordpress").unwrap().volumes.len(), 1);
        assert!(find("whoami").unwrap().volumes.is_empty());
    }

    #[test]
    fn generated_secrets_are_not_prefilled_and_replace_submitted_values() {
        let t = find("searxng").unwrap();
        assert!(!t.env_lines().contains("SEARXNG_SECRET"));
        let sent = vec![
            ("SEARXNG_SECRET".to_owned(), "mine".to_owned()),
            ("SEARXNG_LIMITER".to_owned(), "false".to_owned()),
        ];
        let out = t.complete_env(&sent, || Some("fresh".into())).unwrap();
        assert!(out.contains(&("SEARXNG_SECRET".to_owned(), "fresh".to_owned())));
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn a_required_secret_must_be_filled() {
        let t = find("mailpit").unwrap();
        assert_eq!(t.env_lines(), "MP_UI_AUTH=\n");
        let empty = vec![("MP_UI_AUTH".to_owned(), " ".to_owned())];
        assert_eq!(
            t.complete_env(&empty, || None).err(),
            Some("templates.missing_secret")
        );
        let ok = vec![("MP_UI_AUTH".to_owned(), "a:b".to_owned())];
        assert!(t.complete_env(&ok, || None).is_ok());
    }

    /// The database templates are the managed engines: each must run from a pinned image
    /// with a password variable, a port and a data directory for its persistent volume.
    #[test]
    fn every_database_template_is_pinned_and_has_a_volume_and_a_secret() {
        use crate::database::Engine;
        let mut seen = std::collections::HashSet::new();
        for e in Engine::ALL {
            assert!(seen.insert(e.as_str()), "duplicate engine");
            assert!(
                crate::deploy::ImageRepo::parse(e.repo()).is_ok(),
                "{e:?} repo"
            );
            assert!(!e.tag().is_empty() && !e.tag().contains(['@', ' ', ':']));
            let d = e.digest();
            assert!(d.starts_with("sha256:") && d.len() == 71, "{e:?} digest");
            assert!(crate::deploy::Digest::parse(d).is_ok(), "{e:?} digest form");
            assert!(e.port() >= 1);
            assert!(e.data_dir().starts_with('/'), "{e:?} data dir");
            assert!(!e.password_var().is_empty(), "{e:?} secret variable");
            assert!(crate::database::volume_name("x").starts_with("qalaa-db-"));
        }
        // The bound is only a sanity range for the catalogue, not a UI limit.
        assert!((6..=40).contains(&(TEMPLATES.len() + Engine::ALL.len())));
    }

    fn catalogs() -> (crate::i18n::Catalog, crate::i18n::Catalog) {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let (Ok(ar), Ok(en)) = (parse(AR_JSON), parse(EN_JSON)) else {
            panic!("a catalog does not parse");
        };
        (ar, en)
    }

    #[test]
    fn every_description_and_category_is_translated_in_both_languages() {
        let (ar, en) = catalogs();
        for t in TEMPLATES {
            for (name, cat) in [("ar", &ar), ("en", &en)] {
                let text = cat.get(t.desc_key).map_or("", String::as_str);
                assert!(
                    !text.trim().is_empty(),
                    "{} has no {name} description",
                    t.id
                );
            }
        }
        for c in Category::ALL {
            assert!(
                ar.contains_key(c.key()) && en.contains_key(c.key()),
                "{c:?}"
            );
            assert_eq!(Category::parse(c.as_str()), Some(c));
        }
        assert_eq!(Category::parse("nope"), None);
        assert!(
            TEMPLATES
                .iter()
                .all(|t| Category::ALL.contains(&t.category))
        );
    }

    /// The safety rules of the catalogue: a pinned version, a license, an https project
    /// page, no secret with a default, and no volume outside the named-volume rules.
    #[test]
    fn every_entry_is_pinned_licensed_and_holds_no_default_secret() {
        let secret_word = |k: &str| {
            let k = k.to_ascii_uppercase();
            ["PASSWORD", "SECRET", "TOKEN", "KEY", "AUTH", "DATABASE_URL"]
                .iter()
                .any(|w| k.contains(w))
        };
        for t in TEMPLATES {
            assert!(
                !t.tag.eq_ignore_ascii_case("latest") && !t.tag.contains("latest"),
                "{} tag is not pinned",
                t.id
            );
            assert!(t.tag.chars().any(|c| c.is_ascii_digit()), "{} tag", t.id);
            assert!(!t.license.is_empty(), "{} license", t.id);
            assert!(t.url.starts_with("https://"), "{} url", t.id);
            assert!(
                t.min_ram_mb >= 1 && t.min_disk_mb >= 1,
                "{} resources",
                t.id
            );
            for v in t.env {
                if let EnvKind::Plain(d) = v.kind {
                    assert!(
                        !secret_word(v.key) || d.is_empty(),
                        "{} {} has a default that looks like a secret",
                        t.id,
                        v.key
                    );
                }
            }
        }
    }

    #[test]
    fn the_new_catalogue_entries_are_present_and_stateful_where_they_keep_data() {
        for id in ["ghost", "umami", "grafana", "uptime-kuma", "gitea", "n8n"] {
            assert!(find(id).is_some(), "{id}");
        }
        for id in [
            "ghost",
            "grafana",
            "uptime-kuma",
            "gitea",
            "n8n",
            "wordpress",
        ] {
            assert!(!find(id).unwrap().volumes.is_empty(), "{id} keeps data");
        }
        let umami = find("umami").unwrap();
        assert_eq!(umami.generated_keys().collect::<Vec<_>>(), ["APP_SECRET"]);
        assert!(umami.env_lines().contains("DATABASE_URL=\n"));
        assert_eq!(
            umami.complete_env(&[], || Some("x".into())).err(),
            Some("templates.missing_secret")
        );
    }
    #[test]
    fn unknown_template_is_none() {
        assert!(find("nope").is_none());
    }
}
