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

#[derive(Debug, Clone, Copy)]
pub struct Template {
    pub id: &'static str,
    pub name: &'static str,
    pub desc_en: &'static str,
    pub desc_ar: &'static str,
    pub repo: &'static str,
    /// The version to resolve to a digest. The deploy itself is always by digest.
    pub tag: &'static str,
    pub port: u16,
    pub health: &'static str,
    pub env: &'static [EnvVar],
    /// Named volumes to create and mount, as (name, path in the container).
    pub volumes: &'static [(&'static str, &'static str)],
}

pub const TEMPLATES: &[Template] = &[
    Template {
        id: "whoami",
        name: "whoami",
        desc_en: "A tiny web server that prints request details. Good for testing a domain.",
        desc_ar: "خادم ويب صغير يعرض تفاصيل الطلب. مناسب لاختبار النطاق.",
        repo: "traefik/whoami",
        tag: "v1.12.0",
        port: 80,
        health: "/health",
        volumes: &[],
        env: &[],
    },
    Template {
        id: "nginx",
        name: "Nginx",
        desc_en: "The unprivileged Nginx image serving its default static page.",
        desc_ar: "صورة Nginx بدون صلاحيات مرتفعة تعرض الصفحة الثابتة الافتراضية.",
        repo: "nginxinc/nginx-unprivileged",
        tag: "1.31.7-alpine",
        port: 8080,
        health: "/",
        volumes: &[],
        env: &[],
    },
    Template {
        id: "it-tools",
        name: "IT-Tools",
        desc_en: "A collection of handy tools for developers and administrators.",
        desc_ar: "مجموعة أدوات مفيدة للمطورين ومديري الأنظمة.",
        repo: "corentinth/it-tools",
        tag: "2024.10.22-7ca5933",
        port: 80,
        health: "/",
        volumes: &[],
        env: &[],
    },
    Template {
        id: "drawio",
        name: "draw.io",
        desc_en: "A diagram editor that runs in the browser. Diagrams are saved on your device.",
        desc_ar: "محرر مخططات يعمل في المتصفح. تُحفظ المخططات على جهازك.",
        repo: "jgraph/drawio",
        tag: "32.8.3",
        port: 8080,
        health: "/",
        volumes: &[],
        env: &[],
    },
    Template {
        id: "go-httpbin",
        name: "go-httpbin",
        desc_en: "An HTTP request and response service for testing clients and webhooks.",
        desc_ar: "خدمة طلبات واستجابات HTTP لاختبار العملاء وخطافات الويب.",
        repo: "mccutchen/go-httpbin",
        tag: "2.26.0",
        port: 8080,
        health: "/status/200",
        volumes: &[],
        env: &[],
    },
    Template {
        id: "mailpit",
        name: "Mailpit",
        desc_en: "A mail catcher for testing. Set the web login as user:password.",
        desc_ar: "أداة لالتقاط البريد أثناء الاختبار. حدّد بيانات الدخول بالشكل user:password.",
        repo: "axllent/mailpit",
        tag: "v1.34.1",
        port: 8025,
        health: "/livez",
        volumes: &[],
        env: &[EnvVar {
            key: "MP_UI_AUTH",
            kind: EnvKind::Secret,
        }],
    },
    Template {
        id: "searxng",
        name: "SearXNG",
        desc_en: "A private metasearch engine. Its secret key is generated for you.",
        desc_ar: "محرك بحث وسيط خاص. يُنشأ مفتاحه السري تلقائيًا.",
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
    },
    Template {
        id: "wordpress",
        name: "WordPress",
        desc_en: "A website and blog engine. Create a MySQL database first and set its host, name, user and password here. Uploads and themes are kept in a volume.",
        desc_ar: "نظام لإدارة المواقع والمدونات. أنشئ قاعدة بيانات MySQL أولًا ثم أدخل هنا مضيفها واسمها ومستخدمها وكلمة مرورها. تُحفظ الرفوعات والقوالب في وحدة تخزين.",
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
            assert!(!t.desc_en.is_empty() && !t.desc_ar.is_empty());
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
        // 8 app templates and 3 databases: still a small catalogue. The bound is only a
        // sanity range, not a UI limit.
        assert!((6..=12).contains(&(TEMPLATES.len() + Engine::ALL.len())));
    }

    #[test]
    fn unknown_template_is_none() {
        assert!(find("nope").is_none());
    }
}
