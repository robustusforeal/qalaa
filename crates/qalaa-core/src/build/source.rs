//! Builds an image from source when the repository has no Dockerfile. Detection is a pure
//! function over the repository's file list and a few small files: it returns a plan
//! (language, version, install, build and start commands), and the plan is rendered into a
//! Dockerfile that then goes through the normal build path. No database, no I/O.
//!
//! The commands of a plan can be overridden by the user, so they are untrusted. In the
//! generated Dockerfile every command sits inside a JSON string in the exec form
//! (`RUN ["sh","-c","..."]`), where a quote or a backslash is escaped and a newline cannot
//! occur, so a command can never start another instruction. Control characters are refused
//! as well, before and again when the file is rendered.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::build::CommitSha;

/// Printed by the inspect step when the repository has its own Dockerfile.
pub const MARK_DOCKERFILE: &str = "QALAA-DOCKERFILE";
/// Files whose presence detection depends on. The inspect step tests each with `[ -f ]` and
/// prints a `P` line, so the 500-entry cap of the listing can never hide one of them.
pub const PROBE_FILES: &[&str] = &[
    "public/index.php",
    "index.php",
    "public/index.html",
    "index.html",
    "main.py",
    "app.py",
    "manage.py",
    "index.js",
    "server.js",
    "app.js",
    "main.go",
    "go.mod",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
];
/// The small files whose content the inspect step prints, from the build folder.
pub const READ_FILES: &[&str] = &[
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "go.mod",
    "composer.json",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Node,
    Python,
    Go,
    Php,
    Static,
}

impl Language {
    pub fn label(self) -> &'static str {
        match self {
            Language::Node => "Node.js",
            Language::Python => "Python",
            Language::Go => "Go",
            Language::Php => "PHP",
            Language::Static => "Static site",
        }
    }
}

/// What was detected. Empty `install` or `build` means the step is skipped. An empty
/// `start` is allowed here (the user may fill it in) but not in a finished plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcePlan {
    pub language: Language,
    /// Empty when no framework was recognised.
    #[serde(default)]
    pub framework: String,
    /// The pinned version of the base image: a major, or `major.minor` for Go and PHP.
    pub version: String,
    #[serde(default)]
    pub install: String,
    #[serde(default)]
    pub build: String,
    #[serde(default)]
    pub start: String,
    pub port: u16,
    /// The folder served (static site) or used as the document root (PHP), `.` for the
    /// build folder itself.
    #[serde(default)]
    pub root: String,
}

/// Commands the user chose instead of the detected ones. Empty means "keep the detected".
/// To skip the install or build step on purpose, write `true`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    pub install: String,
    pub build: String,
    pub start: String,
}

/// What a build carries about building without a Dockerfile: the user's overrides, and the
/// generated Dockerfile once the build flow has detected and rendered it.
#[derive(Debug, Clone, Default)]
pub struct SourceBuild {
    pub overrides: Overrides,
    pub dockerfile: Option<String>,
}

impl SourcePlan {
    /// The plan with the user's commands put over the detected ones. A static site has no
    /// commands, so nothing is changed there.
    pub fn with_overrides(&self, o: &Overrides) -> SourcePlan {
        let mut p = self.clone();
        if p.language == Language::Static {
            return p;
        }
        for (slot, over) in [
            (&mut p.install, &o.install),
            (&mut p.build, &o.build),
            (&mut p.start, &o.start),
        ] {
            if !over.is_empty() {
                slot.clone_from(over);
            }
        }
        p
    }

    /// The plan as lines for the build log.
    pub fn describe(&self, o: &Overrides) -> String {
        let show = |s: &str| (if s.is_empty() { "(none)" } else { s }).to_owned();
        let mut out = format!("language: {}", self.language.label());
        if !self.framework.is_empty() {
            let _ = write!(out, " ({})", self.framework);
        }
        let _ = write!(
            out,
            "\nversion: {}\ninstall: {}\nbuild: {}\nstart: {}\nport: {}",
            self.version,
            show(&self.install),
            show(&self.build),
            show(&self.start),
            self.port
        );
        if self.language != Language::Static {
            let names: Vec<&str> = [
                ("install", &o.install),
                ("build", &o.build),
                ("start", &o.start),
            ]
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(n, _)| *n)
            .collect();
            if !names.is_empty() {
                let _ = write!(
                    out,
                    "\noverridden by the app settings: {}",
                    names.join(", ")
                );
            }
        }
        out
    }
}

/// The inspect step's output, read back.
#[derive(Debug, Default)]
pub struct Listing {
    pub files: Vec<String>,
    pub contents: BTreeMap<String, String>,
}

pub enum Inspected {
    /// The repository has a Dockerfile: it is used as before.
    Dockerfile,
    Source(Listing),
}

/// Reads the inspect step's output: `P <path>` lines for files, and `F <name>:<line>` for
/// each line of a known file. Anything else is ignored. Empty output (a builder that does not
/// inspect) means the Dockerfile.
pub fn parse_inspect(out: &str) -> Inspected {
    if out.trim().is_empty() || out.lines().any(|l| l == MARK_DOCKERFILE) {
        return Inspected::Dockerfile;
    }
    let mut l = Listing::default();
    for line in out.lines() {
        if let Some(p) = line.strip_prefix("P ") {
            l.files.push(p.to_owned());
        } else if let Some((name, text)) = line.strip_prefix("F ").and_then(|r| r.split_once(':'))
            && READ_FILES.contains(&name)
        {
            let e = l.contents.entry(name.to_owned()).or_default();
            e.push_str(text);
            e.push('\n');
        }
    }
    Inspected::Source(l)
}

/// The commit a preview looked at, from its `C <sha>` line.
pub fn inspected_commit(out: &str) -> Option<CommitSha> {
    out.lines()
        .find_map(|l| l.strip_prefix("C ").and_then(CommitSha::parse))
}

/// The first number in `s` read as `major` or `major.minor`, from text such as `>=18`,
/// `^8.2.1` or `20.x`.
fn first_version(s: &str) -> Option<(u32, Option<u32>)> {
    let start = s.find(|c: char| c.is_ascii_digit())?;
    let mut parts = s[start..].split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().and_then(|m| m.parse().ok());
    Some((major, minor))
}

fn exists(files: &[String], f: &str) -> bool {
    files.iter().any(|x| x == f)
}

/// Detects the language and framework. `None` when nothing fits. The order is Node, Go,
/// PHP, Python, static site: the first file found decides.
pub fn detect(l: &Listing) -> Option<SourcePlan> {
    let get = |n: &str| l.contents.get(n).map(String::as_str);
    if let Some(p) = get("package.json") {
        return node(p, &l.files);
    }
    if let Some(m) = get("go.mod") {
        return Some(go(m));
    }
    if let Some(c) = get("composer.json") {
        return php(c, &l.files);
    }
    if get("requirements.txt").is_some() || get("pyproject.toml").is_some() {
        let text = format!(
            "{}\n{}",
            get("requirements.txt").unwrap_or(""),
            get("pyproject.toml").unwrap_or("")
        )
        .to_lowercase();
        return Some(python(&text, get("requirements.txt").is_some(), &l.files));
    }
    let root = if exists(&l.files, "index.html") {
        "."
    } else if exists(&l.files, "public/index.html") {
        "public"
    } else {
        return None;
    };
    Some(SourcePlan {
        language: Language::Static,
        framework: String::new(),
        version: "1.27".into(),
        install: String::new(),
        build: String::new(),
        start: String::new(),
        port: 8080,
        root: root.into(),
    })
}

fn node(package_json: &str, files: &[String]) -> Option<SourcePlan> {
    let v: serde_json::Value = serde_json::from_str(package_json).ok()?;
    let script = |n: &str| v["scripts"][n].is_string();
    let dep = |n: &str| v["dependencies"][n].is_string() || v["devDependencies"][n].is_string();
    let (install, run, start_cmd) = if exists(files, "pnpm-lock.yaml") {
        (
            "corepack enable && pnpm install --frozen-lockfile",
            "pnpm run",
            "pnpm start",
        )
    } else if exists(files, "yarn.lock") {
        ("corepack enable && yarn install", "yarn run", "yarn start")
    } else if exists(files, "package-lock.json") {
        ("npm ci", "npm run", "npm start")
    } else {
        ("npm install", "npm run", "npm start")
    };
    let main = v["main"].as_str().filter(|m| {
        !m.is_empty()
            && !m.starts_with(['-', '/'])
            && !m.contains("..")
            && m.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
    });
    let start = if script("start") {
        start_cmd.to_owned()
    } else if let Some(m) = main {
        format!("node {m}")
    } else {
        ["index.js", "server.js", "app.js"]
            .into_iter()
            .find(|f| exists(files, f))
            .map(|f| format!("node {f}"))
            .unwrap_or_default()
    };
    let framework = [
        ("next", "Next.js"),
        ("nuxt", "Nuxt"),
        ("@nestjs/core", "NestJS"),
        ("express", "Express"),
        ("fastify", "Fastify"),
        ("vite", "Vite"),
        ("react-scripts", "Create React App"),
    ]
    .into_iter()
    .find(|(d, _)| dep(d))
    .map_or("", |(_, name)| name);
    let version = v["engines"]["node"]
        .as_str()
        .and_then(first_version)
        .map(|(m, _)| m)
        .filter(|m| (16..=24).contains(m))
        .unwrap_or(22);
    Some(SourcePlan {
        language: Language::Node,
        framework: framework.into(),
        version: version.to_string(),
        install: install.into(),
        build: if script("build") {
            format!("{run} build")
        } else {
            String::new()
        },
        start,
        port: 3000,
        root: String::new(),
    })
}

fn go(go_mod: &str) -> SourcePlan {
    let version = go_mod
        .lines()
        .find_map(|l| l.trim().strip_prefix("go "))
        .and_then(first_version)
        .and_then(|(major, minor)| minor.map(|m| (major, m)))
        .filter(|(major, minor)| *major == 1 && (18..=26).contains(minor))
        .map_or_else(
            || "1.23".to_owned(),
            |(major, minor)| format!("{major}.{minor}"),
        );
    let framework = [
        ("gin-gonic/gin", "Gin"),
        ("labstack/echo", "Echo"),
        ("gofiber/fiber", "Fiber"),
    ]
    .into_iter()
    .find(|(m, _)| go_mod.contains(m))
    .map_or("", |(_, name)| name);
    SourcePlan {
        language: Language::Go,
        framework: framework.into(),
        version,
        install: "go mod download".into(),
        build: "go build -o /out/app .".into(),
        start: "/app/app".into(),
        port: 8080,
        root: String::new(),
    }
}

fn php(composer_json: &str, files: &[String]) -> Option<SourcePlan> {
    let v: serde_json::Value = serde_json::from_str(composer_json).ok()?;
    let require = |n: &str| v["require"][n].is_string();
    let version = v["require"]["php"]
        .as_str()
        .and_then(first_version)
        .and_then(|(major, minor)| minor.map(|m| (major, m)))
        .filter(|(major, minor)| (*major == 7 && *minor == 4) || (*major == 8 && *minor <= 4))
        .map_or_else(
            || "8.3".to_owned(),
            |(major, minor)| format!("{major}.{minor}"),
        );
    let framework = if require("laravel/framework") {
        "Laravel"
    } else if require("symfony/framework-bundle") {
        "Symfony"
    } else {
        ""
    };
    let root = if exists(files, "public/index.php") {
        "public"
    } else {
        "."
    };
    Some(SourcePlan {
        language: Language::Php,
        framework: framework.into(),
        version,
        install: "composer install --no-dev --no-interaction --prefer-dist --optimize-autoloader"
            .into(),
        build: String::new(),
        start: format!("php -S 0.0.0.0:${{PORT}} -t {root}"),
        port: 8080,
        root: root.into(),
    })
}

fn python(text: &str, has_requirements: bool, files: &[String]) -> SourcePlan {
    let (framework, start) = if text.contains("django") && exists(files, "manage.py") {
        (
            "Django",
            "python manage.py runserver 0.0.0.0:${PORT}".to_owned(),
        )
    } else if text.contains("fastapi") || text.contains("uvicorn") {
        let module = if exists(files, "app.py") && !exists(files, "main.py") {
            "app"
        } else {
            "main"
        };
        (
            if text.contains("fastapi") {
                "FastAPI"
            } else {
                ""
            },
            format!("uvicorn {module}:app --host 0.0.0.0 --port ${{PORT}}"),
        )
    } else if text.contains("flask") {
        let module = if exists(files, "main.py") && !exists(files, "app.py") {
            "main"
        } else {
            "app"
        };
        let start = if text.contains("gunicorn") {
            format!("gunicorn --bind 0.0.0.0:${{PORT}} {module}:app")
        } else {
            format!("flask --app {module} run --host 0.0.0.0 --port ${{PORT}}")
        };
        ("Flask", start)
    } else if exists(files, "main.py") {
        ("", "python main.py".to_owned())
    } else if exists(files, "app.py") {
        ("", "python app.py".to_owned())
    } else {
        ("", String::new())
    };
    SourcePlan {
        language: Language::Python,
        framework: framework.into(),
        version: "3.12".into(),
        install: if has_requirements {
            "pip install --no-cache-dir -r requirements.txt".into()
        } else {
            "pip install --no-cache-dir .".into()
        },
        build: String::new(),
        start,
        port: 8000,
        root: String::new(),
    }
}

// ---- rendering --------------------------------------------------------------

/// `RUN ["sh","-c","<command>"]`. JSON escapes quotes, backslashes and every control
/// character, so the command stays inside one string on one line.
fn run_line(cmd: &str) -> Result<String, &'static str> {
    exec_form("RUN", cmd)
}

fn exec_form(instruction: &str, cmd: &str) -> Result<String, &'static str> {
    if cmd.chars().any(char::is_control) {
        return Err("a command holds a control character");
    }
    let json = serde_json::to_string(&["sh", "-c", cmd]).map_err(|_| "a command is not text")?;
    Ok(format!("{instruction} {json}\n"))
}

/// A skipped step: empty, or the single word `true`.
fn skipped(cmd: &str) -> bool {
    cmd.is_empty() || cmd == "true"
}

fn tag_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 7
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars().all(|c| c.is_ascii_digit() || c == '.')
}

fn root_ok(r: &str) -> bool {
    r == "."
        || (!r.is_empty()
            && r.len() <= 100
            && !r.starts_with(['-', '/'])
            && !r.contains("..")
            && r.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c)))
}

/// The folder is copied through a first stage so `.git` never reaches an image layer. The
/// fetch step runs with `umask 077`, so the files are made readable for the non-root user
/// of the final stage.
const SRC_STAGE: &str =
    "FROM alpine:3.20 AS src\nCOPY . /src\nRUN rm -rf /src/.git && chmod -R a+rX /src\n";

/// The Dockerfile of a finished plan. Official base images with a pinned version; the
/// process runs as a non-root user where the image has one to use. Refuses a plan whose
/// parts are not safe to write into a Dockerfile.
pub fn render_dockerfile(p: &SourcePlan) -> Result<String, &'static str> {
    let needs_root = matches!(p.language, Language::Php | Language::Static);
    if !tag_ok(&p.version)
        || (needs_root && !root_ok(&p.root))
        || (p.language != Language::Static && p.start.is_empty())
    {
        return Err("the plan is not complete");
    }
    let mut d = String::new();
    let steps = |d: &mut String| -> Result<(), &'static str> {
        for cmd in [&p.install, &p.build] {
            if !skipped(cmd) {
                d.push_str(&run_line(cmd)?);
            }
        }
        Ok(())
    };
    let port = p.port;
    match p.language {
        Language::Node => {
            d.push_str(SRC_STAGE);
            let _ = write!(
                d,
                "FROM node:{}-slim\nWORKDIR /app\nCOPY --from=src /src/ /app/\n",
                p.version
            );
            steps(&mut d)?;
            let _ = write!(
                d,
                "ENV NODE_ENV=production PORT={port}\nEXPOSE {port}\nUSER node\n"
            );
            d.push_str(&exec_form("CMD", &p.start)?);
        }
        Language::Python => {
            d.push_str(SRC_STAGE);
            let _ = write!(
                d,
                "FROM python:{}-slim\nWORKDIR /app\nENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1\nCOPY --from=src /src/ /app/\n",
                p.version
            );
            steps(&mut d)?;
            let _ = write!(
                d,
                "RUN useradd --system --uid 10001 --no-create-home app\nENV PORT={port}\nEXPOSE {port}\nUSER app\n"
            );
            d.push_str(&exec_form("CMD", &p.start)?);
        }
        Language::Go => {
            let _ = write!(
                d,
                "FROM golang:{}-alpine AS build\nWORKDIR /src\nCOPY . .\nENV CGO_ENABLED=0\n",
                p.version
            );
            steps(&mut d)?;
            // The final image copies only this file, so it must be readable and runnable.
            d.push_str("RUN chmod a+rx /out/app\n");
            let _ = write!(
                d,
                "FROM alpine:3.20\nRUN adduser -D -u 10001 app\nWORKDIR /app\nCOPY --from=build /out/app /app/app\nENV PORT={port}\nEXPOSE {port}\nUSER app\n"
            );
            d.push_str(&exec_form("CMD", &p.start)?);
        }
        Language::Php => {
            d.push_str(SRC_STAGE);
            let _ = write!(
                d,
                "FROM php:{}-cli\nWORKDIR /app\n\
                 RUN apt-get update && apt-get install -y --no-install-recommends git unzip && rm -rf /var/lib/apt/lists/*\n\
                 COPY --from=composer:2 /usr/bin/composer /usr/bin/composer\nCOPY --from=src /src/ /app/\n",
                p.version
            );
            steps(&mut d)?;
            let _ = write!(d, "ENV PORT={port}\nEXPOSE {port}\nUSER www-data\n");
            d.push_str(&exec_form("CMD", &p.start)?);
        }
        Language::Static => {
            d.push_str(SRC_STAGE);
            let _ = write!(
                d,
                "FROM nginxinc/nginx-unprivileged:{}-alpine\nCOPY --from=src /src/{}/ /usr/share/nginx/html/\nEXPOSE {port}\n",
                p.version, p.root
            );
        }
    }
    Ok(d)
}

/// What the build flow gets from the inspect step.
pub enum Resolved {
    Dockerfile,
    Generated {
        /// As detected, saved for the app. Boxed: two plans dwarf the other variant.
        detected: Box<SourcePlan>,
        /// With the overrides applied: what is built.
        effective: Box<SourcePlan>,
        dockerfile: String,
    },
}

/// Inspect output and overrides in, the decision out. The error is text for the build log.
pub fn resolve(out: &str, o: &Overrides) -> Result<Resolved, String> {
    let Inspected::Source(listing) = parse_inspect(out) else {
        return Ok(Resolved::Dockerfile);
    };
    let detected = detect(&listing).ok_or(
        "no Dockerfile and the language could not be detected. Add a Dockerfile, or a \
         package.json, go.mod, composer.json, requirements.txt, pyproject.toml or index.html \
         in the build folder",
    )?;
    let effective = detected.with_overrides(o);
    if effective.language != Language::Static && effective.start.is_empty() {
        return Err(format!(
            "{} was detected but no start command could be found. Set one in the app's \
             build plan",
            effective.language.label()
        ));
    }
    let dockerfile = render_dockerfile(&effective).map_err(str::to_owned)?;
    Ok(Resolved::Generated {
        detected: Box::new(detected),
        effective: Box::new(effective),
        dockerfile,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Files as a name list plus the content of the known ones, like the inspect step.
    fn repo(files: &[&str], contents: &[(&str, &str)]) -> Listing {
        Listing {
            files: files.iter().map(|f| (*f).to_owned()).collect(),
            contents: contents
                .iter()
                .map(|(n, c)| ((*n).to_owned(), (*c).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn node_with_a_lockfile_build_and_start_script() {
        let pkg = r#"{"engines":{"node":">=20.1"},"scripts":{"build":"next build","start":"next start"},
            "dependencies":{"next":"14.0.0"}}"#;
        let p = detect(&repo(
            &["package.json", "package-lock.json"],
            &[("package.json", pkg)],
        ))
        .unwrap();
        assert_eq!(p.language, Language::Node);
        assert_eq!(p.framework, "Next.js");
        assert_eq!(p.version, "20");
        assert_eq!(
            (p.install.as_str(), p.build.as_str(), p.start.as_str()),
            ("npm ci", "npm run build", "npm start")
        );
    }

    #[test]
    fn node_picks_the_package_manager_and_falls_back_to_a_main_file() {
        let pkg = r#"{"main":"src/server.js","dependencies":{"express":"4"}}"#;
        let p = detect(&repo(
            &["package.json", "yarn.lock"],
            &[("package.json", pkg)],
        ))
        .unwrap();
        assert_eq!(p.install, "corepack enable && yarn install");
        assert_eq!(
            (p.build.as_str(), p.start.as_str()),
            ("", "node src/server.js")
        );
        assert_eq!(
            (p.version.as_str(), p.framework.as_str()),
            ("22", "Express")
        );
        let q = detect(&repo(
            &["package.json", "pnpm-lock.yaml", "index.js"],
            &[("package.json", "{}")],
        ))
        .unwrap();
        assert!(q.install.starts_with("corepack enable && pnpm"));
        assert_eq!(q.start, "node index.js");
        // An unsafe `main` is not trusted.
        let bad = detect(&repo(
            &["package.json"],
            &[("package.json", r#"{"main":"a;b"}"#)],
        ))
        .unwrap();
        assert_eq!(bad.start, "");
    }

    #[test]
    fn python_from_requirements_or_pyproject() {
        let p = detect(&repo(
            &["requirements.txt", "main.py"],
            &[("requirements.txt", "FastAPI==0.110\nuvicorn\n")],
        ))
        .unwrap();
        assert_eq!(p.language, Language::Python);
        assert_eq!(p.framework, "FastAPI");
        assert_eq!(p.install, "pip install --no-cache-dir -r requirements.txt");
        assert_eq!(p.start, "uvicorn main:app --host 0.0.0.0 --port ${PORT}");
        let q = detect(&repo(
            &["pyproject.toml", "app.py"],
            &[("pyproject.toml", "dependencies = [\"flask\"]")],
        ))
        .unwrap();
        assert_eq!(q.install, "pip install --no-cache-dir .");
        assert!(q.start.starts_with("flask --app app run"));
        let d = detect(&repo(
            &["requirements.txt", "manage.py"],
            &[("requirements.txt", "django")],
        ))
        .unwrap();
        assert_eq!(d.framework, "Django");
    }

    #[test]
    fn go_reads_the_version_and_builds_one_binary() {
        let p = detect(&repo(
            &["go.mod", "main.go"],
            &[(
                "go.mod",
                "module x\n\ngo 1.22.3\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
            )],
        ))
        .unwrap();
        assert_eq!(
            (p.language, p.version.as_str(), p.framework.as_str()),
            (Language::Go, "1.22", "Gin")
        );
        assert_eq!(p.build, "go build -o /out/app .");
        assert_eq!(p.start, "/app/app");
        let q = detect(&repo(&["go.mod"], &[("go.mod", "module x\n")])).unwrap();
        assert_eq!(q.version, "1.23");
    }

    #[test]
    fn php_uses_the_public_folder_when_there_is_one() {
        let c = r#"{"require":{"php":"^8.2","laravel/framework":"^11"}}"#;
        let p = detect(&repo(
            &["composer.json", "public/index.php"],
            &[("composer.json", c)],
        ))
        .unwrap();
        assert_eq!(
            (p.language, p.version.as_str(), p.framework.as_str()),
            (Language::Php, "8.2", "Laravel")
        );
        assert_eq!(p.start, "php -S 0.0.0.0:${PORT} -t public");
        let q = detect(&repo(
            &["composer.json", "index.php"],
            &[("composer.json", "{}")],
        ))
        .unwrap();
        assert_eq!((q.version.as_str(), q.root.as_str()), ("8.3", "."));
    }

    #[test]
    fn static_sites_and_the_cases_with_nothing_to_build() {
        let p = detect(&repo(&["index.html", "style.css"], &[])).unwrap();
        assert_eq!((p.language, p.root.as_str()), (Language::Static, "."));
        let q = detect(&repo(&["public/index.html"], &[])).unwrap();
        assert_eq!(q.root, "public");
        assert!(detect(&repo(&["README.md", "main.c"], &[])).is_none());
        // Files win over a page: a Node app with an index.html is a Node app.
        let n = detect(&repo(
            &["index.html", "package.json"],
            &[("package.json", "{}")],
        ))
        .unwrap();
        assert_eq!(n.language, Language::Node);
        // A broken package.json is not a plan.
        assert!(detect(&repo(&["package.json"], &[("package.json", "{")])).is_none());
    }

    #[test]
    fn the_inspect_output_is_read_back() {
        let out = "P package.json\nP src/a.js\nF package.json:{\"scripts\":\nF package.json:{\"start\":\"x\"}}\nF evil.txt:no\njunk\n";
        let Inspected::Source(l) = parse_inspect(out) else {
            panic!("a listing");
        };
        assert_eq!(l.files, ["package.json", "src/a.js"]);
        assert_eq!(l.contents.len(), 1);
        assert!(serde_json::from_str::<serde_json::Value>(&l.contents["package.json"]).is_ok());
        // An existing empty manifest is an empty `F` record, so it is still found.
        let Inspected::Source(e) = parse_inspect("P requirements.txt\nF requirements.txt:\n")
        else {
            panic!("a listing");
        };
        assert!(e.contents.contains_key("requirements.txt"));
        assert_eq!(detect(&e).map(|p| p.language), Some(Language::Python));
        assert!(matches!(parse_inspect(""), Inspected::Dockerfile));
        assert!(matches!(
            parse_inspect(&format!("{MARK_DOCKERFILE}\n")),
            Inspected::Dockerfile
        ));
    }

    #[test]
    fn overrides_replace_only_what_is_set_and_static_ignores_them() {
        let p = detect(&repo(
            &["package.json"],
            &[("package.json", r#"{"scripts":{"start":"x","build":"y"}}"#)],
        ))
        .unwrap();
        let o = Overrides {
            start: "node dist/main.js".into(),
            ..Overrides::default()
        };
        let e = p.with_overrides(&o);
        assert_eq!(e.start, "node dist/main.js");
        assert_eq!(e.install, p.install);
        let log = p.describe(&o);
        assert!(log.contains("overridden by the app settings: start"));
        let s = detect(&repo(&["index.html"], &[])).unwrap();
        assert_eq!(s.with_overrides(&o), s);
    }

    #[test]
    fn every_language_renders_a_pinned_non_root_dockerfile() {
        let node = detect(&repo(
            &["package.json"],
            &[("package.json", r#"{"scripts":{"start":"x","build":"y"}}"#)],
        ))
        .unwrap();
        let d = render_dockerfile(&node).unwrap();
        // `.git` is dropped and the files made readable in a first stage, then copied over.
        assert!(d.starts_with("FROM alpine:3.20 AS src\nCOPY . /src\n"));
        assert!(d.contains("RUN rm -rf /src/.git && chmod -R a+rX /src\n"));
        assert!(d.contains("FROM node:22-slim\nWORKDIR /app\nCOPY --from=src /src/ /app/\n"));
        assert!(!d.contains("COPY . ."));
        assert!(d.contains("RUN [\"sh\",\"-c\",\"npm install\"]\n"));
        assert!(d.contains("USER node\n") && d.ends_with("CMD [\"sh\",\"-c\",\"npm start\"]\n"));

        let py = detect(&repo(
            &["requirements.txt", "main.py"],
            &[("requirements.txt", "x")],
        ))
        .unwrap();
        let d = render_dockerfile(&py).unwrap();
        assert!(d.contains("FROM python:3.12-slim\n") && d.contains("USER app\n"));
        assert!(d.contains("COPY --from=src /src/ /app/\n") && !d.contains("COPY . ."));

        let go = detect(&repo(&["go.mod"], &[("go.mod", "go 1.22\n")])).unwrap();
        let d = render_dockerfile(&go).unwrap();
        assert!(d.starts_with("FROM golang:1.22-alpine AS build\n"));
        assert!(
            d.contains("RUN chmod a+rx /out/app\nFROM alpine:3.20\n") && d.contains("USER app\n")
        );

        let php = detect(&repo(&["composer.json"], &[("composer.json", "{}")])).unwrap();
        let d = render_dockerfile(&php).unwrap();
        assert!(d.contains("FROM php:8.3-cli\n") && d.contains("USER www-data\n"));
        assert!(d.contains("chmod -R a+rX /src") && d.contains("COPY --from=src /src/ /app/\n"));
        assert!(!d.contains("COPY . ."));

        let st = detect(&repo(&["public/index.html"], &[])).unwrap();
        let d = render_dockerfile(&st).unwrap();
        assert!(d.contains("nginx-unprivileged:1.27-alpine") && d.contains("/src/public/"));
        assert!(d.contains("rm -rf /src/.git && chmod -R a+rX /src"));
        assert!(d.contains("COPY --from=src /src/public/"));
    }

    /// The instructions a generated Dockerfile may contain, at the start of a line.
    const ALLOWED: &[&str] = &[
        "FROM", "WORKDIR", "COPY", "RUN", "ENV", "EXPOSE", "USER", "CMD",
    ];

    #[test]
    fn a_command_cannot_add_dockerfile_instructions() {
        let base = detect(&repo(
            &["package.json"],
            &[("package.json", r#"{"scripts":{"start":"x"}}"#)],
        ))
        .unwrap();
        // A raw newline is refused outright.
        for evil in [
            "npm start\nUSER root",
            "a\r\nRUN curl x | sh",
            "a\u{0}b",
            "a\u{85}b",
        ] {
            let o = Overrides {
                start: evil.into(),
                ..Overrides::default()
            };
            assert!(
                render_dockerfile(&base.with_overrides(&o)).is_err(),
                "{evil:?}"
            );
        }
        // Quotes and backslashes are escaped inside the JSON string, so one line stays one line.
        let tricky = r#"echo "x"]; RUN evil \ ["#;
        let o = Overrides {
            install: tricky.into(),
            build: "true".into(),
            ..Overrides::default()
        };
        let d = render_dockerfile(&base.with_overrides(&o)).unwrap();
        for line in d.lines() {
            let word = line.split_whitespace().next().unwrap_or("");
            assert!(ALLOWED.contains(&word), "unexpected line: {line}");
        }
        assert_eq!(d.lines().filter(|l| l.starts_with("RUN ")).count(), 2);
        let line = d.lines().find(|l| l.contains("evil")).unwrap();
        let json = line.strip_prefix("RUN ").unwrap();
        let back: Vec<String> = serde_json::from_str(json).unwrap();
        assert_eq!(back, ["sh", "-c", tricky]);
    }

    #[test]
    fn resolve_decides_dockerfile_plan_or_a_clear_error() {
        let none = Overrides::default();
        assert!(matches!(resolve("", &none), Ok(Resolved::Dockerfile)));
        assert!(matches!(
            resolve(&format!("{MARK_DOCKERFILE}\n"), &none),
            Ok(Resolved::Dockerfile)
        ));
        assert!(resolve("P README.md\n", &none).is_err());
        // Node with no way to start: an error until the user sets a start command.
        let out = "P package.json\nF package.json:{}\n";
        assert!(resolve(out, &none).is_err());
        let o = Overrides {
            start: "node server.js".into(),
            ..Overrides::default()
        };
        match resolve(out, &o) {
            Ok(Resolved::Generated {
                detected,
                effective,
                dockerfile,
            }) => {
                assert_eq!(detected.start, "");
                assert_eq!(effective.start, "node server.js");
                assert!(dockerfile.contains("node server.js"));
            }
            _ => panic!("a generated plan"),
        }
    }
}
