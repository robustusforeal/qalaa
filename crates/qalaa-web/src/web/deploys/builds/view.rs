//! HTML of the page: values in, markup out.

use super::*;
use crate::html;
use crate::web::markup::Markup;

pub(super) fn status_label(l: qalaa_core::i18n::Locale, s: &str) -> Markup {
    esc(&t(l, &format!("builds.status.{s}")))
}

/// `next` is the form below the table that starts the first build, as an anchor and the
/// key of its link text. It is `None` for a reader who has no such form.
pub(super) fn builds_table(
    cx: &Ctx,
    rows: &[BuildRow],
    can_manage: bool,
    next: Option<(&str, &str)>,
) -> Markup {
    let l = cx.locale;
    if rows.is_empty() {
        let (href, action) = next.unwrap_or(("", ""));
        return empty_section(
            l,
            next.is_some(),
            "builds.empty_title",
            "builds.none",
            href,
            action,
        );
    }
    let body: Markup = rows
        .iter()
        .map(|b| {
            let result = match &b.error_code {
                Some(code) => esc(&t(l, &format!("builds.code.{code}"))),
                None => html!("-"),
            };
            let logs = match (&b.logs, can_manage) {
                (Some(text), true) => html!(
                    "<details><summary>{}</summary><pre class=\"mono\" dir=\"ltr\">{}</pre></details>",
                    esc(&t(l, "builds.logs")),
                    esc(text)
                ),
                _ => Markup::default(),
            };
            let mig = b.migration_result.as_deref().map_or_else(
                || html!("-"),
                |m| esc(&t(l, &format!("builds.migration.{m}"))),
            );
            let dep = b.deploy_result.as_deref().map_or_else(
                || html!("-"),
                |d| esc(&t(l, &format!("builds.deploy.{d}"))),
            );
            let digest = b
                .image_digest
                .as_deref()
                .map_or_else(|| html!("-"), |d| esc(crate::web::apps::app_pages::short(d)));
            let cancel = if can_manage && b.status == BuildStatus::Queued {
                let action = format!("/apps/{}/builds/{}/cancel", b.app_id, b.id);
                form(&action, &cx.csrf, &submit_quiet(l, "builds.cancel"))
            } else {
                Markup::default()
            };
            html!(
                "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td class=\"mono\">{}</td><td>{result}{logs}{cancel}</td></tr>",
                time(&b.created_at),
                esc(b.commit_sha.get(..12).unwrap_or(&b.commit_sha)),
                // Cancelled and skipped builds are stored as failed with their own reason.
                status_label(
                    l,
                    match b.error_code.as_deref() {
                        Some(c @ (builds::CANCELLED | builds::SUPERSEDED)) => c,
                        _ => b.status.as_str(),
                    }
                ),
                mig,
                dep,
                digest, result = result, logs = logs, cancel = cancel,
            )
        })
        .collect::<Markup>();
    html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{body}</tbody></table>",
        esc(&t(l, "apps.col.time")),
        esc(&t(l, "builds.col.commit")),
        esc(&t(l, "apps.col.status")),
        esc(&t(l, "builds.col.migration")),
        esc(&t(l, "builds.col.deploy")),
        esc(&t(l, "apps.col.digest")),
        esc(&t(l, "apps.col.result")),
        body = body,
    )
}

/// The fields that say what to build inside the repository.
fn source_fields(l: qalaa_core::i18n::Locale, cfg: Option<&BuildConfig>, v: &Shown) -> Markup {
    // The detected command is shown as the hint of its field, so an empty field reads as
    // "this one".
    let detected = cfg.and_then(source_plan_of);
    let hint = |pick: fn(&SourcePlan) -> String| {
        detected
            .as_ref()
            .map(|p| html!(" placeholder=\"{}\"", esc(&pick(p))))
            .unwrap_or_default()
    };
    let plan_fields = html!(
        "{}{}{}",
        field(
            l,
            "builds.field.plan_install",
            "plan_install",
            "text",
            &v.plan_install,
            html!(
                "maxlength=\"500\" dir=\"ltr\"{}",
                hint(|p| p.install.clone())
            )
        ),
        field(
            l,
            "builds.field.plan_build",
            "plan_build",
            "text",
            &v.plan_build,
            html!("maxlength=\"500\" dir=\"ltr\"{}", hint(|p| p.build.clone()))
        ),
        field(
            l,
            "builds.field.plan_start",
            "plan_start",
            "text",
            &v.plan_start,
            html!("maxlength=\"500\" dir=\"ltr\"{}", hint(|p| p.start.clone()))
        ),
    );
    html!(
        "{}{}<p><label><input type=\"checkbox\" name=\"submodules\" value=\"1\"{}> {}</label></p>{plan_fields}",
        field(
            l,
            "builds.field.context_dir",
            "context_dir",
            "text",
            &v.context_dir,
            "maxlength=\"200\" dir=\"ltr\""
        ),
        field(
            l,
            "builds.field.dockerfile",
            "dockerfile",
            "text",
            &v.dockerfile,
            "maxlength=\"200\" dir=\"ltr\""
        ),
        if v.submodules { " checked" } else { "" },
        esc(&t(l, "builds.field.submodules")),
        plan_fields = plan_fields,
    )
}

#[expect(clippy::too_many_lines, reason = "one page, built top to bottom")]
pub(super) fn settings_form(
    cx: &Ctx,
    app: &AppRecord,
    cfg: Option<&BuildConfig>,
    builders: &[ServerRecord],
    v: &Shown,
) -> Markup {
    let l = cx.locale;
    let options: Markup = builders
        .iter()
        .map(|s| {
            let sel = if s.id.to_string() == v.builder {
                " selected"
            } else {
                ""
            };
            html!(
                "<option value=\"{}\"{sel}>{}</option>",
                s.id,
                esc(&s.name),
                sel = sel
            )
        })
        .collect::<Markup>();
    let select = html!(
        "<p><label>{}<br><select name=\"builder\" required>{options}</select></label></p>",
        esc(&t(l, "builds.field.builder")),
        options = options
    );
    let set = |has: bool| {
        esc(&t(
            l,
            if has {
                "builds.secret_set"
            } else {
                "builds.secret_unset"
            },
        ))
    };
    let hint_secret = html!(
        "<p>{}: {}</p>",
        esc(&t(l, "builds.field.hook_secret")),
        set(cfg.is_some())
    );
    let hint_key = html!(
        "<p>{}: {}</p>",
        esc(&t(l, "builds.field.deploy_key")),
        set(cfg.is_some_and(|c| c.deploy_key_enc.is_some()))
    );
    let extra = source_fields(l, cfg, v);
    let inner = html!(
        "{}{}{}{hint_secret}{}{hint_key}{}<p><label><input type=\"checkbox\" name=\"clear_key\" value=\"1\"> {}</label></p>{}{}{}{}<p><label><input type=\"checkbox\" name=\"auto_deploy\" value=\"1\"{}> {}</label></p>{extra}{}",
        field(
            l,
            "builds.field.repo",
            "repo",
            "text",
            &v.repo,
            "required maxlength=\"300\" dir=\"ltr\""
        ),
        field(
            l,
            "builds.field.branch",
            "branch",
            "text",
            &v.branch,
            "required maxlength=\"200\" dir=\"ltr\""
        ),
        select,
        field(
            l,
            "builds.field.hook_secret_new",
            "hook_secret",
            "password",
            "",
            "maxlength=\"256\" dir=\"ltr\" autocomplete=\"new-password\""
        ),
        textarea(
            l,
            "builds.field.deploy_key_new",
            "deploy_key",
            "",
            "dir=\"ltr\" spellcheck=\"false\" autocomplete=\"off\""
        ),
        esc(&t(l, "builds.field.clear_key")),
        textarea(
            l,
            "builds.field.checks",
            "checks",
            &v.checks,
            "dir=\"ltr\" spellcheck=\"false\""
        ),
        field(
            l,
            "builds.field.timeout",
            "timeout",
            "number",
            &v.timeout,
            "required min=\"10\" max=\"3600\""
        ),
        field(
            l,
            "builds.field.migration",
            "migration",
            "text",
            &v.migration,
            "maxlength=\"500\" dir=\"ltr\""
        ),
        field(
            l,
            "builds.field.db_image",
            "db_image",
            "text",
            &v.db_image,
            "maxlength=\"200\" dir=\"ltr\""
        ),
        if v.auto_deploy { " checked" } else { "" },
        esc(&t(l, "builds.field.auto_deploy")),
        submit(l, "builds.save"),
        hint_secret = hint_secret,
        hint_key = hint_key,
        extra = extra,
    );
    anchored(
        "build-settings",
        &form_l(
            l,
            &format!("/apps/{}/builds/settings", app.id),
            &cx.csrf,
            &inner,
        ),
    )
}

/// What the build plan of the app is: the detected one next to what the next build uses,
/// and the button that looks at the branch now, before any build.
pub(super) fn plan_section(
    cx: &Ctx,
    app: &AppRecord,
    cfg: &BuildConfig,
    can_manage: bool,
) -> Markup {
    let l = cx.locale;
    let mut out = html!(
        "<h2>{}</h2><p>{}</p>",
        esc(&t(l, "builds.plan.title")),
        esc(&t(l, "builds.plan.intro"))
    );
    let none = esc(&t(l, "builds.plan.no_command"));
    let cmd = |c: &str| {
        if c.is_empty() {
            none.clone()
        } else {
            html!("<span class=\"mono\" dir=\"ltr\">{}</span>", esc(c))
        }
    };
    match (&cfg.detected_plan, source_plan_of(cfg)) {
        (_, Some(p)) => {
            let used = p.with_overrides(&overrides_of(cfg));
            let language = if p.framework.is_empty() {
                p.language.label().to_owned()
            } else {
                format!("{} ({})", p.language.label(), p.framework)
            };
            let row = |label: &str, a: Markup, b: Markup| {
                html!(
                    "<tr><th scope=\"row\">{}</th><td>{a}</td><td>{b}</td></tr>",
                    esc(&t(l, label)),
                    a = a,
                    b = b
                )
            };
            out.push(html!(
                "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{}{}{}{}{}{}</tbody></table>",
                esc(&t(l, "builds.plan.item")),
                esc(&t(l, "builds.plan.detected")),
                esc(&t(l, "builds.plan.used")),
                row("builds.plan.language", esc(&language), esc(&language)),
                row("builds.plan.version", esc(&p.version), esc(&used.version)),
                row("builds.plan.install", cmd(&p.install), cmd(&used.install)),
                row("builds.plan.build", cmd(&p.build), cmd(&used.build)),
                row("builds.plan.start", cmd(&p.start), cmd(&used.start)),
                row(
                    "builds.plan.port",
                    html!("{}", p.port),
                    html!("{}", used.port)
                ),
            ));
            if used.language != Language::Static && used.start.is_empty() {
                out.push(html!(
                    "<p class=\"sub\">{}</p>",
                    esc(&t(l, "builds.plan.need_start"))
                ));
            }
        }
        (Some(v), None) if v["dockerfile"].as_bool() == Some(true) => {
            out.push(html!("<p>{}</p>", esc(&t(l, "builds.plan.dockerfile"))));
        }
        _ => out.push(html!("<p>{}</p>", esc(&t(l, "builds.plan.none")))),
    }
    if cfg.detected_plan.is_some()
        && let Some(source) = cfg.plan_source.as_deref()
    {
        let key = if source == "build" {
            "builds.plan.from_build"
        } else {
            "builds.plan.from_preview"
        };
        let commit = cfg.plan_commit.as_deref().unwrap_or("-");
        let short = commit.get(..12).unwrap_or(commit);
        out.push(html!(
            "<p class=\"sub\">{}</p>",
            Markup::trusted(esc(&t(l, key)).replace(
                "{commit}",
                &html!("<span class=\"mono\" dir=\"ltr\">{}</span>", esc(short))
            ))
        ));
    }
    if can_manage {
        out.push(form_l(
            l,
            &format!("/apps/{}/builds/detect", app.id),
            &cx.csrf,
            &submit_quiet(l, "builds.plan.detect"),
        ));
    }
    out
}

pub(super) fn run_form(cx: &Ctx, app: &AppRecord, last: Option<&BuildRow>) -> Markup {
    let l = cx.locale;
    // A fresh key per page view: a double click replays it and queues one build only.
    let key = new_token().unwrap_or_default();
    let inner = html!(
        "{}{}{}",
        field(
            l,
            "builds.field.commit",
            "commit",
            "text",
            last.map_or("", |b| b.commit_sha.as_str()),
            "required maxlength=\"64\" dir=\"ltr\""
        ),
        hidden("key", &key),
        submit(l, "builds.run"),
    );
    anchored(
        "build-run",
        &form_l(l, &format!("/apps/{}/builds/run", app.id), &cx.csrf, &inner),
    )
}
