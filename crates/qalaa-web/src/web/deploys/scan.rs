//! Vulnerability scan before a deploy. Per app and off by default: after the image is pulled
//! on the target server a scanner image, pinned by digest, reads it there and the findings are
//! counted by severity. "Warn" records them and deploys; "block" refuses the deploy when a
//! finding reaches the threshold or when the scan cannot run. Only an Owner sets the rule or
//! deploys past a refusal, and both are audited. The scan itself is in `deploy_flow`.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::AppRecord;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::scan::store::{self as scan_store, StoredScan};
use qalaa_core::scan::{Mode, Policy, Severity, Status};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, app_done, esc, form, submit, time};
use crate::web::state::AppState;

/// Findings listed on the page. The rest are counted.
const SHOWN: usize = 50;

fn mode_label(l: Locale, m: Mode) -> String {
    t(
        l,
        match m {
            Mode::Off => "scan.mode.off",
            Mode::Warn => "scan.mode.warn",
            Mode::Block => "scan.mode.block",
        },
    )
}

fn options(current: &str, items: &[(&'static str, String)]) -> Markup {
    items
        .iter()
        .map(|(value, label)| {
            let sel = if *value == current { " selected" } else { "" };
            html!(
                "<option value=\"{value}\"{sel}>{}</option>",
                esc(label),
                value = value,
                sel = sel
            )
        })
        .collect()
}

fn counts_line(l: Locale, s: &StoredScan) -> Markup {
    let counts = Severity::ALL
        .iter()
        .map(|sev| html!("{} {}", esc(&t(l, sev.label_key())), s.report.count(*sev)))
        .collect::<Vec<_>>();
    Markup::join(&counts, ", ")
}

/// A short mark for a row of the deployment history.
pub fn badge(l: Locale, s: &StoredScan) -> Markup {
    let over = if s.overridden {
        html!(", {}", esc(&t(l, "scan.overridden")))
    } else {
        Markup::default()
    };
    html!(
        "<br><small>{}: {}{over}</small>",
        esc(&t(l, s.status.label_key())),
        counts_line(l, s),
        over = over
    )
}

fn findings_table(l: Locale, s: &StoredScan) -> Markup {
    if s.report.findings.is_empty() {
        return Markup::default();
    }
    let rows: Markup = s
        .report
        .findings
        .iter()
        .take(SHOWN)
        .map(|f| {
            html!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                esc(&f.id),
                esc(&t(l, f.severity.label_key())),
                esc(&f.package),
                esc(&f.installed),
                if f.fixed.is_empty() { html!("-") } else { esc(&f.fixed) },
            )
        })
        .collect::<Markup>();
    let more = if s.report.truncated || s.report.findings.len() > SHOWN {
        html!("<p>{}</p>", esc(&t(l, "scan.truncated")))
    } else {
        Markup::default()
    };
    html!(
        "<details><summary>{}</summary><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>{more}</details>",
        esc(&t(l, "scan.findings")),
        esc(&t(l, "scan.col.id")),
        esc(&t(l, "scan.col.severity")),
        esc(&t(l, "scan.col.package")),
        esc(&t(l, "scan.col.installed")),
        esc(&t(l, "scan.col.fixed")),
        rows = rows,
        more = more,
    )
}

fn latest(l: Locale, s: &StoredScan) -> Markup {
    let note = if s.status == Status::Unavailable {
        html!("<p>{}</p>", esc(&s.note))
    } else {
        Markup::default()
    };
    html!(
        "<h3>{}</h3><p>{}: {}</p><p>{}</p>{note}{}",
        esc(&t(l, "scan.latest")),
        time(&s.scanned),
        esc(&t(l, s.status.label_key())),
        counts_line(l, s),
        findings_table(l, s),
        note = note,
    )
}

/// The section of the app page. `can_set`: the viewer is an Owner, who sets the rule.
pub async fn section(
    st: &AppState,
    cx: &Ctx,
    app: &AppRecord,
    can_set: bool,
    scans: &[StoredScan],
) -> Markup {
    let l = cx.locale;
    let title = esc(&t(l, "scan.title"));
    let p = match scan_store::get_policy(&st.pool, app.id).await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("scan rule of app {} unavailable: {e}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                alert(l, "error.internal"),
                title = title
            );
        }
    };
    let intro = esc(&t(l, "scan.intro"));
    let no_scanner = if p.mode != Mode::Off && st.cfg.scanner_image.is_none() {
        html!("<p>{}</p>", esc(&t(l, "scan.no_scanner")))
    } else {
        Markup::default()
    };
    let last = scans.first().map(|s| latest(l, s)).unwrap_or_default();
    let rule = if can_set {
        let modes = options(
            p.mode.as_str(),
            &[
                ("off", mode_label(l, Mode::Off)),
                ("warn", mode_label(l, Mode::Warn)),
                ("block", mode_label(l, Mode::Block)),
            ],
        );
        let levels: Vec<(&str, String)> = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
        ]
        .iter()
        .map(|s| (s.as_str(), t(l, s.label_key())))
        .collect();
        let inner = html!(
            "<p><label>{}<br><select name=\"mode\">{modes}</select></label></p><p><label>{}<br><select name=\"threshold\">{}</select></label></p>{}",
            esc(&t(l, "scan.field.mode")),
            esc(&t(l, "scan.field.threshold")),
            options(p.threshold.as_str(), &levels),
            submit(l, "scan.save"),
            modes = modes,
        );
        form(&format!("/apps/{}/scan-policy", app.id), &cx.csrf, &inner)
    } else {
        html!(
            "<p>{}: {}</p>",
            esc(&mode_label(l, p.mode)),
            esc(&t(l, p.threshold.label_key()))
        )
    };
    html!(
        "<h2>{title}</h2><p>{intro}</p>{no_scanner}{rule}{last}",
        title = title,
        intro = intro,
        no_scanner = no_scanner,
        rule = rule,
        last = last
    )
}

#[derive(Deserialize)]
pub struct PolicyForm {
    mode: String,
    threshold: String,
}

fn validate(f: &PolicyForm) -> Result<Policy, &'static str> {
    Ok(Policy {
        mode: Mode::parse(&f.mode)?,
        threshold: Severity::parse_threshold(&f.threshold)?,
    })
}

pub async fn policy_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<PolicyForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageDeployPolicy, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let p = match validate(&f) {
        Ok(p) => p,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    match scan_store::set_policy(&st.pool, id, &p).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::APP_SCAN_POLICY_SET,
                &resource,
                Outcome::Success,
                serde_json::json!({ "mode": p.mode.as_str(), "threshold": p.threshold.as_str() }),
            )
            .await;
            app_done(id, "scan_policy_saved")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(
            cx.locale,
            format_args!("saving the scan rule of app {id} failed: {e}"),
        ),
    }
}

/// The checkbox of the deploy form that lets an Owner deploy past a refusal.
pub fn override_box(l: Locale) -> Markup {
    html!(
        "<p><label><input type=\"checkbox\" name=\"override_scan\" value=\"on\"> {}</label></p>",
        esc(&t(l, "scan.override"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use qalaa_core::scan::{Finding, Report};

    fn stored(status: Status, findings: Vec<Finding>, overridden: bool) -> StoredScan {
        let total = u32::try_from(findings.len()).unwrap_or(0);
        StoredScan {
            deployment: Uuid::nil(),
            mode: Mode::Block,
            threshold: Severity::High,
            status,
            overridden,
            report: Report::from_counts([total, 0, 0, 0, 0], findings, false),
            note: String::new(),
            scanned: "2026-01-01 00:00:00".into(),
        }
    }

    fn finding(id: &str) -> Finding {
        Finding {
            id: id.into(),
            severity: Severity::Critical,
            package: "<b>pkg</b>".into(),
            installed: "1".into(),
            fixed: String::new(),
        }
    }

    #[test]
    fn the_rule_form_is_checked_into_a_policy() {
        let ok = PolicyForm {
            mode: "block".into(),
            threshold: "high".into(),
        };
        assert_eq!(
            validate(&ok).ok(),
            Some(Policy {
                mode: Mode::Block,
                threshold: Severity::High
            })
        );
        for (m, th, key) in [
            ("x", "high", "scan.invalid.mode"),
            ("warn", "unknown", "scan.invalid.threshold"),
        ] {
            let f = PolicyForm {
                mode: m.into(),
                threshold: th.into(),
            };
            assert_eq!(validate(&f).err(), Some(key));
        }
    }

    #[test]
    fn scanner_text_is_escaped_in_the_findings_list() {
        let s = stored(Status::Blocked, vec![finding("CVE-1")], false);
        let h = findings_table(Locale::En, &s);
        assert!(h.contains("&lt;b&gt;pkg&lt;/b&gt;") && !h.contains("<b>pkg"));
        assert!(h.contains("CVE-1"));
        assert_eq!(
            findings_table(Locale::En, &stored(Status::Clean, vec![], false)),
            Markup::trusted("")
        );
    }

    #[test]
    fn the_badge_names_the_status_the_counts_and_an_override() {
        let s = stored(Status::Blocked, vec![finding("CVE-1")], true);
        let h = badge(Locale::En, &s);
        assert!(h.contains("Critical 1") && h.contains("High 0"), "{h}");
        assert!(h.contains(&*esc(&t(Locale::En, "scan.overridden"))));
    }

    #[test]
    fn every_scan_label_exists_in_both_catalogs() {
        use qalaa_core::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (
            parse(AR_JSON).unwrap_or_default(),
            parse(EN_JSON).unwrap_or_default(),
        );
        let mut keys: Vec<&str> = Severity::ALL.iter().map(|s| s.label_key()).collect();
        keys.extend(
            [
                Status::Clean,
                Status::Findings,
                Status::Blocked,
                Status::Unavailable,
            ]
            .iter()
            .map(|s| s.label_key()),
        );
        for k in keys {
            assert!(ar.contains_key(k) && en.contains_key(k), "{k}");
        }
    }
}
