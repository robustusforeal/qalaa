//! HTML of the page: values in, markup out.

use super::*;

pub(super) fn pct(l: Option<&Latest>) -> String {
    match l.filter(|l| l.age_secs <= FRESH_SECS) {
        Some(l) => format!("{:.0}%", l.value),
        None => "-".to_owned(),
    }
}

pub(super) fn num(l: Option<&Latest>, digits: usize) -> String {
    match l.filter(|l| l.age_secs <= FRESH_SECS) {
        Some(l) => format!("{:.digits$}", l.value),
        None => "-".to_owned(),
    }
}

pub(super) fn links(l: Locale) -> String {
    format!(
        "<p><a href=\"/monitoring\">{}</a> <a href=\"/monitoring/rules\">{}</a> <a href=\"/monitoring/history\">{}</a> <a href=\"/monitoring/usage\">{}</a> <a href=\"/status\">{}</a></p>",
        esc(&t(l, "monitoring.title")),
        esc(&t(l, "monitoring.rules")),
        esc(&t(l, "monitoring.history")),
        esc(&t(l, "usage.ranking")),
        esc(&t(l, "status.title")),
    )
}

pub(super) fn row(cells: &[String]) -> String {
    let inner: String = cells.iter().map(|c| format!("<td>{c}</td>")).collect();
    format!("<tr>{inner}</tr>")
}

pub(super) fn head(l: Locale, keys: &[&str]) -> String {
    let inner: String = keys
        .iter()
        .map(|k| format!("<th scope=\"col\">{}</th>", esc(&t(l, k))))
        .collect();
    format!("<tr>{inner}</tr>")
}

pub(super) fn server_status(l: Locale, m: &LatestMap, target: &str) -> String {
    let key = match at(m, target, "server_up").filter(|u| u.age_secs <= FRESH_SECS) {
        Some(u) if u.value >= 1.0 => "monitoring.status.up",
        Some(_) => "monitoring.status.down",
        None => "monitoring.status.nodata",
    };
    esc(&t(l, key))
}

#[expect(clippy::too_many_lines, reason = "one page, built top to bottom")]
pub(super) fn server_section(
    l: Locale,
    s: &ServerRecord,
    apps: &[AppRecord],
    m: &LatestMap,
    series: &HashMap<(String, String), Vec<f64>>,
) -> String {
    let target = format!("server:{}", s.id);
    let spark = |metric: &str| {
        let v = series
            .get(&(target.clone(), metric.to_owned()))
            .map_or(&[][..], Vec::as_slice);
        sparkline(l, v, 100.0, &t(l, &format!("metric.{metric}")))
    };
    let mut out = format!(
        "<section><h2>{} <small>({})</small></h2><table>{}",
        esc(&s.name),
        server_status(l, m, &target),
        head(
            l,
            &[
                "monitoring.col.metric",
                "monitoring.col.now",
                "monitoring.col.trend"
            ]
        ),
    );
    out.push_str(&row(&[
        esc(&t(l, "metric.cpu_pct")),
        pct(at(m, &target, "cpu_pct")),
        spark("cpu_pct"),
    ]));
    out.push_str(&row(&[
        esc(&t(l, "metric.mem_pct")),
        pct(at(m, &target, "mem_pct")),
        spark("mem_pct"),
    ]));
    out.push_str(&row(&[
        esc(&t(l, "metric.load1")),
        num(at(m, &target, "load1"), 2),
        String::new(),
    ]));
    if at(m, &target, "load_per_core").is_some() {
        out.push_str(&row(&[
            esc(&t(l, "metric.load_per_core")),
            num(at(m, &target, "load_per_core"), 2),
            String::new(),
        ]));
    }
    for mount in names_after(m, &format!("{target}/disk:")) {
        let tg = format!("{target}/disk:{mount}");
        out.push_str(&row(&[
            format!(
                "{} <code>{}</code>",
                esc(&t(l, "metric.disk_pct")),
                esc(&mount)
            ),
            pct(at(m, &tg, "disk_pct")),
            String::new(),
        ]));
        // Shown only for a mount that reports inode counts.
        if at(m, &tg, "inode_pct").is_some() {
            out.push_str(&row(&[
                format!(
                    "{} <code>{}</code>",
                    esc(&t(l, "metric.inode_pct")),
                    esc(&mount)
                ),
                pct(at(m, &tg, "inode_pct")),
                String::new(),
            ]));
        }
    }
    for host in names_after(m, &format!("{target}/tls:")) {
        let tg = format!("{target}/tls:{host}");
        out.push_str(&row(&[
            format!(
                "{} <code>{}</code>",
                esc(&t(l, "metric.tls_days_left")),
                esc(&host)
            ),
            num(at(m, &tg, "tls_days_left"), 0),
            String::new(),
        ]));
    }
    out.push_str("</table>");

    let prefix = format!("container:{}/", s.id);
    let containers = names_in_latest_round(m, &prefix);
    if !containers.is_empty() {
        out.push_str(&format!(
            "<h3>{}</h3><table>{}",
            esc(&t(l, "monitoring.containers")),
            head(
                l,
                &[
                    "monitoring.col.name",
                    "monitoring.col.state",
                    "metric.container_cpu_pct",
                    "metric.container_mem_pct",
                    "monitoring.col.restarts",
                ]
            )
        ));
        for name in containers {
            let tg = format!("{prefix}{name}");
            let state = match at(m, &tg, "container_running").filter(|r| r.age_secs <= FRESH_SECS) {
                Some(r) if r.value >= 1.0 => t(l, "monitoring.state.running"),
                Some(_) => t(l, "monitoring.state.stopped"),
                None => "-".to_owned(),
            };
            out.push_str(&row(&[
                format!("<code>{}</code>", esc(&name)),
                esc(&state),
                pct(at(m, &tg, "container_cpu_pct")),
                pct(at(m, &tg, "container_mem_pct")),
                num(at(m, &tg, "container_restart_count"), 0),
            ]));
        }
        out.push_str("</table>");
    }

    let mine: Vec<&AppRecord> = apps.iter().filter(|a| a.server_id == s.id).collect();
    if !mine.is_empty() {
        out.push_str(&format!(
            "<h3>{}</h3><table>{}",
            esc(&t(l, "monitoring.apps")),
            head(l, &["monitoring.col.name", "monitoring.col.health"])
        ));
        for a in mine {
            let health = match at(m, &format!("app:{}", a.id), "app_health_ok")
                .filter(|h| h.age_secs <= FRESH_SECS)
            {
                Some(h) if h.value >= 1.0 => t(l, "monitoring.health.ok"),
                Some(_) => t(l, "monitoring.health.failing"),
                None => "-".to_owned(),
            };
            out.push_str(&row(&[
                format!("<a href=\"/apps/{}\">{}</a>", a.id, esc(&a.name)),
                esc(&health),
            ]));
        }
        out.push_str("</table>");
    }
    out.push_str("</section>");
    out
}

/// The mutes in force, the apps in maintenance, and for those who may, the form to mute.
pub(super) fn mutes_section(
    cx: &Ctx,
    mutes: &[Mute],
    maintenance: &[Uuid],
    servers: &[ServerRecord],
    apps: &[AppRecord],
) -> String {
    let l = cx.locale;
    let manage = cx
        .session
        .as_ref()
        .is_some_and(|a| policy::allowed(a.info.role, Action::ManageMonitoring));
    let server_name = |id: Uuid| {
        let name = servers.iter().find(|s| s.id == id).map(|s| s.name.as_str());
        format!(
            "{}: {}",
            t(l, "monitoring.scope.server"),
            name.unwrap_or("-")
        )
    };
    let app_name = |id: Uuid| {
        let name = apps.iter().find(|a| a.id == id).map(|a| a.name.as_str());
        format!("{}: {}", t(l, "monitoring.scope.app"), name.unwrap_or("-"))
    };
    let mut out = format!(
        "<h2>{}</h2><p>{}</p>",
        esc(&t(l, "monitoring.mute.title")),
        esc(&t(l, "monitoring.mute.intro"))
    );
    for m in mutes {
        let name = match (m.server_id, m.app_id) {
            (Some(s), _) => server_name(s),
            (_, a) => app_name(a.unwrap_or_default()),
        };
        out.push_str(&format!(
            "<p role=\"status\">{} - {} <span dir=\"ltr\">{}</span></p>",
            esc(&name),
            esc(&t(l, "monitoring.mute.until")),
            esc(&utc_text(m.until)),
        ));
        if manage {
            out.push_str(&form(
                &format!("/monitoring/mutes/{}/delete", m.id),
                &cx.csrf,
                &submit(l, "monitoring.mute.end"),
            ));
        }
    }
    for a in apps.iter().filter(|a| maintenance.contains(&a.id)) {
        out.push_str(&format!(
            "<p role=\"status\">{} - {}</p>",
            esc(&app_name(a.id)),
            esc(&t(l, "monitoring.mute.maintenance"))
        ));
    }
    if !manage || (servers.is_empty() && apps.is_empty()) {
        return out;
    }
    let targets: Vec<(String, String)> = servers
        .iter()
        .map(|s| (format!("server:{}", s.id), server_name(s.id)))
        .chain(
            apps.iter()
                .map(|a| (format!("app:{}", a.id), app_name(a.id))),
        )
        .collect();
    let lengths: Vec<(String, String)> = mutes::MINUTES
        .iter()
        .map(|m| (m.to_string(), t(l, &format!("monitoring.mute.minutes.{m}"))))
        .collect();
    let inner = format!(
        "{}{}{}",
        labelled(l, "monitoring.form.scope", &select("target", &targets, "")),
        labelled(
            l,
            "monitoring.mute.length",
            &select("minutes", &lengths, "60")
        ),
        submit(l, "monitoring.mute.add"),
    );
    out.push_str(&form("/monitoring/mutes", &cx.csrf, &inner));
    out
}

pub(super) fn select(name: &str, options: &[(String, String)], chosen: &str) -> String {
    let opts: String = options
        .iter()
        .map(|(v, label)| {
            format!(
                "<option value=\"{}\"{}>{}</option>",
                esc(v),
                if v == chosen { " selected" } else { "" },
                esc(label)
            )
        })
        .collect();
    format!("<select name=\"{}\">{opts}</select>", esc(name))
}

pub(super) fn labelled(l: Locale, key: &str, control: &str) -> String {
    format!("<p><label>{}<br>{control}</label></p>", esc(&t(l, key)))
}

/// Like `labelled`, for a control named `name` that owns the error key `own`. When the form
/// failed with that key the control is marked invalid and a message follows it. `control` is
/// one of our own elements, so its first `>` closes the opening tag.
pub(super) fn labelled_err(
    l: Locale,
    key: &str,
    name: &str,
    control: &str,
    own: &str,
    error: Option<&str>,
) -> String {
    if error != Some(own) {
        return labelled(l, key, control);
    }
    let marked = control.replacen('>', &format!("{}>", err_attrs(name)), 1);
    format!(
        "<p><label>{}<br>{marked}</label>{}</p>",
        esc(&t(l, key)),
        err_msg(l, name, own)
    )
}

pub(super) fn number_input(name: &str, value: &str, step: &str) -> String {
    format!(
        "<input type=\"number\" name=\"{}\" value=\"{}\" step=\"{step}\" required>",
        esc(name),
        esc(value)
    )
}

pub(super) fn scope_label(
    l: Locale,
    r: &Rule,
    servers: &[ServerRecord],
    apps: &[AppRecord],
) -> String {
    if let Some(id) = r.server_id {
        let name = servers
            .iter()
            .find(|s| s.id == id)
            .map_or_else(|| id.to_string(), |s| s.name.clone());
        return format!("{}: {name}", t(l, "monitoring.scope.server"));
    }
    if let Some(id) = r.app_id {
        let name = apps
            .iter()
            .find(|a| a.id == id)
            .map_or_else(|| id.to_string(), |a| a.name.clone());
        return format!("{}: {name}", t(l, "monitoring.scope.app"));
    }
    t(l, "monitoring.scope.all")
}

pub(super) fn minutes_text(secs: i64) -> String {
    format!("{}", secs / 60)
}

pub(super) fn rule_form_html(
    cx: &Ctx,
    servers: &[ServerRecord],
    apps: &[AppRecord],
    error: Option<&str>,
) -> String {
    let l = cx.locale;
    let metrics: Vec<(String, String)> = RULE_METRICS
        .iter()
        .map(|m| ((*m).to_owned(), t(l, &format!("metric.{m}"))))
        .collect();
    let ops = vec![
        ("gt".to_owned(), t(l, "monitoring.op.gt")),
        ("lt".to_owned(), t(l, "monitoring.op.lt")),
    ];
    let sev = vec![
        ("warning".to_owned(), t(l, "severity.warning")),
        ("critical".to_owned(), t(l, "severity.critical")),
    ];
    let mut scopes = vec![("all".to_owned(), t(l, "monitoring.scope.all"))];
    scopes.extend(servers.iter().map(|s| {
        (
            format!("server:{}", s.id),
            format!("{}: {}", t(l, "monitoring.scope.server"), s.name),
        )
    }));
    scopes.extend(apps.iter().map(|a| {
        (
            format!("app:{}", a.id),
            format!("{}: {}", t(l, "monitoring.scope.app"), a.name),
        )
    }));
    let inner = format!(
        "{}{}{}{}{}{}{}{}{}",
        error.map(|k| alert(l, k)).unwrap_or_default(),
        labelled_err(
            l,
            "monitoring.form.metric",
            "metric",
            &select("metric", &metrics, "cpu_pct"),
            "monitoring.invalid.metric",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.op",
            "op",
            &select("op", &ops, "gt"),
            "monitoring.invalid.op",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.threshold",
            "threshold",
            &number_input("threshold", "90", "any"),
            "monitoring.invalid.threshold",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.for",
            "for_minutes",
            &number_input("for_minutes", "5", "1"),
            "monitoring.invalid.duration",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.severity",
            "severity",
            &select("severity", &sev, "warning"),
            "monitoring.invalid.severity",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.cooldown",
            "cooldown_minutes",
            &number_input("cooldown_minutes", "30", "1"),
            "monitoring.invalid.cooldown",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.scope",
            "scope",
            &select("scope", &scopes, "all"),
            "monitoring.invalid.scope",
            error
        ),
        submit(l, "monitoring.form.add"),
    );
    format!(
        "<h2>{}</h2>{}",
        esc(&t(l, "monitoring.form.title")),
        form("/monitoring/rules", &cx.csrf, &inner)
    )
}

/// The stored words, for example `email:ok slack:failed`, as catalog text; a word this panel
/// does not know is shown as is.
pub(super) fn delivery_text(l: Locale, delivery: &str) -> String {
    let word = |p: &str| {
        let Some((channel, result @ ("ok" | "failed"))) = p.split_once(':') else {
            return p.to_owned();
        };
        let name = match channel {
            "email" | "webhook" | "channels" => t(l, &format!("delivery.via.{channel}")),
            "slack" | "discord" | "telegram" | "ntfy" => t(l, &format!("channel.kind.{channel}")),
            _ => return p.to_owned(),
        };
        format!("{name}: {}", t(l, &format!("delivery.result.{result}")))
    };
    if delivery.is_empty() {
        return "-".to_owned();
    }
    if delivery == mutes::MUTED {
        return t(l, "delivery.muted");
    }
    let words: Vec<String> = delivery.split(' ').map(word).collect();
    words.join(&t(l, "delivery.separator"))
}

/// `2026-12-09 14:03 UTC` from unix seconds, without a date library.
pub fn utc_text(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}
