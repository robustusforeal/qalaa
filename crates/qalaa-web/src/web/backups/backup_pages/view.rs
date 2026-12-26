//! HTML of the page: values in, markup out.

use super::*;
use crate::html;
use crate::web::markup::Markup;

/// `2026-12-09 03:30` in UTC.
pub(in crate::web) fn when(secs: i64) -> String {
    let iso = iso_date(secs);
    format!("{} {}", &iso[..10], &iso[11..16])
}

pub(in crate::web) fn when_opt(secs: Option<i64>) -> String {
    secs.map_or_else(|| "-".to_owned(), when)
}

pub(in crate::web) fn human_size(bytes: i64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

pub(super) fn select(name: &str, options: &[(String, String)], selected: &str) -> Markup {
    let opts: Markup = options
        .iter()
        .map(|(v, label)| {
            html!(
                "<option value=\"{}\"{}>{}</option>",
                esc(v),
                if v == selected { " selected" } else { "" },
                esc(label)
            )
        })
        .collect::<Markup>();
    html!(
        "<select name=\"{}\">{opts}</select>",
        esc(name),
        opts = opts
    )
}

pub(super) fn labelled(l: Locale, key: &str, control: &Markup) -> Markup {
    html!(
        "<p><label>{}<br>{control}</label></p>",
        esc(&t(l, key)),
        control = control
    )
}

pub(super) fn schedule_text(l: Locale, tg: &Target) -> String {
    match tg.schedule.frequency {
        Frequency::Daily => format!(
            "{} {:02}:{:02} UTC",
            t(l, "backups.freq.daily"),
            tg.schedule.hour,
            tg.schedule.minute
        ),
        Frequency::Hourly => format!(
            "{} :{:02} UTC",
            t(l, "backups.freq.hourly"),
            tg.schedule.minute
        ),
    }
}

pub(super) fn status_text(l: Locale, key_prefix: &str, status: &str, code: Option<&str>) -> String {
    let base = t(l, &format!("{key_prefix}.{status}"));
    match code {
        Some(c) => format!("{base} ({})", t(l, &format!("backups.code.{c}"))),
        None => base,
    }
}

/// The kind, and for a volume whether the app is paused while it is copied or the copy
/// may be inconsistent.
pub(super) fn kind_text(l: Locale, tg: &Target) -> String {
    let kind = t(l, &format!("backups.kind.{}", tg.kind.as_str()));
    match (tg.kind, tg.pause_app) {
        (Kind::Volume, true) => format!("{kind} ({})", t(l, "backups.volume.paused")),
        (Kind::Volume, false) => format!("{kind} ({})", t(l, "backups.volume.live")),
        _ => kind,
    }
}

/// `to_targets` says the page has targets the empty state can point at.
pub(super) fn backups_table(
    v: &View<'_>,
    rows: &[BackupRow],
    postgres: &[Uuid],
    to_targets: bool,
) -> Markup {
    let l = v.cx.locale;
    if rows.is_empty() {
        return empty_section(
            l,
            to_targets,
            "backups.list.empty_title",
            "backups.list.empty",
            "#backup-targets",
            "backups.list.empty_action",
        );
    }
    let body: Markup = rows
        .iter()
        .map(|b| {
            let dl = if v.can_download && b.status == "succeeded" {
                html!(
                    "<a href=\"/backups/files/{}/download\">{}</a>",
                    b.id,
                    esc(&t(l, "backups.download"))
                )
            } else {
                Markup::default()
            };
            let restore = if v.can_restore && b.status == "succeeded" && postgres.contains(&b.target_id)
            {
                html!(
                    " <a href=\"/backups/files/{}/restore\">{}</a>",
                    b.id,
                    esc(&t(l, "backups.restore"))
                )
            } else {
                Markup::default()
            };
            html!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{dl}{restore}</td></tr>",
                time(&when(b.created_at)),
                esc(&format!("{} / {}", b.app_name, b.target_name)),
                esc(&status_text(l, "backups.status", &b.status, b.error_code.as_deref())),
                esc(&t(l, &format!("backups.trigger.{}", b.trigger))),
                esc(&b.size_bytes.map_or_else(|| "-".to_owned(), human_size)),
                esc(&b.sha256.as_deref().map_or_else(|| "-".to_owned(), |s| s[..16].to_owned())), dl = dl, restore = restore,
            )
        })
        .collect::<Markup>();
    html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{body}</tbody></table>",
        esc(&t(l, "backups.col.time")),
        esc(&t(l, "backups.col.target")),
        esc(&t(l, "backups.col.status")),
        esc(&t(l, "backups.col.trigger")),
        esc(&t(l, "backups.col.size")),
        esc(&t(l, "backups.col.sha256")),
        body = body,
    )
}

/// Backups of apps and databases that were deleted with their records kept.
pub(super) fn kept_table(l: Locale, rows: &[KeptBackup]) -> Markup {
    if rows.is_empty() {
        return Markup::default();
    }
    let body: Markup = rows
        .iter()
        .map(|b| {
            html!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><a href=\"/backups/files/{}/download\">{}</a></td></tr>",
                time(&when(b.created_at)),
                esc(&format!("{} / {}", b.app_name, b.target_name)),
                esc(&human_size(b.size_bytes)),
                b.id,
                esc(&t(l, "backups.download"))
            )
        })
        .collect::<Markup>();
    html!(
        "<h2>{}</h2><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{body}</tbody></table>",
        esc(&t(l, "backups.kept")),
        esc(&t(l, "backups.col.time")),
        esc(&t(l, "backups.col.target")),
        esc(&t(l, "backups.col.size")),
        body = body,
    )
}

pub(super) fn drills_table(l: Locale, rows: &[DrillRow], to_targets: bool) -> Markup {
    if rows.is_empty() {
        return empty_section(
            l,
            to_targets,
            "backups.drills.empty_title",
            "backups.drills.empty",
            "#backup-targets",
            "backups.drills.empty_action",
        );
    }
    let body: Markup = rows
        .iter()
        .map(|d| {
            html!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                time(&when(d.created_at)),
                esc(&format!("{} / {}", d.app_name, d.target_name)),
                esc(&status_text(
                    l,
                    "backups.drill",
                    &d.status,
                    d.error_code.as_deref()
                )),
                esc(&t(l, &format!("backups.trigger.{}", d.trigger))),
                esc(&d
                    .rows_checked
                    .map_or_else(|| "-".to_owned(), |n| n.to_string())),
            )
        })
        .collect::<Markup>();
    html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{body}</tbody></table>",
        esc(&t(l, "backups.col.time")),
        esc(&t(l, "backups.col.target")),
        esc(&t(l, "backups.col.status")),
        esc(&t(l, "backups.col.trigger")),
        esc(&t(l, "backups.col.rows")),
        body = body,
    )
}

/// The fields that describe where the data lives. They differ by kind, so only the ones
/// of the chosen kind are drawn.
pub(super) fn source_fields(l: Locale, kind: &str) -> Markup {
    let ltr = "dir=\"ltr\"";
    let text = |key: &str, name: &str, max: u32| {
        field(
            l,
            key,
            name,
            "text",
            "",
            html!("maxlength=\"{max}\" {ltr}", max = max, ltr = ltr),
        )
    };
    if kind == "volume" {
        return html!(
            "{}<p><label><input type=\"checkbox\" name=\"pause_app\" value=\"1\"> {}</label> <small>{}</small></p>",
            text("backups.field.volume", "volume", 128),
            esc(&t(l, "backups.field.pause_app")),
            esc(&t(l, "backups.volume.hint")),
        );
    }
    let mut out = [
        text("backups.field.container", "container", 128),
        text("backups.field.db_name", "db_name", 63),
        text("backups.field.db_user", "db_user", 63),
    ]
    .into_iter()
    .collect::<Markup>();
    if kind == "mysql" {
        out.push(field(
            l,
            "backups.field.password_env",
            "password_env",
            "text",
            "MYSQL_ROOT_PASSWORD",
            html!("maxlength=\"63\" {ltr}", ltr = ltr),
        ));
    }
    out
}

pub(in crate::web) fn schedule_fields(l: Locale, tg: Option<&Target>) -> Markup {
    let (freq, hour, minute, retention) = tg.map_or(("daily", 3, 0, 7), |t| {
        (
            t.schedule.frequency.as_str(),
            t.schedule.hour,
            t.schedule.minute,
            t.retention,
        )
    });
    let freqs: Vec<(String, String)> = ["daily", "hourly"]
        .iter()
        .map(|k| ((*k).to_owned(), t(l, &format!("backups.freq.{k}"))))
        .collect();
    [
        labelled(
            l,
            "backups.field.frequency",
            &select("frequency", &freqs, freq),
        ),
        field(
            l,
            "backups.field.hour",
            "hour",
            "number",
            &hour.to_string(),
            "min=\"0\" max=\"23\"",
        ),
        field(
            l,
            "backups.field.minute",
            "minute",
            "number",
            &minute.to_string(),
            "min=\"0\" max=\"59\"",
        ),
        field(
            l,
            "backups.field.retention",
            "retention",
            "number",
            &retention.to_string(),
            "min=\"1\" max=\"365\" required",
        ),
    ]
    .into_iter()
    .collect::<Markup>()
}

pub(in crate::web) fn drill_fields(
    l: Locale,
    drill_srv: &[(String, String)],
    tg: Option<&Target>,
    kind: &str,
) -> Markup {
    let checked = if tg.is_none_or(|t| t.drill_enabled) {
        " checked"
    } else {
        ""
    };
    let server = tg
        .and_then(|t| t.drill_server_id)
        .map_or_else(String::new, |s| s.to_string());
    let ltr = "dir=\"ltr\"";
    [
        html!(
            "<p><label><input type=\"checkbox\" name=\"drill_enabled\" value=\"1\"{checked}> {}</label></p>",
            esc(&t(l, "backups.field.drill_enabled")), checked = checked
        ),
        field(
            l,
            "backups.field.drill_days",
            "drill_every_days",
            "number",
            &tg.map_or(7, |t| t.drill_every_days).to_string(),
            "min=\"1\" max=\"90\"",
        ),
        labelled(l, "backups.field.drill_server", &select("drill_server", drill_srv, &server)),
        field(
            l,
            "backups.field.drill_image",
            "drill_image",
            "text",
            // An older MySQL target holds the column default, which the worker replaces.
            tg.map(|t| t.drill_image.as_str())
                .filter(|i| kind != "mysql" || !i.starts_with("postgres:"))
                .unwrap_or(drill_image_of(kind)),
            html!("maxlength=\"200\" {ltr}", ltr = ltr),
        ),
        field(
            l,
            "backups.field.drill_table",
            "drill_table",
            "text",
            tg.and_then(|t| t.drill_table.as_deref()).unwrap_or(""),
            html!("maxlength=\"127\" {ltr}", ltr = ltr),
        ),
    ]
        .into_iter()
        .collect::<Markup>()
}

/// Step one asks for the type with a plain GET form, step two draws the fields of that
/// type. Both steps work without scripts.
pub(super) fn target_form(
    l: Locale,
    csrf: &str,
    apps: &[qalaa_core::apps::AppRecord],
    servers: &[store::ServerRecord],
    kind: &str,
) -> Markup {
    let app_opts: Vec<(String, String)> = apps
        .iter()
        .map(|a| (a.id.to_string(), a.name.clone()))
        .collect();
    let srv_opts: Vec<(String, String)> = servers
        .iter()
        .map(|s| (s.id.to_string(), s.name.clone()))
        .collect();
    let mut drill_srv = vec![(String::new(), t(l, "backups.field.same_server"))];
    drill_srv.extend(srv_opts.iter().cloned());
    let kinds: Vec<(String, String)> = KINDS
        .iter()
        .map(|k| ((*k).to_owned(), t(l, &format!("backups.kind.{k}"))))
        .collect();
    let chooser = html!(
        "<form method=\"get\" action=\"/backups#add-target\">{}{}</form>",
        labelled(l, "backups.field.kind", &select("kind", &kinds, kind)),
        submit_quiet(l, "backups.kind.choose"),
    );
    let target = fieldset(
        l,
        "backups.legend.target",
        &[
            labelled(l, "backups.field.app", &select("app", &app_opts, "")),
            labelled(l, "backups.field.server", &select("server", &srv_opts, "")),
            field(
                l,
                "backups.field.name",
                "name",
                "text",
                "",
                "required maxlength=\"100\"",
            ),
            html!(
                "{}<p>{}: <strong>{}</strong></p>",
                hidden("kind", kind),
                esc(&t(l, "backups.field.kind")),
                esc(&t(l, &format!("backups.kind.{kind}"))),
            ),
            source_fields(l, kind),
        ]
        .into_iter()
        .collect::<Markup>(),
    );
    let schedule = fieldset(l, "backups.legend.schedule", &schedule_fields(l, None));
    let drill = fieldset(
        l,
        "backups.legend.drill",
        &drill_fields(l, &drill_srv, None, kind),
    );
    let inner = html!(
        "{target}{schedule}{drill}{}",
        submit(l, "backups.add"),
        target = target,
        schedule = schedule,
        drill = drill
    );
    anchored(
        "add-target",
        &html!(
            "<h2>{}</h2><p>{}</p>{chooser}{}",
            esc(&t(l, "backups.add")),
            esc(&t(l, "backups.add.hint")),
            form_l(l, "/backups/targets", csrf, &inner),
            chooser = chooser
        ),
    )
}

/// Shown while there are backups that a change of endpoint or bucket would leave behind.
pub(super) fn move_warning(l: Locale, stored: i64) -> Markup {
    if stored == 0 {
        return Markup::default();
    }
    html!(
        "<p>{}</p><p><label><input type=\"checkbox\" name=\"move_ack\" value=\"1\"> {}</label></p>",
        esc(&t(l, "backups.storage.move_warning")),
        esc(&t(l, "backups.storage.move_ack")),
    )
}

pub(super) fn file_name(id: Uuid, kind: Kind) -> String {
    let ext = match kind {
        Kind::Postgres => "dump",
        Kind::Mysql => "sql",
        Kind::Volume => "tgz",
    };
    format!("qalaa-backup-{id}.{ext}")
}

pub(in crate::web) fn lost_backups_line(l: Locale, n: i64) -> Markup {
    if n == 0 {
        return Markup::default();
    }
    html!(
        "<p role=\"alert\" class=\"err\">{}</p>\
         <p><label><input type=\"checkbox\" name=\"drop_backups\" value=\"yes\"> {}</label></p>",
        esc(&t(l, "backups.delete.lost").replace("{n}", &n.to_string())),
        esc(&t(l, "backups.delete.drop"))
    )
}
