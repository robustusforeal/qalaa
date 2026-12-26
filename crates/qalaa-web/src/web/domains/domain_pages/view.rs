//! HTML of the page: values in, markup out.

use super::*;
use crate::html;
use crate::web::markup::Markup;

pub(super) fn refused(cx: &Ctx, status: StatusCode, key: &str) -> Response {
    page(
        cx.locale,
        status,
        "error.title",
        &nav(cx),
        &alert(cx.locale, key),
    )
}

/// The redirect and HSTS form of one domain. A domain can redirect only to a verified
/// domain of the app that does not redirect, and not when another domain redirects to it.
pub(super) fn edge_form(
    l: Locale,
    cx: &Ctx,
    app: Uuid,
    d: &DomainRow,
    all: &[DomainRow],
) -> Markup {
    let age = |n: u32, sel: Option<u32>| {
        html!(
            "<option value=\"{n}\"{}>{}</option>",
            if sel == Some(n) { " selected" } else { "" },
            esc(&t(l, hsts_age_key(n))),
            n = n
        )
    };
    let ages: Markup = HSTS_CHOICES
        .iter()
        .map(|n| age(*n, d.hsts))
        .collect::<Markup>();
    let is_target = all.iter().any(|o| o.redirect_to == Some(d.id));
    let targets: Markup = all
        .iter()
        .filter(|o| {
            o.id != d.id
                && !is_target
                && ((o.verified && o.redirect_to.is_none()) || d.redirect_to == Some(o.id))
        })
        .map(|o| {
            html!(
                "<option value=\"{}\"{}>{}</option>",
                o.id,
                if d.redirect_to == Some(o.id) {
                    " selected"
                } else {
                    ""
                },
                esc(&o.hostname)
            )
        })
        .collect::<Markup>();
    let inner = html!(
        "<p><label>{}<br><select name=\"hsts\"><option value=\"\">{}</option>{ages}</select></label></p>\
         <p><small>{}</small></p>\
         <p><label>{}<br><select name=\"redirect_to\" dir=\"ltr\"><option value=\"\">{}</option>{targets}</select></label></p>{}",
        esc(&t(l, "redirect.hsts")),
        esc(&t(l, "hsts.off")),
        esc(&t(l, "redirect.warning")),
        esc(&t(l, "redirect.target")),
        esc(&t(l, "redirect.none")),
        submit(l, "redirect.save"),
        ages = ages,
        targets = targets,
    );
    form(
        &format!("/apps/{app}/domains/{}/edge", d.id),
        &cx.csrf,
        &inner,
    )
}

#[expect(clippy::too_many_lines, reason = "one page, built top to bottom")]
pub(super) fn access_cell(
    l: Locale,
    cx: &Ctx,
    app: Uuid,
    can_manage: bool,
    d: &DomainRow,
    all: &[DomainRow],
) -> Markup {
    let mut parts = Vec::new();
    if d.hsts.is_some() {
        parts.push(esc(&t(l, "hsts.on")));
    }
    if d.redirect_to.is_some() {
        parts.push(esc(&t(l, "redirect.on")));
    }
    if d.basic_auth_user.is_some() {
        parts.push(esc(&t(l, "access.auth.on")));
    }
    if !d.ip_allow.trim().is_empty() {
        parts.push(esc(&t(l, "access.allow.on")));
    }
    if d.rate.is_some() {
        parts.push(esc(&t(l, "ratelimit.rate.on")));
    }
    if !d.ip_block.trim().is_empty() {
        parts.push(esc(&t(l, "ratelimit.block.on")));
    }
    let summary = if parts.is_empty() {
        esc(&t(l, "access.open"))
    } else {
        Markup::join(&parts, ", ")
    };
    if !can_manage {
        return summary;
    }
    let inner = html!(
        "{}{}{}<p><label><input type=\"checkbox\" name=\"remove_auth\" value=\"on\"> {}</label></p>{}",
        textarea(
            l,
            "access.allow",
            "ip_allow",
            &d.ip_allow,
            "dir=\"ltr\" spellcheck=\"false\""
        ),
        field(
            l,
            "access.user",
            "user",
            "text",
            d.basic_auth_user.as_deref().unwrap_or(""),
            html!(
                "maxlength=\"{MAX_USER_CHARS}\" dir=\"ltr\" autocomplete=\"off\"",
                MAX_USER_CHARS = MAX_USER_CHARS
            )
        ),
        field(
            l,
            "access.password",
            "password",
            "password",
            "",
            "maxlength=\"256\" autocomplete=\"new-password\""
        ),
        esc(&t(l, "access.remove_auth")),
        submit(l, "access.save"),
    );
    let (rps, burst) = d
        .rate
        .map_or_else(Default::default, |(r, b)| (r.to_string(), b.to_string()));
    let limits_inner = html!(
        "{}{}{}{}",
        field(
            l,
            "ratelimit.rps",
            "rate_rps",
            "number",
            &rps,
            "min=\"1\" max=\"10000\""
        ),
        field(
            l,
            "ratelimit.burst",
            "rate_burst",
            "number",
            &burst,
            "min=\"1\" max=\"100000\""
        ),
        textarea(
            l,
            "ratelimit.block",
            "ip_block",
            &d.ip_block,
            "dir=\"ltr\" spellcheck=\"false\""
        ),
        submit(l, "ratelimit.save"),
    );
    html!(
        "{summary}<details><summary>{}</summary>{}</details>\
         <details><summary>{}</summary>{}</details>\
         <details><summary>{}</summary>{}</details>",
        esc(&t(l, "access.title")),
        form(
            &format!("/apps/{app}/domains/{}/access", d.id),
            &cx.csrf,
            &inner
        ),
        esc(&t(l, "ratelimit.title")),
        form(
            &format!("/apps/{app}/domains/{}/limits", d.id),
            &cx.csrf,
            &limits_inner
        ),
        esc(&t(l, "redirect.title")),
        edge_form(l, cx, app, d, all),
        summary = summary,
    )
}

pub(super) fn domain_rows(
    cx: &Ctx,
    app: Uuid,
    can_manage: bool,
    domains: &[DomainRow],
    status: Option<&ProxyStatus>,
    show_cert: bool,
    with_record: &HashSet<Uuid>,
) -> Markup {
    let l = cx.locale;
    let rows: Markup = domains
        .iter()
        .map(|d| {
            let cert = status
                .filter(|_| d.verified)
                .and_then(|s| s.certs.iter().find(|c| c.host == d.hostname));
            let mut cert_cell = esc(&t(l, cert_key(cert.map(|c| c.state))));
            if let Some(err) = cert.filter(|_| can_manage).and_then(|c| c.error.as_deref()) {
                cert_cell.push(html!(" <small class=\"mono\" dir=\"ltr\">{}</small>", esc(err)));
            }
            // An external proxy owns its certificates: there is no status to show.
            let cert_cell = if show_cert {
                html!("<td>{cert_cell}</td>", cert_cell = cert_cell)
            } else {
                Markup::default()
            };
            let access = access_cell(l, cx, app, can_manage, d, domains);
            let verified = if d.verified { "domains.verified.yes" } else { "domains.verified.no" };
            let actions = if can_manage {
                let check = if d.verified {
                    Markup::default()
                } else {
                    form(
                        &format!("/apps/{app}/domains/{}/verify", d.id),
                        &cx.csrf,
                        &submit(l, "domains.verify"),
                    )
                };
                let remove = form(
                    &format!("/apps/{app}/domains/{}/remove", d.id),
                    &cx.csrf,
                    &html!(
                        "{}{}",
                        if with_record.contains(&d.id) {
                            checkbox(l, "delete_record", "dns.delete_checkbox")
                        } else {
                            Markup::default()
                        },
                        submit_danger(l, "domains.remove")
                    ),
                );
                html!("{check}{remove}", check = check, remove = remove)
            } else {
                Markup::default()
            };
            html!(
                "<tr><td class=\"mono\" dir=\"ltr\">{}</td><td>{}</td>{cert_cell}<td>{access}</td><td>{actions}</td></tr>",
                esc(&d.hostname),
                esc(&t(l, verified)), cert_cell = cert_cell, access = access, actions = actions,
            )
        })
        .collect::<Markup>();
    let cert_head = if show_cert {
        html!("<th scope=\"col\">{}</th>", esc(&t(l, "domains.col.cert")))
    } else {
        Markup::default()
    };
    html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th>{cert_head}<th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "domains.col.host")),
        esc(&t(l, "domains.col.verified")),
        esc(&t(l, "access.summary")),
        cert_head = cert_head,
        rows = rows,
    )
}

/// An unticked box.
pub(super) fn checkbox(l: Locale, name: &'static str, key: &str) -> Markup {
    html!(
        "<p><label><input type=\"checkbox\" name=\"{name}\" value=\"on\"> {}</label></p>",
        esc(&t(l, key)),
        name = name
    )
}

/// The reverse proxy's mode, the config it was sent and the one it runs.
fn proxy_table(l: Locale, mode: ReverseProxy, view: &ProxyView) -> Markup {
    let row = |k: &str, v: Markup| {
        html!(
            "<tr><th scope=\"row\">{}</th><td>{v}</td></tr>",
            esc(&t(l, k)),
            v = v
        )
    };
    let applied = view
        .applied
        .as_ref()
        .map_or_else(|| "-".to_owned(), |a| a.version.to_string());
    let running = view
        .status
        .as_ref()
        .map_or_else(|| "-".to_owned(), |s| s.config_version.to_string());
    html!(
        "<table>{}{}{}{}</table>",
        row("proxy.mode.title", proxy_mode::mode_name(l, mode)),
        row("proxy.version", esc(&applied)),
        row("proxy.running", esc(&running)),
        row("proxy.state", esc(&t(l, state_key(view.state)))),
    )
}

/// The Domains and Proxy blocks of the app detail page. A failure to load either is
/// shown as a message, so the rest of the page still works.
#[expect(clippy::cognitive_complexity, reason = "one page, built top to bottom")]
pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> Markup {
    let l = cx.locale;
    let domains = match proxy_store::list_domains(&st.pool, app.id).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("list domains failed: {e}");
            return alert(l, "error.internal");
        }
    };
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        _ => return alert(l, "error.internal"),
    };
    let (mode, entrypoint) = match proxy_store::server_proxy_mode(&st.pool, server.id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("proxy mode lookup failed: {e}");
            return alert(l, "error.internal");
        }
    };
    let view = match collect(st, &server, mode, &entrypoint).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("proxy view failed: {e}");
            return alert(l, "error.internal");
        }
    };
    let (offer_record, with_record) = if can_manage {
        dns_offers(st, cx, app.id).await
    } else {
        (false, HashSet::new())
    };
    let table = if domains.is_empty() {
        empty_section(
            l,
            can_manage,
            "domains.empty_title",
            "domains.empty",
            "#add-domain",
            "domains.add",
        )
    } else {
        domain_rows(
            cx,
            app.id,
            can_manage,
            &domains,
            view.status.as_ref(),
            mode == ReverseProxy::Qalaa,
            &with_record,
        )
    };
    let add = if can_manage {
        let typed = AddForm::default();
        anchored(
            "add-domain",
            &add_form(st, cx, app.id, offer_record, &typed, None).await,
        )
    } else {
        Markup::default()
    };
    let apply = if can_manage {
        form(
            &format!("/apps/{}/proxy/apply", app.id),
            &cx.csrf,
            &submit(l, "proxy.apply"),
        )
    } else {
        Markup::default()
    };
    let mode_form = if can_manage {
        proxy_mode::mode_form(l, &cx.csrf, app.id, mode, &entrypoint)
    } else {
        Markup::default()
    };
    html!(
        "<h2>{}</h2>{table}{add}<h2>{}</h2>{}{}{apply}{mode_form}",
        esc(&t(l, "domains.title")),
        esc(&t(l, "proxy.title")),
        proxy_table(l, mode, &view),
        proxy_mode::hint(l, &server.ssh_user, mode, &entrypoint),
        table = table,
        add = add,
        apply = apply,
        mode_form = mode_form,
    )
}
