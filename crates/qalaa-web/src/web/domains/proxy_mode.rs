//! The reverse proxy choice of a server, as the app page shows it: the form that picks the
//! managed proxy or one the operator already runs, and the text that tells the operator what
//! to add to their own proxy. Everything is escaped; only fixed text and the SSH user name
//! (escaped) reach the page.

use crate::html;
use crate::web::markup::Markup;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::proxy::external::ReverseProxy;
use uuid::Uuid;

use crate::web::html::{esc, field, form, submit};

fn mode_key(m: ReverseProxy) -> &'static str {
    match m {
        ReverseProxy::Qalaa => "proxy.mode.qalaa",
        ReverseProxy::Caddy => "proxy.mode.caddy",
        ReverseProxy::Traefik => "proxy.mode.traefik",
    }
}

/// Where `~` is for the SSH user, which is where the panel writes `.qalaa/proxy`.
fn home_of(user: &str) -> String {
    if user == "root" {
        "/root".to_owned()
    } else {
        format!("/home/{user}")
    }
}

pub fn mode_name(l: Locale, m: ReverseProxy) -> Markup {
    esc(&t(l, mode_key(m)))
}

/// The form to change the mode, for managers.
pub fn mode_form(l: Locale, csrf: &str, app: Uuid, mode: ReverseProxy, entrypoint: &str) -> Markup {
    let options: Markup = ReverseProxy::ALL
        .iter()
        .map(|m| {
            html!(
                "<option value=\"{}\"{}>{}</option>",
                m.as_str(),
                if *m == mode { " selected" } else { "" },
                mode_name(l, *m)
            )
        })
        .collect::<Markup>();
    let inner = html!(
        "<p><label>{}<br><select name=\"mode\">{options}</select></label></p>{}{}",
        esc(&t(l, "proxy.mode.label")),
        field(
            l,
            "proxy.mode.entrypoint",
            "entrypoint",
            "text",
            entrypoint,
            "maxlength=\"32\" dir=\"ltr\" autocomplete=\"off\" spellcheck=\"false\""
        ),
        submit(l, "proxy.mode.save"),
        options = options,
    );
    form(&format!("/apps/{app}/proxy/mode"), csrf, &inner)
}

/// What the operator of an external proxy has to know and add. Empty for the managed proxy.
pub fn hint(l: Locale, ssh_user: &str, mode: ReverseProxy, entrypoint: &str) -> Markup {
    let dir = format!("{}/.qalaa/proxy", home_of(ssh_user));
    let (key, block) = match mode {
        ReverseProxy::Qalaa => return Markup::default(),
        ReverseProxy::Caddy => ("proxy.external.caddy", format!("import {dir}/Caddyfile")),
        ReverseProxy::Traefik => ("proxy.external.traefik", traefik_static(&dir, entrypoint)),
    };
    html!(
        "<p>{}</p><p>{}</p><p>{}</p><pre class=\"mono\" dir=\"ltr\">{}</pre>",
        esc(&t(l, "proxy.external.note")),
        esc(&t(l, "proxy.external.access")),
        esc(&t(l, key)),
        esc(&block)
    )
}

/// The block for the static configuration of Traefik: the HTTPS entrypoint and the folder
/// its file provider watches. The folder also holds `routes.json`, which Traefik ignores
/// because only `.yml`, `.yaml` and `.toml` files are loaded.
fn traefik_static(dir: &str, entrypoint: &str) -> String {
    format!(
        "entryPoints:\n  {entrypoint}:\n    address: \":443\"\n    http:\n      tls: {{}}\nproviders:\n  file:\n    directory: {dir}\n    watch: true\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_managed_proxy_has_no_hint() {
        assert_eq!(
            hint(Locale::En, "deploy", ReverseProxy::Qalaa, "websecure"),
            Markup::trusted("")
        );
    }

    #[test]
    fn caddy_shows_the_import_line_for_the_ssh_users_home() {
        let h = hint(Locale::En, "deploy", ReverseProxy::Caddy, "websecure");
        assert!(h.contains("import /home/deploy/.qalaa/proxy/Caddyfile"));
        assert!(
            hint(Locale::En, "root", ReverseProxy::Caddy, "websecure")
                .contains("import /root/.qalaa/proxy/Caddyfile")
        );
        assert!(!h.contains("ACME") && !h.contains("acme"));
    }

    #[test]
    fn traefik_shows_the_static_block_with_the_entrypoint() {
        let h = hint(Locale::En, "deploy", ReverseProxy::Traefik, "edge");
        assert!(h.contains("  edge:\n    address: &quot;:443&quot;\n    http:\n      tls: {}"));
        assert!(h.contains("directory: /home/deploy/.qalaa/proxy"));
        assert!(h.contains("watch: true"));
    }

    #[test]
    fn a_hostile_user_name_is_escaped() {
        let h = hint(
            Locale::En,
            "<script>x</script>",
            ReverseProxy::Caddy,
            "websecure",
        );
        assert!(!h.contains("<script>"));
    }

    #[test]
    fn the_form_marks_the_current_mode_and_posts_to_the_app() {
        let id = Uuid::nil();
        let f = mode_form(Locale::En, "tok", id, ReverseProxy::Traefik, "web&x");
        assert!(f.contains("<option value=\"traefik\" selected>"));
        assert!(!f.contains("<option value=\"caddy\" selected>"));
        assert!(f.contains(&format!("/apps/{id}/proxy/mode")));
        assert!(f.contains("value=\"web&amp;x\""));
    }
}
