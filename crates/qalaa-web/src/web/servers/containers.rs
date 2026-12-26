//! Lists the containers running on a server that Qalaa does not manage, and registers one
//! of them as an app on request. Adopting only writes the app row: the container is not
//! stopped, restarted, renamed, relabelled or read for its env. Only the container name
//! is posted. Image, digest and ports are read from the server again, never from the form.

use crate::html;
use crate::web::markup::Markup;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::adopt::{self as adopt, AdoptOutcome};
use qalaa_core::apps::{self, NewApp};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::deploy::{parse_health_path, parse_port};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store;
use qalaa_ssh::{Discovered, InspectError, Inspected};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::html::{alert, err_if, esc, field_err, form, hidden, page, redirect, submit};
use crate::web::state::AppState;

const LIST_LIMIT: Duration = Duration::from_secs(15);
const INSPECT_LIMIT: Duration = Duration::from_secs(20);

fn adopt_path(server: Uuid) -> String {
    format!("/servers/{server}/containers/adopt")
}

fn render(l: Locale, server: Uuid, csrf: &str, can_adopt: bool, found: &[Discovered]) -> Markup {
    let intro = html!("<p>{}</p>", esc(&t(l, "containers.intro")));
    if found.is_empty() {
        return html!(
            "{intro}<p>{}</p>",
            esc(&t(l, "containers.empty")),
            intro = intro
        );
    }
    let action = |d: &Discovered| {
        if !can_adopt {
            return Markup::default();
        }
        let inner = html!(
            "{}{}",
            hidden("container", &d.name),
            submit(l, "containers.adopt")
        );
        html!("<td>{}</td>", form(&adopt_path(server), csrf, &inner))
    };
    let rows: Markup = found
        .iter()
        .map(|d| {
            html!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td>\
                 <td class=\"mono\">{}</td><td>{}</td>{}</tr>",
                esc(&d.name),
                esc(&d.image),
                esc(&d.ports),
                esc(&d.status),
                action(d),
            )
        })
        .collect::<Markup>();
    let action_head = if can_adopt {
        html!(
            "<th scope=\"col\">{}</th>",
            esc(&t(l, "containers.col.action"))
        )
    } else {
        Markup::default()
    };
    html!(
        "{intro}<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th>{action_head}</tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "containers.col.name")),
        esc(&t(l, "containers.col.image")),
        esc(&t(l, "containers.col.ports")),
        esc(&t(l, "containers.col.status")),
        intro = intro,
        action_head = action_head,
        rows = rows,
    )
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewServers, "containers").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let server = match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("containers server lookup failed: {e}"));
        }
    };
    let can_adopt = policy::allowed(a.info.role, Action::ManageApps);
    let body =
        match tokio::time::timeout(LIST_LIMIT, st.docker(&server).unmanaged_containers()).await {
            Ok(Ok(found)) => render(l, id, &cx.csrf, can_adopt, &found),
            Ok(Err(e)) => {
                tracing::warn!("containers of {} not listed: {e}", server.name);
                alert(l, "containers.error")
            }
            Err(_) => alert(l, "containers.error"),
        };
    page(l, StatusCode::OK, "containers.title", &nav(&cx), &body)
}

// ---- adopt -----------------------------------------------------------------

/// Only the container name matters. Anything else a client posts, such as an image or a
/// digest, has no field here and is dropped.
#[derive(Deserialize)]
pub struct AdoptForm {
    container: String,
    #[serde(default)]
    port: String,
    #[serde(default)]
    health: String,
    #[serde(default)]
    mounts_ack: String,
}

/// The port and health path to register. `single` is the one exposed TCP port read from
/// the server; when it exists the posted port is ignored. `Err(None)` asks the user for
/// the port, `Err(Some(key))` asks again with that error.
fn plan(
    single: Option<u16>,
    port: &str,
    health: &str,
) -> Result<(u16, String), Option<&'static str>> {
    let health = match health.trim() {
        "" => "/",
        h => h,
    };
    let health = parse_health_path(health).map_err(Some)?;
    let port = match (single, port.trim()) {
        (Some(p), _) => p,
        (None, "") => return Err(None),
        (None, raw) => parse_port(raw).map_err(Some)?,
    };
    Ok((port, health))
}

fn notice(cx: &Ctx, status: StatusCode, server: Uuid, key: &str) -> Response {
    page(
        cx.locale,
        status,
        "containers.title",
        &nav(cx),
        &html!(
            "{}<p><a href=\"/servers/{server}/containers\">&larr;</a></p>",
            alert(cx.locale, key),
            server = server
        ),
    )
}

/// The second step of adoption: asks for the internal port when it could not be told apart,
/// and for an acknowledgement when the container has mounts the new one will not get.
fn confirm_form(
    cx: &Ctx,
    server: Uuid,
    container: &str,
    seen: &Inspected,
    posted: &AdoptForm,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let status = if error_key.is_some() {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::OK
    };
    let mut inner = error_key.map(|k| alert(l, k)).unwrap_or_default();
    inner.push(hidden("container", container));
    if seen.single_port().is_none() {
        let seen_note = if seen.ports.is_empty() {
            Markup::default()
        } else {
            let list: Vec<String> = seen.ports.iter().map(u16::to_string).collect();
            html!(
                "<p>{} <span class=\"mono\">{}</span></p>",
                esc(&t(l, "containers.adopt.ports_seen")),
                esc(&list.join(", "))
            )
        };
        inner.push(html!(
            "<p>{}</p>{seen_note}{}{}",
            esc(&t(l, "containers.adopt.need_port")),
            field_err(
                l,
                "apps.field.port",
                "port",
                "number",
                &posted.port,
                "required min=\"1\" max=\"65535\"",
                err_if(error_key, &["apps.invalid.port"])
            ),
            field_err(
                l,
                "apps.field.health",
                "health",
                "text",
                if posted.health.is_empty() {
                    "/"
                } else {
                    &posted.health
                },
                "maxlength=\"200\" dir=\"ltr\"",
                err_if(error_key, &["apps.invalid.health"])
            ),
            seen_note = seen_note,
        ));
    }
    if !seen.mounts.is_empty() {
        let items: Markup = seen
            .mounts
            .iter()
            .map(|m| html!("<li class=\"mono\" dir=\"ltr\">{}</li>", esc(m)))
            .collect::<Markup>();
        inner.push(html!(
            "<p>{}</p><ul>{items}</ul><p><label><input type=\"checkbox\" name=\"mounts_ack\" \
             value=\"yes\" required> {}</label></p>",
            esc(&t(l, "containers.adopt.mounts")),
            esc(&t(l, "containers.adopt.mounts_ack")),
            items = items,
        ));
    }
    inner.push(submit(l, "containers.adopt"));
    page(
        l,
        status,
        "containers.adopt.title",
        &nav(cx),
        &form(&adopt_path(server), &cx.csrf, &inner),
    )
}

#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the checks and refusals of one request, in order"
)]
pub async fn adopt_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<AdoptForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "containers").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let server = match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("adopt server lookup failed: {e}"));
        }
    };
    let docker = st.docker(&server);
    let found = match tokio::time::timeout(LIST_LIMIT, docker.unmanaged_containers()).await {
        Ok(Ok(found)) => found,
        Ok(Err(e)) => {
            tracing::warn!("adopt: containers of {} not listed: {e}", server.name);
            return notice(&cx, StatusCode::BAD_GATEWAY, id, "containers.error");
        }
        Err(_) => {
            tracing::warn!("adopt: listing containers of {} timed out", server.name);
            return notice(&cx, StatusCode::BAD_GATEWAY, id, "containers.error");
        }
    };
    let Some(d) = found.iter().find(|d| d.name == f.container.trim()) else {
        return notice(&cx, StatusCode::NOT_FOUND, id, "containers.adopt.gone");
    };
    let inspect = tokio::time::timeout(INSPECT_LIMIT, docker.inspect_for_adopt(&d.name, &d.image));
    let info = match inspect.await {
        Ok(Ok(info)) => info,
        Ok(Err(InspectError::NoDigest)) => {
            tracing::info!("adopt: {} on {} has no repo digest", d.name, server.name);
            return notice(
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                id,
                "containers.adopt.no_digest",
            );
        }
        Ok(Err(e)) => {
            tracing::warn!(
                "adopt: inspecting {} on {} failed: {e}",
                d.name,
                server.name
            );
            return notice(&cx, StatusCode::BAD_GATEWAY, id, "containers.adopt.error");
        }
        Err(_) => {
            tracing::warn!("adopt: inspecting {} on {} timed out", d.name, server.name);
            return notice(&cx, StatusCode::BAD_GATEWAY, id, "containers.adopt.error");
        }
    };
    let (port, health) = match plan(info.single_port(), &f.port, &f.health) {
        Ok(v) => v,
        Err(key) => return confirm_form(&cx, id, &d.name, &info, &f, key),
    };
    if !info.mounts.is_empty() && f.mounts_ack != "yes" {
        return confirm_form(&cx, id, &d.name, &info, &f, None);
    }
    let app_id = Uuid::new_v4();
    let Ok(sealed) = apps::seal_env(&st.vault, app_id, &[]) else {
        return internal(
            l,
            format_args!("sealing the empty env of an adopted app failed"),
        );
    };
    let new = NewApp {
        id: app_id,
        name: "",
        server_id: id,
        image_repo: &info.image_repo,
        digest: &info.digest,
        port,
        health_path: &health,
        env_enc: &sealed,
    };
    match adopt::adopt_app(&st.pool, &new, &d.name).await {
        Ok(AdoptOutcome::Adopted(name)) => {
            audit(
                &st,
                who(a),
                actions::CONTAINER_ADOPT,
                &format!("app:{app_id}"),
                Outcome::Success,
                serde_json::json!({
                    "container": d.name, "name": name, "server": id,
                    "image": info.image_repo, "digest": info.digest, "port": port,
                    "mounts_acknowledged": info.mounts,
                }),
            )
            .await;
            redirect(&format!("/apps/{app_id}"))
        }
        Ok(AdoptOutcome::AlreadyAdopted) => {
            notice(&cx, StatusCode::CONFLICT, id, "containers.adopt.already")
        }
        Ok(AdoptOutcome::DuplicateName) => {
            notice(&cx, StatusCode::CONFLICT, id, "apps.invalid.duplicate")
        }
        Ok(AdoptOutcome::NoServer) => not_found(l),
        Err(e) => internal(l, format_args!("adopting {} failed: {e}", d.name)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: Uuid = Uuid::nil();

    fn hostile() -> Discovered {
        Discovered {
            name: "web\"><script>".into(),
            image: "<img>".into(),
            ports: "<b>".into(),
            status: "<i>".into(),
        }
    }

    fn ports(p: &[u16]) -> Inspected {
        Inspected {
            image_repo: "nginx".into(),
            digest: "sha256:x".into(),
            ports: p.to_vec(),
            mounts: Vec::new(),
        }
    }

    async fn body_of(r: Response) -> String {
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    fn cx() -> Ctx {
        Ctx {
            locale: Locale::En,
            csrf: "tok".into(),
            ip: "203.0.113.9".into(),
            side: Default::default(),
            session: None,
        }
    }

    #[tokio::test]
    async fn mounts_are_listed_escaped_and_must_be_acknowledged() {
        let seen = Inspected {
            mounts: vec!["/data/<b>".into()],
            ..ports(&[80])
        };
        let f = AdoptForm {
            container: "web".into(),
            port: String::new(),
            health: String::new(),
            mounts_ack: String::new(),
        };
        let html = body_of(confirm_form(&cx(), SERVER, "web", &seen, &f, None)).await;
        assert!(html.contains("/data/&lt;b&gt;") && html.contains("name=\"mounts_ack\""));
        // The single declared port is not asked for again.
        assert!(!html.contains("name=\"port\""));
    }

    #[test]
    fn names_and_images_are_escaped() {
        let html = render(Locale::En, SERVER, "t", true, &[hostile()]);
        for raw in ["<img>", "<b>", "<i>", "<script>"] {
            assert!(!html.contains(raw), "{raw}");
        }
        for esc in ["&lt;img&gt;", "&lt;b&gt;", "&lt;i&gt;", "&lt;script&gt;"] {
            assert!(html.contains(esc), "{esc}");
        }
    }

    #[test]
    fn the_adopt_button_posts_only_the_name_with_the_csrf_token() {
        let d = Discovered {
            name: "web".into(),
            image: "nginx:1".into(),
            ports: String::new(),
            status: String::new(),
        };
        let html = render(Locale::En, SERVER, "tok-1", true, std::slice::from_ref(&d));
        assert!(html.contains(&format!("action=\"{}\"", adopt_path(SERVER))));
        assert!(html.contains("name=\"csrf\" value=\"tok-1\""));
        assert!(html.contains("name=\"container\" value=\"web\""));
        assert!(!html.contains("name=\"image\"") && !html.contains("name=\"digest\""));
        let viewer = render(Locale::En, SERVER, "tok-1", false, &[d]);
        assert!(!viewer.contains("<form") && !viewer.contains("/adopt"));
    }

    #[test]
    fn nothing_found_says_so() {
        let html = render(Locale::En, SERVER, "t", true, &[]);
        assert!(html.contains("No unmanaged containers"));
    }

    #[test]
    fn posted_image_fields_have_nowhere_to_go() {
        let f: AdoptForm = serde_urlencoded::from_str(
            "container=web&image=evil%2Fimg&digest=sha256%3Aff&repo=x&env=A%3D1&port=81&health=%2Fh",
        )
        .unwrap();
        assert_eq!((f.container.as_str(), f.port.as_str()), ("web", "81"));
        // The one port read from the server wins over the posted one.
        assert_eq!(
            plan(Some(8080), &f.port, &f.health),
            Ok((8080, "/h".into()))
        );
    }

    #[test]
    fn the_port_is_asked_for_only_when_it_is_not_obvious() {
        assert_eq!(plan(Some(80), "", ""), Ok((80, "/".into())));
        assert_eq!(plan(None, "", ""), Err(None));
        assert_eq!(plan(None, "9000", " /up "), Ok((9000, "/up".into())));
        for bad in ["0", "70000", "x", "-1", "80;id"] {
            assert_eq!(plan(None, bad, ""), Err(Some("apps.invalid.port")), "{bad}");
        }
        assert_eq!(
            plan(Some(80), "", "no-slash"),
            Err(Some("apps.invalid.health"))
        );
        assert_eq!(plan(Some(80), "", "/a b"), Err(Some("apps.invalid.health")));
    }

    #[tokio::test]
    async fn the_port_form_escapes_everything_and_keeps_the_csrf_token() {
        let posted = AdoptForm {
            container: "ignored".into(),
            port: "\"><script>".into(),
            health: "\"><b>".into(),
            mounts_ack: String::new(),
        };
        let r = confirm_form(
            &cx(),
            SERVER,
            "web\"><i>",
            &ports(&[80, 9000]),
            &posted,
            Some("apps.invalid.port"),
        );
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let h = body_of(r).await;
        for raw in ["<script>", "<b>", "<i>"] {
            assert!(!h.contains(raw), "{raw}");
        }
        assert!(h.contains("name=\"csrf\" value=\"tok\""));
        assert!(h.contains("80, 9000"));
    }

    #[tokio::test]
    async fn the_first_port_form_is_a_plain_question_not_an_error() {
        let posted = AdoptForm {
            container: "web".into(),
            port: String::new(),
            health: String::new(),
            mounts_ack: String::new(),
        };
        let r = confirm_form(&cx(), SERVER, "web", &ports(&[]), &posted, None);
        assert_eq!(r.status(), StatusCode::OK);
        let h = body_of(r).await;
        assert!(h.contains("name=\"port\"") && h.contains("value=\"/\""));
        assert!(!h.contains("role=\"alert\"") && !h.contains("aria-invalid"));
    }

    #[tokio::test]
    async fn a_port_or_health_error_marks_its_own_field() {
        let posted = AdoptForm {
            container: "web".into(),
            port: "x".into(),
            health: "/".into(),
            mounts_ack: String::new(),
        };
        for (key, name) in [
            ("apps.invalid.port", "port"),
            ("apps.invalid.health", "health"),
        ] {
            let h = body_of(confirm_form(
                &cx(),
                SERVER,
                "web",
                &ports(&[]),
                &posted,
                Some(key),
            ))
            .await;
            assert_eq!(h.matches("aria-invalid=\"true\"").count(), 1, "{key}");
            assert!(
                h.contains(&format!("aria-describedby=\"{name}-err\"")),
                "{key}"
            );
            assert!(h.contains("role=\"alert\""));
        }
    }
}
