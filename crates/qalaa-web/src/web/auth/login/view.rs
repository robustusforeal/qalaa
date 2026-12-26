//! HTML of the page: values in, markup out.

use super::*;
use crate::html;
use crate::web::markup::Markup;

pub(in crate::web) fn ip_key(cx: &Ctx) -> String {
    format!("ip:{}", cx.ip)
}

pub(in crate::web) fn user_key(username: &str) -> String {
    let u: String = username
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(64)
        .collect();
    format!("user:{u}")
}

/// The account limiter's key: this account as tried from this client's network.
pub(super) fn pair_key(ip: &str, user: &str) -> String {
    format!("{user}|{}", bucket(ip))
}

/// A failed login must not store what the visitor typed: that is how passwords pasted
/// into the username box end up in the log. Unknown names are stored as a short digest.
pub(super) fn digest_label(normalized: &str) -> String {
    let h = hash_token(normalized);
    format!("unknown:{:02x}{:02x}{:02x}{:02x}", h[0], h[1], h[2], h[3])
}

/// The sign-in button of the public demo. Empty outside demo mode.
pub(super) fn demo_entry(st: &AppState, cx: &Ctx) -> Markup {
    if !st.cfg.demo {
        return Markup::default();
    }
    form("/demo/enter", &cx.csrf, &submit(cx.locale, "demo.enter"))
}

pub(super) fn setup_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let inner = html!(
        "<p>{}</p>{}{}{}{}{}{}{}",
        esc(&t(l, "setup.intro")),
        required_note(l),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "setup.token",
            "token",
            "password",
            "",
            "required autocomplete=\"off\"",
            err_if(error_key, &["setup.bad_token"])
        ),
        field_err(
            l,
            "login.username",
            "username",
            "text",
            "",
            "required autocomplete=\"username\"",
            err_if(error_key, &["username.invalid"])
        ),
        field_err(
            l,
            "login.password",
            "password",
            "password",
            "",
            "required autocomplete=\"new-password\"",
            err_if(error_key, &["password.policy"])
        ),
        field_err(
            l,
            "password.confirm",
            "confirm",
            "password",
            "",
            "required autocomplete=\"new-password\"",
            err_if(error_key, &["password.mismatch"])
        ),
        submit(l, "setup.submit"),
    );
    page(
        l,
        status,
        "setup.title",
        &nav(cx),
        &form("/setup", &cx.csrf, &inner),
    )
}

pub(super) fn recover_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let inner = html!(
        "<p>{}</p>{}{}{}{}",
        esc(&t(l, "account_recover.intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "account_recover.token",
            "token",
            "password",
            "",
            "required autocomplete=\"off\"",
            err_if(error_key, &["account_recover.bad_token"])
        ),
        field(
            l,
            "account_recover.password",
            "password",
            "password",
            "",
            "autocomplete=\"current-password\""
        ),
        submit(l, "account_recover.submit"),
    );
    page(
        l,
        status,
        "account_recover.title",
        &nav(cx),
        &form("/recover", &cx.csrf, &inner),
    )
}

pub(super) fn verify_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let inner = html!(
        "<p>{}</p>{}{}{}",
        esc(&t(l, "verify.intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "verify.code",
            "code",
            "text",
            "",
            "required autocomplete=\"one-time-code\" inputmode=\"text\"",
            err_if(error_key, &["login.error"])
        ),
        submit(l, "verify.submit"),
    );
    page(
        l,
        status,
        "verify.title",
        &nav(cx),
        &form("/2fa/verify", &cx.csrf, &inner),
    )
}

/// Inline SVG QR of the otpauth URL (no image request, so the CSP stays `default-src 'none'`).
pub(super) fn qr_svg(url: &str) -> String {
    use qrcode::render::svg;
    qrcode::QrCode::new(url.as_bytes())
        .map(|c| c.render::<svg::Color>().min_dimensions(200, 200).build())
        .unwrap_or_default()
}

pub(in crate::web) fn enrol_page(
    cx: &Ctx,
    action: &str,
    hidden: &Markup,
    status: StatusCode,
    secret_b32: &str,
    url: &str,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let inner = html!(
        "{hidden}<p>{intro}</p><p>{sl}: <code dir=\"ltr\">{secret}</code></p><div dir=\"ltr\" class=\"qr\">{qr}</div><p>{ul}: <code dir=\"ltr\">{url}</code></p>{err}{code}{btn}",
        intro = esc(&t(l, "enrol.intro")),
        sl = esc(&t(l, "enrol.secret")),
        secret = esc(secret_b32),
        ul = esc(&t(l, "enrol.url")),
        url = esc(url),
        qr = Markup::trusted(qr_svg(url)),
        err = error_key.map(|k| alert(l, k)).unwrap_or_default(),
        code = field_err(
            l,
            "verify.code",
            "code",
            "text",
            "",
            "required autocomplete=\"one-time-code\" inputmode=\"numeric\"",
            err_if(error_key, &["login.error"])
        ),
        btn = submit(l, "enrol.submit"),
        hidden = hidden,
    );
    page(
        l,
        status,
        "enrol.title",
        &nav(cx),
        &form(action, &cx.csrf, &inner),
    )
}

pub(in crate::web) fn recovery_page(l: Locale, codes: &[String]) -> Response {
    let items: Markup = codes
        .iter()
        .map(|c| html!("<li><code dir=\"ltr\">{}</code></li>", esc(c)))
        .collect::<Markup>();
    let body = html!(
        "<p>{}</p><ul>{items}</ul><p><a href=\"/\">{}</a></p>",
        esc(&t(l, "recovery.intro")),
        esc(&t(l, "recovery.continue")),
        items = items,
    );
    page(
        l,
        StatusCode::OK,
        "recovery.title",
        &Markup::default(),
        &body,
    )
}
