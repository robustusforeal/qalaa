#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]
//! Qalaa panel UI: Leptos SSR on Axum, Arabic (RTL, default) and English.
//!
//! Phase 1a: every page that touches accounts or servers is rendered by the
//! authenticated Axum routes in `web` (forms, server-side checks, CSRF). The Leptos
//! `App` serves the not-found fallback until later phases move more screens.

use leptos::prelude::*;
use leptos_meta::{MetaTags, Style, Title, provide_meta_context};
use qalaa_core::i18n::{Locale, t};

#[cfg(feature = "ssr")]
pub mod web;

pub const CSS: &str = "\
body{margin:0;font-family:system-ui,'Noto Naskh Arabic',sans-serif;background:#0f1419;color:#e6e9ee}\
main{max-inline-size:56rem;margin-inline:auto;padding:2rem 1rem}\
header{display:flex;justify-content:space-between;align-items:center;gap:1rem}\
h1{margin:0;color:#6fb1ff}a{color:#6fb1ff}\
nav{display:flex;gap:1rem;align-items:center}\
input,select,button{font:inherit;padding:.4rem .6rem}\
.err{color:#ff8a80}\
table{inline-size:100%;border-collapse:collapse;margin-block-start:1rem}\
th,td{text-align:start;padding:.5rem;border-block-end:1px solid #2a3340}\
td.mono,code{direction:ltr;unicode-bidi:isolate;font-family:ui-monospace,monospace}\
footer{margin-block-start:3rem;color:#8a94a3;font-size:.9rem}\
.banner{border-inline-start:4px solid #e0a030;padding:.5rem .8rem;background:#1b222c}\
pre#term{direction:ltr;text-align:left;background:#05080b;color:#d8dee9;border:1px solid #2a3340;\
padding:.6rem;block-size:30em;max-inline-size:100%;overflow:auto;white-space:pre;\
font-family:ui-monospace,monospace;font-size:.9rem;outline:none}\
pre#term:focus{border-color:#6fb1ff}\
section{margin-block-start:1.5rem}svg{color:#6fb1ff;vertical-align:middle}";

pub fn shell(options: LeptosOptions) -> impl IntoView {
    view! {
        <!DOCTYPE html>
        <html>
            <head>
                <meta charset="utf-8"/>
                <meta name="viewport" content="width=device-width, initial-scale=1"/>
                <AutoReload options=options.clone()/>
                <HydrationScripts options/>
                <MetaTags/>
            </head>
            <body>
                <App/>
            </body>
        </html>
    }
}

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();
    view! {
        <Style>{CSS}</Style>
        <NotFound locale=Locale::Ar/>
    }
}

#[component]
fn NotFound(locale: Locale) -> impl IntoView {
    view! {
        <Title text=t(locale, "app.name")/>
        <main>
            <h1>{t(locale, "app.name")}</h1>
            <p>{t(locale, "error.not_found")}</p>
        </main>
    }
}

#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    console_error_panic_hook::set_once();
    leptos::mount::hydrate_body(App);
}
