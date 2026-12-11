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

pub mod style;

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
        <Style>{style::stylesheet(&qalaa_core::appearance::Appearance::default())}</Style>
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
