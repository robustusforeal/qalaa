#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]
//! Qalaa panel UI: Leptos SSR, Arabic (RTL, default) and English.

use leptos::prelude::*;
use leptos_meta::{Html, MetaTags, Style, Title, provide_meta_context};
use leptos_router::components::{Route, Router, Routes};
use leptos_router::path;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::server::ServerView;

const CSS: &str = "\
body{margin:0;font-family:system-ui,'Noto Naskh Arabic',sans-serif;background:#0f1419;color:#e6e9ee}\
main{max-inline-size:56rem;margin-inline:auto;padding:2rem 1rem}\
header{display:flex;justify-content:space-between;align-items:center;gap:1rem}\
h1{margin:0;color:#6fb1ff}a{color:#6fb1ff}\
table{inline-size:100%;border-collapse:collapse;margin-block-start:1rem}\
th,td{text-align:start;padding:.5rem;border-block-end:1px solid #2a3340}\
td.mono{direction:ltr;unicode-bidi:isolate;font-family:ui-monospace,monospace}\
footer{margin-block-start:3rem;color:#8a94a3;font-size:.9rem}";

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

/// Lists servers. Never returns keys or secrets, only what `ServerView` carries.
#[server]
pub async fn list_servers() -> Result<Vec<ServerView>, ServerFnError> {
    let pool = use_context::<sqlx::PgPool>().ok_or_else(|| ServerFnError::new("internal error"))?;
    qalaa_core::db::list_servers(&pool).await.map_err(|e| {
        tracing::error!("list_servers failed: {e}");
        ServerFnError::new("internal error")
    })
}

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();
    view! {
        <Style>{CSS}</Style>
        <Router>
            <Routes fallback=|| "404">
                <Route path=path!("/") view=|| view! { <ServersPage locale=Locale::Ar/> }/>
                <Route path=path!("/en") view=|| view! { <ServersPage locale=Locale::En/> }/>
            </Routes>
        </Router>
    }
}

fn home_for(locale: Locale) -> &'static str {
    match locale {
        Locale::Ar => "/",
        Locale::En => "/en",
    }
}

#[component]
fn ServersPage(locale: Locale) -> impl IntoView {
    let servers = Resource::new(|| (), |_| list_servers());
    view! {
        <Html attr:lang=locale.code() attr:dir=locale.dir()/>
        <Title text=t(locale, "app.name")/>
        <main>
            <header>
                <div>
                    <h1>{t(locale, "app.name")}</h1>
                    <p>{t(locale, "app.tagline")}</p>
                </div>
                <a href=home_for(locale.other())>{t(locale, "nav.language")}</a>
            </header>
            <h2>{t(locale, "servers.title")}</h2>
            <Suspense fallback=|| ()>
                {move || {
                    servers
                        .get()
                        .map(|res| match res {
                            Err(_) => view! { <p role="alert">{t(locale, "servers.error")}</p> }.into_any(),
                            Ok(list) if list.is_empty() => {
                                view! { <p>{t(locale, "servers.empty")}</p> }.into_any()
                            }
                            Ok(list) => view! { <ServerTable locale list/> }.into_any(),
                        })
                }}
            </Suspense>
            <footer>{t(locale, "footer.status")}</footer>
        </main>
    }
}

#[component]
fn ServerTable(locale: Locale, list: Vec<ServerView>) -> impl IntoView {
    view! {
        <table>
            <thead>
                <tr>
                    <th>{t(locale, "servers.col.name")}</th>
                    <th>{t(locale, "servers.col.host")}</th>
                    <th>{t(locale, "servers.col.port")}</th>
                </tr>
            </thead>
            <tbody>
                {list
                    .into_iter()
                    .map(|s| {
                        view! {
                            <tr>
                                <td>{s.name}</td>
                                <td class="mono">{s.host}</td>
                                <td class="mono">{s.port}</td>
                            </tr>
                        }
                    })
                    .collect_view()}
            </tbody>
        </table>
    }
}

#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    console_error_panic_hook::set_once();
    leptos::mount::hydrate_body(App);
}
