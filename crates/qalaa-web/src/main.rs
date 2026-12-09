#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

#[cfg(feature = "ssr")]
mod server {
    use axum::body::Body;
    use axum::extract::{FromRef, State};
    use axum::http::Request;
    use axum::response::IntoResponse;
    use axum::routing::post;
    use leptos::prelude::*;
    use leptos_axum::{LeptosRoutes, generate_route_list, handle_server_fns_with_context};
    use qalaa_core::secret::Secret;
    use qalaa_web::{App, shell};

    #[derive(Clone)]
    struct AppState {
        leptos: LeptosOptions,
        pool: sqlx::PgPool,
    }

    impl FromRef<AppState> for LeptosOptions {
        fn from_ref(s: &AppState) -> Self {
            s.leptos.clone()
        }
    }

    async fn server_fns(State(state): State<AppState>, req: Request<Body>) -> impl IntoResponse {
        let pool = state.pool.clone();
        handle_server_fns_with_context(move || provide_context(pool.clone()), req).await
    }

    pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
        tracing_subscriber::fmt::init();

        let url = Secret::load("QALAA_DATABASE_URL")?;
        let pool = qalaa_core::db::connect(&url).await?;
        qalaa_core::db::migrate(&pool).await?;

        // Loopback by default: phase 0 has no login yet, so it must not face a network.
        let addr = std::env::var("QALAA_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into());
        let conf = get_configuration(None).ok();
        let mut leptos = conf
            .map(|c| c.leptos_options)
            .unwrap_or_else(|| LeptosOptions::builder().output_name("qalaa-web").build());
        leptos.site_addr = addr.parse()?;

        let routes = generate_route_list(App);
        let state = AppState {
            leptos: leptos.clone(),
            pool: pool.clone(),
        };
        let app = axum::Router::new()
            .route("/api/{*fn_name}", post(server_fns))
            .leptos_routes_with_context(&state, routes, move || provide_context(pool.clone()), {
                let o = leptos.clone();
                move || shell(o.clone())
            })
            .fallback(leptos_axum::file_and_error_handler::<AppState, _>(shell))
            .with_state(state);

        tracing::info!("listening on {}", leptos.site_addr);
        let listener = tokio::net::TcpListener::bind(leptos.site_addr).await?;
        axum::serve(listener, app).await?;
        Ok(())
    }
}

#[cfg(feature = "ssr")]
#[tokio::main]
async fn main() {
    if let Err(e) = server::run().await {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "ssr"))]
fn main() {}
