//! Monitoring, alerts, status page and outgoing notices.

pub(in crate::web) mod activity;
pub(in crate::web) mod alerts;
pub(in crate::web) mod alerts_page;
pub(in crate::web) mod monitor_notify;
pub(in crate::web) mod monitor_worker;
pub(in crate::web) mod monitoring_pages;
pub(in crate::web) mod outgoing;
pub(in crate::web) mod sparkline;
pub(in crate::web) mod status;
pub(in crate::web) mod usage;

use axum::Router;
use axum::routing::{get, post};

use crate::web::AppState;

pub(in crate::web) fn routes() -> Router<AppState> {
    Router::new()
        .route("/activity", get(activity::get))
        .route("/activity.csv", get(activity::csv_get))
        .route("/alerts", get(alerts_page::get))
        .route("/alerts/test", post(alerts_page::test_post))
        .route("/alerts/webhook", post(alerts_page::webhook_post))
        .route("/alerts/webhook/test", post(alerts_page::webhook_test_post))
        .route(
            "/alerts/webhook/delete",
            post(alerts_page::webhook_delete_post),
        )
        .route("/alerts/channels/{kind}", post(alerts_page::channel_post))
        .route(
            "/alerts/channels/{kind}/test",
            post(alerts_page::channel_test_post),
        )
        .route(
            "/alerts/channels/{kind}/delete",
            post(alerts_page::channel_delete_post),
        )
        .route("/monitoring", get(monitoring_pages::overview_get))
        .route(
            "/monitoring/rules",
            get(monitoring_pages::rules_get).post(monitoring_pages::rules_add_post),
        )
        .route(
            "/monitoring/rules/{id}/toggle",
            post(monitoring_pages::rule_toggle_post),
        )
        .route(
            "/monitoring/rules/{id}/delete",
            post(monitoring_pages::rule_delete_post),
        )
        .route("/monitoring/history", get(monitoring_pages::history_get))
        .route("/monitoring/mutes", post(monitoring_pages::mute_post))
        .route(
            "/monitoring/mutes/{id}/delete",
            post(monitoring_pages::unmute_post),
        )
        .route("/monitoring/usage", get(usage::ranking_get))
        .route("/apps/{id}/usage", get(usage::app_get))
        .route(
            "/integrations/webhooks",
            get(outgoing::get).post(outgoing::add_post),
        )
        .route(
            "/integrations/webhooks/{id}/edit",
            post(outgoing::edit_post),
        )
        .route(
            "/integrations/webhooks/{id}/test",
            post(outgoing::test_post),
        )
        .route(
            "/integrations/webhooks/{id}/delete",
            post(outgoing::delete_post),
        )
        .route(
            "/integrations/webhooks/deliveries/{id}/resend",
            post(outgoing::resend_post),
        )
        .route("/status", get(status::admin_get).post(status::admin_post))
}
