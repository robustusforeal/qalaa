//! Audit action names. Kept apart from UI text on purpose.

pub const SETUP_OWNER: &str = "setup.owner_created";
pub const LOGIN_SUCCESS: &str = "login.success";
pub const LOGIN_FAILURE: &str = "login.failure";
pub const LOGIN_RATE_LIMITED: &str = "login.rate_limited";
pub const LOGOUT: &str = "logout";
pub const TOTP_ENROL: &str = "2fa.enrol";
pub const INVITE_CREATE: &str = "user.invite";
pub const INVITE_ACCEPT: &str = "user.invite_accept";
pub const ROLE_CHANGE: &str = "user.role_change";
pub const SERVER_ADD: &str = "server.add";
pub const SERVER_REMOVE: &str = "server.remove";
pub const APP_CREATE: &str = "app.create";
pub const DEPLOY_START: &str = "deploy.start";
pub const DEPLOY_FINISH: &str = "deploy.finish";
pub const ROLLBACK_START: &str = "rollback.start";
pub const ROLLBACK_FINISH: &str = "rollback.finish";
pub const SECRET_SET: &str = "app.secret_set";
pub const SECRET_DELETE: &str = "app.secret_delete";
pub const ALERT_SENT: &str = "alert.sent";
pub const ALERT_FAILED: &str = "alert.failed";
pub const ALERT_TEST: &str = "alert.test";
pub const DOMAIN_ADD: &str = "domain.add";
pub const DOMAIN_REMOVE: &str = "domain.remove";
pub const DOMAIN_VERIFY: &str = "domain.verify";
pub const PROXY_APPLY: &str = "proxy.apply";
pub const AUTHZ_DENIED: &str = "authz.denied";
