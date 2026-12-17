//! Alert rules: the data, the form validation and the state machine. `step` decides, for
//! one rule and one target, whether this round fires an alert, resolves it or does
//! nothing. It has no clock and no database, so every case is a plain test.

use uuid::Uuid;

use super::RULE_METRICS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Gt,
    Lt,
}

impl Op {
    pub fn as_str(self) -> &'static str {
        match self {
            Op::Gt => "gt",
            Op::Lt => "lt",
        }
    }

    pub fn parse(s: &str) -> Option<Op> {
        match s {
            "gt" => Some(Op::Gt),
            "lt" => Some(Op::Lt),
            _ => None,
        }
    }

    pub fn breached(self, value: f64, threshold: f64) -> bool {
        match self {
            Op::Gt => value > threshold,
            Op::Lt => value < threshold,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s {
            "warning" => Some(Severity::Warning),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

/// One measurement of the current round, ready to be checked against the rules.
#[derive(Debug, Clone)]
pub struct Obs {
    pub target: String,
    /// Human text for the target, for example `srv-1 / disk /`.
    pub label: String,
    pub metric: &'static str,
    pub value: f64,
    pub server_id: Uuid,
    pub app_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub id: Uuid,
    pub metric: String,
    pub op: Op,
    pub threshold: f64,
    pub for_secs: i64,
    pub severity: Severity,
    pub cooldown_secs: i64,
    pub server_id: Option<Uuid>,
    pub app_id: Option<Uuid>,
    pub enabled: bool,
}

impl Rule {
    /// The rule watches this metric and the observation is inside its scope.
    pub fn applies(&self, o: &Obs) -> bool {
        self.enabled
            && self.metric == o.metric
            && self.server_id.is_none_or(|s| s == o.server_id)
            && self.app_id.is_none_or(|a| Some(a) == o.app_id)
    }
}

/// Where one (rule, target) pair stands. Times are unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct State {
    pub breach_since: Option<i64>,
    pub firing: bool,
    pub last_fired_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Nothing,
    Fire,
    Resolve,
}

/// `value` is `None` when this round measured nothing for the target (for example the
/// server could not be reached): the state then stays as it was, so a silent target never
/// resolves an alert by accident.
///
/// - A breach must last `for_secs` before the alert fires.
/// - It fires once. While it stays firing nothing more is sent.
/// - It resolves once, when the value is back inside the limit.
/// - Right after an alert, the same rule and target may not fire again before the
///   cooldown ends. The breach keeps counting, so it fires as soon as the cooldown is over.
pub fn step(rule: &Rule, state: State, value: Option<f64>, now: i64) -> (State, Decision) {
    let Some(value) = value else {
        return (state, Decision::Nothing);
    };
    if !rule.op.breached(value, rule.threshold) {
        let next = State {
            breach_since: None,
            firing: false,
            ..state
        };
        let d = if state.firing {
            Decision::Resolve
        } else {
            Decision::Nothing
        };
        return (next, d);
    }
    let since = state.breach_since.unwrap_or(now);
    let mut next = State {
        breach_since: Some(since),
        ..state
    };
    if state.firing {
        return (next, Decision::Nothing);
    }
    let long_enough = now - since >= rule.for_secs;
    let cooled = state
        .last_fired_at
        .is_none_or(|t| now - t >= rule.cooldown_secs);
    if long_enough && cooled {
        next.firing = true;
        next.last_fired_at = Some(now);
        return (next, Decision::Fire);
    }
    (next, Decision::Nothing)
}

// ---- the rules form --------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct NewRule {
    pub metric: String,
    pub op: Op,
    pub threshold: f64,
    pub for_secs: i64,
    pub severity: Severity,
    pub cooldown_secs: i64,
    pub server_id: Option<Uuid>,
    pub app_id: Option<Uuid>,
}

/// What the form said, as typed.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct RuleForm {
    pub metric: String,
    pub op: String,
    pub threshold: String,
    pub for_minutes: String,
    pub severity: String,
    pub cooldown_minutes: String,
    /// `all`, `server:<uuid>` or `app:<uuid>`.
    pub scope: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleError {
    Metric,
    Op,
    Threshold,
    Duration,
    Severity,
    Cooldown,
    Scope,
}

impl RuleError {
    /// Translation key of the message.
    pub fn key(self) -> &'static str {
        match self {
            RuleError::Metric => "monitoring.invalid.metric",
            RuleError::Op => "monitoring.invalid.op",
            RuleError::Threshold => "monitoring.invalid.threshold",
            RuleError::Duration => "monitoring.invalid.duration",
            RuleError::Severity => "monitoring.invalid.severity",
            RuleError::Cooldown => "monitoring.invalid.cooldown",
            RuleError::Scope => "monitoring.invalid.scope",
        }
    }
}

fn minutes(s: &str, max_minutes: i64) -> Option<i64> {
    let m: i64 = s.trim().parse().ok()?;
    (0..=max_minutes).contains(&m).then_some(m * 60)
}

pub fn validate_rule(f: &RuleForm) -> Result<NewRule, RuleError> {
    let metric = f.metric.trim();
    if !RULE_METRICS.contains(&metric) {
        return Err(RuleError::Metric);
    }
    let op = Op::parse(f.op.trim()).ok_or(RuleError::Op)?;
    let threshold: f64 = f
        .threshold
        .trim()
        .parse()
        .map_err(|_| RuleError::Threshold)?;
    if !threshold.is_finite() || threshold.abs() > 1_000_000.0 {
        return Err(RuleError::Threshold);
    }
    let for_secs = minutes(&f.for_minutes, 1440).ok_or(RuleError::Duration)?;
    let severity = Severity::parse(f.severity.trim()).ok_or(RuleError::Severity)?;
    let cooldown_secs = minutes(&f.cooldown_minutes, 10_080).ok_or(RuleError::Cooldown)?;
    let (server_id, app_id) = match f.scope.trim().split_once(':') {
        None if f.scope.trim() == "all" => (None, None),
        Some(("server", id)) => (
            Some(Uuid::parse_str(id).map_err(|_| RuleError::Scope)?),
            None,
        ),
        Some(("app", id)) => (
            None,
            Some(Uuid::parse_str(id).map_err(|_| RuleError::Scope)?),
        ),
        _ => return Err(RuleError::Scope),
    };
    Ok(NewRule {
        metric: metric.to_owned(),
        op,
        threshold,
        for_secs,
        severity,
        cooldown_secs,
        server_id,
        app_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(for_secs: i64, cooldown: i64) -> Rule {
        Rule {
            id: Uuid::nil(),
            metric: "mem_pct".into(),
            op: Op::Gt,
            threshold: 90.0,
            for_secs,
            severity: Severity::Warning,
            cooldown_secs: cooldown,
            server_id: None,
            app_id: None,
            enabled: true,
        }
    }

    /// Feeds (time, value) pairs and returns what was decided at each.
    fn run(r: &Rule, points: &[(i64, Option<f64>)]) -> Vec<Decision> {
        let mut s = State::default();
        points
            .iter()
            .map(|(t, v)| {
                let (n, d) = step(r, s, *v, *t);
                s = n;
                d
            })
            .collect()
    }

    use Decision::{Fire, Nothing, Resolve};

    #[test]
    fn a_breach_fires_only_after_the_duration() {
        let r = rule(300, 0);
        let d = run(
            &r,
            &[
                (0, Some(95.0)),
                (60, Some(95.0)),
                (299, Some(95.0)),
                (300, Some(95.0)),
                (360, Some(95.0)),
            ],
        );
        assert_eq!(d, [Nothing, Nothing, Nothing, Fire, Nothing]);
    }

    #[test]
    fn a_dip_inside_the_duration_restarts_the_clock() {
        let r = rule(300, 0);
        let d = run(
            &r,
            &[
                (0, Some(95.0)),
                (200, Some(50.0)),
                (250, Some(95.0)),
                (500, Some(95.0)),
                (550, Some(95.0)),
            ],
        );
        assert_eq!(d, [Nothing, Nothing, Nothing, Nothing, Fire]);
    }

    #[test]
    fn it_fires_once_and_resolves_once() {
        let r = rule(0, 0);
        let d = run(
            &r,
            &[
                (0, Some(95.0)),
                (60, Some(96.0)),
                (120, Some(97.0)),
                (180, Some(10.0)),
                (240, Some(10.0)),
            ],
        );
        assert_eq!(d, [Fire, Nothing, Nothing, Resolve, Nothing]);
    }

    #[test]
    fn a_target_that_reports_nothing_keeps_its_state() {
        let r = rule(0, 0);
        let d = run(
            &r,
            &[(0, Some(95.0)), (60, None), (120, None), (180, Some(5.0))],
        );
        assert_eq!(d, [Fire, Nothing, Nothing, Resolve]);
    }

    #[test]
    fn the_cooldown_holds_back_a_quick_second_alert() {
        let r = rule(0, 1800);
        let d = run(
            &r,
            &[
                (0, Some(95.0)),
                (60, Some(10.0)),
                (120, Some(95.0)),
                (1799, Some(95.0)),
                (1800, Some(95.0)),
                (1860, Some(95.0)),
            ],
        );
        // Fires at 0, resolves at 60, the breach at 120 waits for the cooldown (until 1800).
        assert_eq!(d, [Fire, Resolve, Nothing, Nothing, Fire, Nothing]);
    }

    #[test]
    fn a_held_back_breach_that_ends_never_alerts() {
        let r = rule(0, 1800);
        let d = run(
            &r,
            &[
                (0, Some(95.0)),
                (60, Some(10.0)),
                (120, Some(95.0)),
                (180, Some(10.0)),
            ],
        );
        assert_eq!(
            d,
            [Fire, Resolve, Nothing, Nothing],
            "no resolve without a fire"
        );
    }

    #[test]
    fn lower_than_rules_fire_below_the_limit() {
        let mut r = rule(120, 0);
        r.metric = "app_health_ok".into();
        r.op = Op::Lt;
        r.threshold = 1.0;
        let d = run(
            &r,
            &[
                (0, Some(0.0)),
                (60, Some(0.0)),
                (120, Some(0.0)),
                (180, Some(1.0)),
            ],
        );
        assert_eq!(d, [Nothing, Nothing, Fire, Resolve]);
    }

    #[test]
    fn the_limit_itself_is_not_a_breach() {
        let r = rule(0, 0);
        assert_eq!(run(&r, &[(0, Some(90.0))]), [Nothing]);
    }

    fn obs(metric: &'static str, server: Uuid, app: Option<Uuid>) -> Obs {
        Obs {
            target: "t".into(),
            label: "l".into(),
            metric,
            value: 1.0,
            server_id: server,
            app_id: app,
        }
    }

    #[test]
    fn scope_and_enabled_decide_which_rules_apply() {
        let (s1, s2, a1) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let mut r = rule(0, 0);
        assert!(r.applies(&obs("mem_pct", s1, None)));
        assert!(!r.applies(&obs("cpu_pct", s1, None)), "another metric");
        r.server_id = Some(s1);
        assert!(r.applies(&obs("mem_pct", s1, None)));
        assert!(!r.applies(&obs("mem_pct", s2, None)));
        r.server_id = None;
        r.app_id = Some(a1);
        assert!(r.applies(&obs("mem_pct", s1, Some(a1))));
        assert!(!r.applies(&obs("mem_pct", s1, None)));
        r.enabled = false;
        assert!(!r.applies(&obs("mem_pct", s1, Some(a1))));
    }

    #[test]
    fn every_rule_message_is_translated() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        let all = [
            RuleError::Metric,
            RuleError::Op,
            RuleError::Threshold,
            RuleError::Duration,
            RuleError::Severity,
            RuleError::Cooldown,
            RuleError::Scope,
        ];
        for e in all {
            assert!(
                ar.contains_key(e.key()) && en.contains_key(e.key()),
                "{e:?}"
            );
        }
        for s in ["warning", "critical"] {
            let k = format!("severity.{s}");
            assert!(ar.contains_key(&k) && en.contains_key(&k));
        }
        for o in ["gt", "lt"] {
            let k = format!("monitoring.op.{o}");
            assert!(ar.contains_key(&k) && en.contains_key(&k));
        }
    }

    fn form() -> RuleForm {
        RuleForm {
            metric: "cpu_pct".into(),
            op: "gt".into(),
            threshold: "85.5".into(),
            for_minutes: "10".into(),
            severity: "critical".into(),
            cooldown_minutes: "30".into(),
            scope: "all".into(),
        }
    }

    #[test]
    fn a_good_form_becomes_a_rule() {
        let r = validate_rule(&form()).unwrap();
        assert_eq!(r.for_secs, 600);
        assert_eq!(r.cooldown_secs, 1800);
        assert!((r.threshold - 85.5).abs() < f64::EPSILON);
        assert_eq!((r.server_id, r.app_id), (None, None));
        let id = Uuid::from_u128(9);
        let mut f = form();
        f.scope = format!("server:{id}");
        assert_eq!(validate_rule(&f).unwrap().server_id, Some(id));
        f.scope = format!("app:{id}");
        assert_eq!(validate_rule(&f).unwrap().app_id, Some(id));
    }

    #[test]
    fn load_and_inode_metrics_can_be_watched() {
        for metric in ["load_per_core", "inode_pct"] {
            let mut f = form();
            f.metric = metric.into();
            assert_eq!(validate_rule(&f).unwrap().metric, metric);
        }
    }

    #[test]
    fn bad_forms_are_refused_with_their_own_reason() {
        type Change = Box<dyn Fn(&mut RuleForm)>;
        let cases: Vec<(Change, RuleError)> = vec![
            (Box::new(|f| f.metric = "load1".into()), RuleError::Metric),
            (Box::new(|f| f.op = "eq".into()), RuleError::Op),
            (
                Box::new(|f| f.threshold = "NaN".into()),
                RuleError::Threshold,
            ),
            (Box::new(|f| f.threshold = "x".into()), RuleError::Threshold),
            (
                Box::new(|f| f.for_minutes = "-1".into()),
                RuleError::Duration,
            ),
            (
                Box::new(|f| f.for_minutes = "1441".into()),
                RuleError::Duration,
            ),
            (
                Box::new(|f| f.severity = "info".into()),
                RuleError::Severity,
            ),
            (
                Box::new(|f| f.cooldown_minutes = "10081".into()),
                RuleError::Cooldown,
            ),
            (
                Box::new(|f| f.scope = "server:nope".into()),
                RuleError::Scope,
            ),
            (
                Box::new(|f| f.scope = "everything".into()),
                RuleError::Scope,
            ),
        ];
        for (change, want) in cases {
            let mut f = form();
            change(&mut f);
            assert_eq!(validate_rule(&f), Err(want), "{want:?}");
        }
    }
}
