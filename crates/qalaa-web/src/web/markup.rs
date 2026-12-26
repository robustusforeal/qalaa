//! Markup with escaping checked by the compiler. `Markup` is text that is safe to send:
//! it comes from [`html!`](crate::html), from `esc`, or from `Markup::trusted`.

use std::fmt;

/// A piece of markup. Every `String` needs `esc` before it can be part of one.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct Markup(String);

impl Markup {
    /// Markup built elsewhere, taken as it is. Never pass it text a person wrote.
    pub fn trusted(markup: impl Into<String>) -> Markup {
        Markup(markup.into())
    }

    pub fn push(&mut self, more: impl Safe) {
        use fmt::Write;
        let _ = write!(self.0, "{more}");
    }
}

/// Reading markup as text is free; only the way back needs `trusted`.
impl std::ops::Deref for Markup {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<Markup> for String {
    fn from(html: Markup) -> String {
        html.0
    }
}

impl fmt::Display for Markup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::ops::Add<&Markup> for Markup {
    type Output = Markup;

    fn add(mut self, more: &Markup) -> Markup {
        self.0.push_str(&more.0);
        self
    }
}

impl Markup {
    /// The parts with fixed text between them.
    pub fn join(parts: &[Markup], between: &'static str) -> Markup {
        let parts: Vec<&str> = parts.iter().map(|p| &**p).collect();
        Markup(parts.join(between))
    }
}

impl FromIterator<Markup> for Markup {
    fn from_iter<I: IntoIterator<Item = Markup>>(parts: I) -> Self {
        Markup(parts.into_iter().map(|p| p.0).collect())
    }
}

/// What [`html!`](crate::html) accepts: markup, and values that cannot hold any.
/// `String` and borrowed `str` are left out on purpose.
pub trait Safe: fmt::Display {}

macro_rules! safe {
    ($($t:ty)*) => { $(impl Safe for $t {})* };
}
safe!(Markup u8 u16 u32 u64 usize i8 i16 i32 i64 isize f32 f64 bool uuid::Uuid);

/// Text written in the source cannot carry what a person typed.
impl Safe for &'static str {}

impl<T: Safe + ?Sized> Safe for &T {}

#[doc(hidden)]
pub fn safe<T: Safe>(value: &T) -> &T {
    value
}

/// `format!` for markup: every argument must be [`Safe`], and a `{name}` in the text must be
/// given as an argument, so no variable reaches the page without passing the check.
///
/// ```
/// use qalaa_web::{html, web::esc};
/// let name = "<b>";
/// assert_eq!(html!("<p>{}</p>", esc(name)).to_string(), "<p>&lt;b&gt;</p>");
/// ```
///
/// ```compile_fail
/// let name = String::from("<b>");
/// qalaa_web::html!("<p>{}</p>", name);
/// ```
///
/// ```compile_fail
/// let name = String::from("<b>");
/// qalaa_web::html!("<p>{name}</p>");
/// ```
#[macro_export]
macro_rules! html {
    ($text:literal $(, $($args:tt)*)?) => {
        $crate::html!(@ $text [] $($($args)*)?)
    };
    (@ $text:literal [$($done:tt)*]) => {
        // `concat!` turns off `{name}` capture.
        $crate::web::Markup::trusted(format!(concat!($text), $($done)*))
    };
    (@ $text:literal [$($done:tt)*] $name:ident = $value:expr $(, $($rest:tt)*)?) => {
        $crate::html!(@ $text [$($done)* $name = $crate::web::safe(&$value),] $($($rest)*)?)
    };
    (@ $text:literal [$($done:tt)*] $value:expr $(, $($rest:tt)*)?) => {
        $crate::html!(@ $text [$($done)* $crate::web::safe(&$value),] $($($rest)*)?)
    };
}
