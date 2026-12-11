//! Owner appearance settings. Every value is validated here and reaches the stylesheet
//! only as a `#rrggbb` color or as one of a few fixed words, never as free text.

/// Page backgrounds the accent must stand out from (WCAG 1.4.11, 3:1). Dark is the card
/// color, the lighter of the two dark surfaces; light is the page color.
pub const DARK_SURFACE: &str = "#171e26";
pub const LIGHT_BG: &str = "#f7f8fa";

pub const DEFAULT_ACCENT: &str = "#2f6fdb";
const MIN_CONTRAST: f64 = 3.0;
pub const NAME_MAX_CHARS: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Auto,
    Light,
    Dark,
}

impl Theme {
    pub fn as_str(self) -> &'static str {
        match self {
            Theme::Auto => "auto",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Theme::Auto),
            "light" => Some(Theme::Light),
            "dark" => Some(Theme::Dark),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Density {
    Comfortable,
    Compact,
}

impl Density {
    pub fn as_str(self) -> &'static str {
        match self {
            Density::Comfortable => "comfortable",
            Density::Compact => "compact",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "comfortable" => Some(Density::Comfortable),
            "compact" => Some(Density::Compact),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppearanceError {
    Accent,
    Contrast,
    Theme,
    Density,
    Name,
}

impl AppearanceError {
    /// The translation key shown to the Owner.
    pub fn key(self) -> &'static str {
        match self {
            AppearanceError::Accent => "appearance.err.accent",
            AppearanceError::Contrast => "appearance.err.contrast",
            AppearanceError::Theme => "appearance.err.theme",
            AppearanceError::Density => "appearance.err.density",
            AppearanceError::Name => "appearance.err.name",
        }
    }
}

/// A validated set of settings. Build one only through `Appearance::new`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appearance {
    accent: String,
    pub theme: Theme,
    pub density: Density,
    name: String,
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            accent: DEFAULT_ACCENT.to_owned(),
            theme: Theme::Auto,
            density: Density::Comfortable,
            name: String::new(),
        }
    }
}

/// `#rrggbb` only (any case). Short forms, names, `rgb()` and anything else are refused.
pub fn parse_hex(s: &str) -> Option<[u8; 3]> {
    let h = s.strip_prefix('#')?;
    if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let v = u32::from_str_radix(h, 16).ok()?;
    Some([(v >> 16) as u8, (v >> 8) as u8, v as u8])
}

fn channel(c: u8) -> f64 {
    let s = f64::from(c) / 255.0;
    if s <= 0.039_28 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

fn luminance(rgb: [u8; 3]) -> f64 {
    0.2126 * channel(rgb[0]) + 0.7152 * channel(rgb[1]) + 0.0722 * channel(rgb[2])
}

/// WCAG contrast ratio, 1.0 to 21.0.
pub fn contrast(a: [u8; 3], b: [u8; 3]) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// The text color on top of the accent: whichever of white and black reads better. The
/// better of the two is always at least 4.5:1, so button text passes AA for any accent.
pub fn ink(accent: [u8; 3]) -> &'static str {
    if contrast(accent, [255, 255, 255]) >= contrast(accent, [0, 0, 0]) {
        "#ffffff"
    } else {
        "#000000"
    }
}

impl Appearance {
    pub fn new(
        accent: &str,
        theme: &str,
        density: &str,
        name: &str,
    ) -> Result<Self, AppearanceError> {
        let rgb = parse_hex(accent.trim()).ok_or(AppearanceError::Accent)?;
        let dark = parse_hex(DARK_SURFACE).ok_or(AppearanceError::Accent)?;
        let light = parse_hex(LIGHT_BG).ok_or(AppearanceError::Accent)?;
        if contrast(rgb, dark) < MIN_CONTRAST || contrast(rgb, light) < MIN_CONTRAST {
            return Err(AppearanceError::Contrast);
        }
        let theme = Theme::parse(theme).ok_or(AppearanceError::Theme)?;
        let density = Density::parse(density).ok_or(AppearanceError::Density)?;
        let name = name.trim();
        if name.chars().count() > NAME_MAX_CHARS || name.chars().any(char::is_control) {
            return Err(AppearanceError::Name);
        }
        Ok(Self {
            accent: accent.trim().to_ascii_lowercase(),
            theme,
            density,
            name: name.to_owned(),
        })
    }

    /// Always `#rrggbb`, lower case.
    pub fn accent(&self) -> &str {
        &self.accent
    }

    /// Plain text, possibly empty (then the product name is shown). Escape before output.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `#ffffff` or `#000000`.
    pub fn accent_ink(&self) -> &'static str {
        ink(parse_hex(&self.accent).unwrap_or([0, 0, 0]))
    }
}

#[cfg(feature = "db")]
pub async fn load(pool: &sqlx::PgPool) -> Result<Appearance, sqlx::Error> {
    use sqlx::Row;
    let row =
        sqlx::query("SELECT accent, theme, density, panel_name FROM appearance WHERE singleton")
            .fetch_optional(pool)
            .await?;
    let Some(r) = row else {
        return Ok(Appearance::default());
    };
    let (accent, theme, density, name): (String, String, String, String) = (
        r.try_get("accent")?,
        r.try_get("theme")?,
        r.try_get("density")?,
        r.try_get("panel_name")?,
    );
    // A row that no longer passes the rules (hand edit) falls back to the defaults.
    Ok(Appearance::new(&accent, &theme, &density, &name).unwrap_or_default())
}

#[cfg(feature = "db")]
pub async fn save(pool: &sqlx::PgPool, a: &Appearance) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO appearance (singleton, accent, theme, density, panel_name)
         VALUES (true, $1, $2, $3, $4)
         ON CONFLICT (singleton) DO UPDATE
           SET accent = EXCLUDED.accent, theme = EXCLUDED.theme, density = EXCLUDED.density,
               panel_name = EXCLUDED.panel_name, updated_at = now()",
    )
    .bind(a.accent())
    .bind(a.theme.as_str())
    .bind(a.density.as_str())
    .bind(a.name())
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(accent: &str) -> Result<Appearance, AppearanceError> {
        Appearance::new(accent, "auto", "comfortable", "")
    }

    #[test]
    fn the_default_accent_passes_its_own_rules() {
        assert!(ok(DEFAULT_ACCENT).is_ok());
        assert_eq!(Appearance::default().accent(), DEFAULT_ACCENT);
    }

    #[test]
    fn bad_hex_and_injection_attempts_are_refused() {
        for bad in [
            "red;}",
            "#fff",
            "#2f6fdbb",
            "#2f6fdg",
            "2f6fdb",
            "red",
            "rgb(1,2,3)",
            "#2f6fdb;}body{display:none",
            "#2f6fdb\"",
            "",
            "#",
            "url(x)",
        ] {
            assert_eq!(ok(bad), Err(AppearanceError::Accent), "{bad}");
        }
    }

    #[test]
    fn accents_too_pale_or_too_dark_for_either_theme_are_refused() {
        assert_eq!(ok("#ffffff"), Err(AppearanceError::Contrast));
        assert_eq!(ok("#ffff00"), Err(AppearanceError::Contrast));
        assert_eq!(ok("#000000"), Err(AppearanceError::Contrast));
        assert_eq!(ok("#101010"), Err(AppearanceError::Contrast));
    }

    #[test]
    fn upper_case_is_stored_lower_case() {
        assert_eq!(ok("#2F6FDB").unwrap().accent(), "#2f6fdb");
    }

    #[test]
    fn theme_and_density_are_fixed_words() {
        let bad_theme = Appearance::new(DEFAULT_ACCENT, "blue", "comfortable", "");
        assert_eq!(bad_theme, Err(AppearanceError::Theme));
        let bad_density = Appearance::new(DEFAULT_ACCENT, "dark", "tight;}", "");
        assert_eq!(bad_density, Err(AppearanceError::Density));
        let a = Appearance::new(DEFAULT_ACCENT, "dark", "compact", "").unwrap();
        assert_eq!((a.theme, a.density), (Theme::Dark, Density::Compact));
    }

    #[test]
    fn the_name_is_plain_text_up_to_forty_characters() {
        let long = "x".repeat(41);
        let r = Appearance::new(DEFAULT_ACCENT, "auto", "comfortable", &long);
        assert_eq!(r, Err(AppearanceError::Name));
        let exact = "ق".repeat(40);
        assert!(Appearance::new(DEFAULT_ACCENT, "auto", "comfortable", &exact).is_ok());
        let ctl = Appearance::new(DEFAULT_ACCENT, "auto", "comfortable", "a\nb");
        assert_eq!(ctl, Err(AppearanceError::Name));
        let a =
            Appearance::new(DEFAULT_ACCENT, "auto", "comfortable", "  My <b>panel</b> ").unwrap();
        assert_eq!(a.name(), "My <b>panel</b>");
    }

    #[test]
    fn text_on_the_accent_always_reads_at_aa() {
        for hex in [
            "#2f6fdb", "#c2410c", "#0f766e", "#7c3aed", "#6b7280", "#db2777",
        ] {
            let rgb = parse_hex(hex).unwrap();
            let ink_rgb = parse_hex(ink(rgb)).unwrap();
            assert!(contrast(rgb, ink_rgb) >= 4.5, "{hex}");
        }
    }
}
