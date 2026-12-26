//! The one inline stylesheet. Colors are custom properties: a light set, a dark set that
//! applies by the device setting (`auto`) or by `data-theme`, and the Owner's accent.
//! Type sizes (`--fs-*`) and spacing (`--sp-*`, and `--spb-*` which `--d` scales) are tokens
//! too, so the rules below carry no raw `rem` for a size or a gap.
//! Only `#rrggbb` values from `Appearance` and fixed literals below enter the text.

use qalaa_core::appearance::Appearance;
use qalaa_core::i18n::LOCALES;

pub const LIGHT: [(&str, &str); 11] = [
    ("bg", "#f7f8fa"),
    ("surface", "#ffffff"),
    ("text", "#1a1f26"),
    ("muted", "#4f5a68"),
    ("border", "#c9d1db"),
    ("line", "#697585"),
    ("link", "#1d4fb8"),
    ("focus", "#8a5a00"),
    ("danger", "#b42318"),
    ("warn", "#8a5a00"),
    ("ok", "#0a7d33"),
];

pub const DARK: [(&str, &str); 11] = [
    ("bg", "#0f1419"),
    ("surface", "#171e26"),
    ("text", "#e6e9ee"),
    ("muted", "#a3adba"),
    ("border", "#2a3340"),
    ("line", "#6f7b8a"),
    ("link", "#7db8ff"),
    ("focus", "#ffd166"),
    ("danger", "#ff8a80"),
    ("warn", "#e0a030"),
    ("ok", "#5fd38d"),
];

fn tokens(set: &[(&str, &str)], scheme: &str) -> String {
    let mut s = String::new();
    for (k, v) in set {
        s.push_str(&format!("--{k}:{v};"));
    }
    s.push_str(&format!("color-scheme:{scheme};"));
    s
}

/// The type and spacing scale. `--sp-*` is a plain step; `--spb-*` is the same step times
/// `--d`, for block-direction padding and margin, so compact density shortens the page.
const SCALE: &str = "\
--fs-xs:.8rem;--fs-sm:.875rem;--fs-base:1rem;--fs-md:1.15rem;--fs-lg:1.5rem;--fs-xl:1.75rem;\
--lh:1.6;--font:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;\
--sp-1:.25rem;--sp-2:.5rem;--sp-3:.75rem;--sp-4:1rem;--sp-5:1.5rem;--sp-6:2rem;--sp-7:3rem;\
--spb-1:calc(var(--sp-1)*var(--d));--spb-2:calc(var(--sp-2)*var(--d));\
--spb-3:calc(var(--sp-3)*var(--d));--spb-4:calc(var(--sp-4)*var(--d));\
--spb-5:calc(var(--sp-5)*var(--d));--spb-6:calc(var(--sp-6)*var(--d));\
--spb-7:calc(var(--sp-7)*var(--d));";

/// Arabic is set a little larger and more open, in fonts that every platform ships with
/// Arabic glyphs (no font files are served).
const ARABIC: &str = "html[lang=ar]{--fs-base:1.0625rem;--lh:1.85;\
--font:'Segoe UI',Tahoma,'Geeza Pro','Noto Sans Arabic','Noto Naskh Arabic',system-ui,sans-serif}";

/// One `html[lang=xx]` rule per interface language with its font stack, from the table of
/// languages, so a new language brings its typography with its row.
fn language_fonts() -> String {
    LOCALES
        .iter()
        .map(|i| format!("html[lang={}]{{--font:{}}}", i.code, i.font))
        .collect()
}

/// The token block shared by the panel and the public status page.
fn root_block(a: &Appearance) -> String {
    let light = tokens(&LIGHT, "light");
    let dark = tokens(&DARK, "dark");
    format!(
        ":root{{{light}--r:.5rem;--d:1;{SCALE}--accent:{accent};--accent-ink:{ink}}}\
         @media (prefers-color-scheme:dark){{:root:not([data-theme=light]){{{dark}}}}}\
         :root[data-theme=dark]{{{dark}}}\
         :root[data-density=compact]{{--d:.7}}{fonts}{ARABIC}",
        accent = a.accent(),
        ink = a.accent_ink(),
        fonts = language_fonts(),
    )
}

/// Rules both documents start from.
const BASE: &str = "\
*{box-sizing:border-box}\
body{margin:0;background:var(--bg);color:var(--text);font:var(--fs-base)/var(--lh) var(--font)}";

const RULES: &str = "\
main{max-inline-size:62rem;margin-inline:auto;padding:var(--spb-5) var(--sp-4) var(--sp-6)}\
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;\
gap:var(--sp-2) var(--sp-4);padding-block-end:var(--spb-3);border-block-end:1px solid var(--border)}\
.brand{margin:0;font-size:var(--fs-md);font-weight:700;color:var(--accent)}\
h1{font-size:var(--fs-xl);line-height:1.3;margin-block:var(--spb-5) var(--spb-4)}\
html[lang=ar] h1{line-height:1.6}\
h2,h3{font-size:var(--fs-md);margin-block:var(--spb-5) var(--spb-2)}\
.skip{position:absolute;inset-inline-start:.5rem;inset-block-start:-6rem;z-index:10;\
padding:var(--spb-3) var(--sp-4);background:var(--surface);color:var(--text);\
border:2px solid var(--focus);border-radius:var(--r)}\
.skip:focus{inset-block-start:.5rem}\
.req{color:var(--danger)}\
.ferr{display:block}\
.empty{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);\
padding:var(--spb-1) var(--sp-4) 0}\
.empty h2,.empty h3{margin-block:var(--spb-3) var(--spb-1)}\
p{margin-block:var(--spb-3)}\
a{color:var(--link)}\
nav{display:flex;flex-wrap:wrap;align-items:center;gap:var(--sp-1)}\
nav a{display:inline-flex;align-items:center;min-block-size:44px;padding-inline:var(--sp-3);\
border-radius:var(--r);color:var(--text);text-decoration:none}\
nav a:hover{background:var(--surface);text-decoration:underline}\
nav form{display:inline-flex;margin:0}\
:focus-visible{outline:3px solid var(--focus);outline-offset:2px}\
button{font:inherit;font-weight:600;cursor:pointer;min-block-size:44px;min-inline-size:44px;\
padding:var(--spb-2) var(--sp-4);border-radius:var(--r);border:1px solid var(--accent);\
background:var(--accent);color:var(--accent-ink)}\
button:hover{box-shadow:0 0 0 2px var(--border)}\
button:active{transform:translateY(1px)}\
button.quiet,nav button{background:transparent;color:var(--text);border-color:var(--line)}\
button.danger{background:transparent;color:var(--danger);border-color:var(--danger)}\
input,select,textarea{font:inherit;color:var(--text);background:var(--surface);min-block-size:44px;\
max-inline-size:100%;padding:var(--spb-2) var(--sp-3);border:1px solid var(--line);\
border-radius:var(--r)}\
input:not([type=checkbox]):not([type=radio]):not([type=color]):not([type=hidden]),select,textarea\
{inline-size:min(100%,28rem)}\
input[type=checkbox],input[type=radio]{min-block-size:0;inline-size:1.25rem;block-size:1.25rem;\
padding:0;accent-color:var(--accent);vertical-align:middle;margin-inline-end:var(--sp-2)}\
input[type=color]{padding:var(--spb-1) var(--sp-1);inline-size:4rem}\
label{font-weight:500}\
main>form{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);\
padding:var(--spb-1) var(--sp-4);margin-block:var(--spb-4)}\
fieldset{border:1px solid var(--border);border-radius:var(--r);margin:var(--spb-4) 0;\
padding:var(--spb-1) var(--sp-4) var(--spb-2);min-inline-size:0}\
legend{font-weight:600;padding-inline:var(--sp-2)}\
section{margin-block-start:var(--spb-5)}\
.err{color:var(--danger);font-weight:500}\
.banner{border-inline-start:4px solid var(--warn);padding:var(--spb-2) var(--sp-3);\
background:var(--surface);border-radius:var(--r)}\
.demo-banner{position:sticky;inset-block-start:0;z-index:10;text-align:center;font-weight:600;\
border-inline-start:0;border-block-end:3px solid var(--warn);border-radius:0}\
.scroll{overflow-x:auto;max-inline-size:100%}\
table{inline-size:100%;border-collapse:collapse;margin-block-start:var(--spb-4);background:var(--surface)}\
th,td{text-align:start;padding:var(--spb-2) var(--sp-3);border-block-end:1px solid var(--border)}\
th{color:var(--muted);font-size:var(--fs-sm);font-weight:600}\
td.mono,code{direction:ltr;unicode-bidi:isolate;font-family:ui-monospace,monospace;font-size:var(--fs-sm)}\
@media (max-width:40rem){.scroll>table{min-inline-size:36rem}}\
footer{margin-block-start:var(--spb-7);color:var(--muted);font-size:var(--fs-sm)}\
pre#term,pre#logs{direction:ltr;text-align:left;border:1px solid var(--line);\
padding:var(--spb-3) var(--sp-3);max-inline-size:100%;overflow:auto;white-space:pre;\
font-family:ui-monospace,monospace;font-size:var(--fs-sm);border-radius:var(--r)}\
pre#term{background:#05080b;color:#d8dee9;block-size:30em;outline:none}\
pre#logs{background:var(--surface);color:var(--text);max-block-size:30em}\
pre#term:focus{border-color:var(--accent);outline:3px solid var(--focus);outline-offset:2px}\
svg{color:var(--accent);vertical-align:middle}\
.srch{position:relative;margin:0;flex:1 1 14rem;max-inline-size:24rem}\
.srch input{inline-size:100%}\
#q-list{position:absolute;inset-inline:0;z-index:5;margin:var(--spb-1) 0 0;padding:var(--spb-1) var(--sp-1);\
list-style:none;background:var(--surface);border:1px solid var(--border);border-radius:var(--r);\
max-block-size:60vh;overflow-y:auto}\
#q-list a{display:block;padding:var(--spb-2) var(--sp-3);color:var(--text);text-decoration:none;\
border-radius:var(--r)}\
#q-list a:hover,#q-list a[aria-selected=true]{background:var(--bg);text-decoration:underline}\
#q-list .qh{padding:var(--spb-2) var(--sp-3) var(--spb-1);font-size:var(--fs-xs);font-weight:600;\
color:var(--muted)}\
#q-list .qe{padding:var(--spb-2) var(--sp-3);color:var(--muted)}\
.qn{font-weight:600}\
.qd{display:block;font-size:var(--fs-sm)}\
mark{background:transparent;color:inherit;text-decoration:underline;text-underline-offset:.2em}\
.nw{white-space:nowrap}\
.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:var(--sp-4);\
margin-block:var(--spb-4)}\
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);\
padding:var(--spb-4) var(--sp-4)}\
.card h2{margin:0;font-size:var(--fs-sm);font-weight:600}\
.card .big{margin:var(--spb-1) 0;font-size:var(--fs-lg);font-weight:700}\
.card .sub{margin:0;min-block-size:1.25rem;font-size:var(--fs-sm)}\
.attn{list-style:none;margin:0;padding:0}\
.attn-item{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;\
gap:var(--sp-2);padding-block:var(--spb-2);border-block-end:1px solid var(--border)}\
.attn-act{display:flex;align-items:center;gap:var(--sp-2)}\
.attn-act form{margin:0}\
.dot{display:inline-block;inline-size:.6rem;block-size:.6rem;border-radius:50%;background:var(--line)}\
.dot-up{background:var(--ok)}.dot-down{background:var(--danger)}\
.loads{min-inline-size:12rem}\
.ld{display:flex;align-items:center;gap:var(--sp-2);font-size:var(--fs-sm);white-space:nowrap}\
.ld-l{inline-size:3.6rem;color:var(--muted)}\
.ld-n{min-inline-size:3rem}\
.bar{display:inline-block;inline-size:4rem;block-size:.5rem;border-radius:.25rem;background:var(--border);overflow:hidden}\
.bar i{display:block;block-size:100%;background:var(--accent)}\
.qr{max-width:14rem;background:#fff;padding:var(--sp-2)}.chart{max-width:640px}\
.bar i.lv-warn,.ld-n.lv-warn{background:var(--warn)}.bar i.lv-crit,.ld-n.lv-crit{background:var(--danger)}\
.ld-n.lv-warn{background:none;color:var(--warn);font-weight:600}.ld-n.lv-crit{background:none;color:var(--danger);font-weight:700}\
.pager{display:flex;flex-wrap:wrap;gap:var(--sp-3)}\
.muted{color:var(--muted)}\
@media (max-width:60rem){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}}\
@media (max-width:30rem){.cards{grid-template-columns:minmax(0,1fr)}}\
.shell{display:flex;align-items:flex-start;min-block-size:100vh}\
.shell>main{flex:1 1 auto;min-inline-size:0}\
nav.side{flex:0 0 15rem;position:sticky;inset-block-start:0;max-block-size:100vh;overflow-y:auto;\
display:flex;flex-direction:column;flex-wrap:nowrap;align-items:stretch;justify-content:space-between;\
gap:var(--sp-2);padding:var(--spb-2) var(--sp-2);background:var(--surface);border-inline-end:1px solid var(--border);\
min-block-size:100vh}\
.side ul{list-style:none;margin:0;padding:0}\
.side .gh{margin:var(--spb-3) var(--sp-2) var(--spb-1);font-size:var(--fs-xs);font-weight:600;\
color:var(--muted)}\
html[lang=en] .side .gh{text-transform:uppercase;letter-spacing:.04em}\
.side a,.side button{display:flex;align-items:center;gap:var(--sp-3);inline-size:100%;min-block-size:44px;\
padding-inline:var(--sp-3);border:0;border-inline-start:3px solid transparent;border-radius:var(--r);\
background:transparent;color:var(--text);font:inherit;font-weight:500;text-align:start;\
text-decoration:none;cursor:pointer}\
.side a:hover,.side button:hover{background:var(--bg);box-shadow:none}\
.side a[aria-current=page]{background:var(--bg);font-weight:700;border-inline-start-color:var(--accent)}\
.side :focus-visible{outline-offset:-3px}\
.side [hidden]{display:none}\
.side .ic{flex:none}\
.side .out{margin:0}\
.side .badge{margin-inline-start:auto;min-inline-size:1.5rem;padding:0 var(--sp-2);border-radius:1rem;\
background:var(--accent);color:var(--accent-ink);font-size:var(--fs-xs);font-weight:700;text-align:center}\
.sr,html[data-side=min] .side .lbl{position:absolute;inline-size:1px;block-size:1px;overflow:hidden;\
clip-path:inset(50%);white-space:nowrap}\
html[data-side=min] nav.side{flex-basis:4rem}\
html[data-side=min] .side .gh{margin-block:var(--spb-1);border-block-start:1px solid var(--border)}\
html[data-side=min] .side .badge{position:absolute;margin:0;min-inline-size:0;padding:0 var(--sp-1);\
transform:translate(.9rem,-.8rem)}\
.side .fold-ic{transition:transform .15s}\
html[dir=rtl] .side .fold-ic{transform:scaleX(-1)}\
html[data-side=min] .side .fold-ic{transform:scaleX(-1)}\
html[dir=rtl][data-side=min] .side .fold-ic{transform:none}\
@media (max-width:40rem){.shell{flex-direction:column;align-items:stretch}\
nav.side{position:static;flex-basis:auto;max-block-size:none;min-block-size:0;border-inline-end:0;\
border-block-end:1px solid var(--border)}\
.side ul,.side #side-body{display:flex;flex-wrap:wrap}\
.side .grp{display:flex;flex-wrap:wrap;align-items:center}\
.side a,.side button{inline-size:auto}\
.side .fold{display:none}\
html[data-side=min] .side .lbl{position:static;inline-size:auto;block-size:auto;clip-path:none}}\
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}\
@media (forced-colors:active){\
.dot{border:2px solid CanvasText;background:Canvas}\
.dot-up{background:CanvasText}\
.bar{border:1px solid CanvasText;background:Canvas}\
.bar i,.bar i.lv-warn,.bar i.lv-crit{background:CanvasText}}";

/// The rules of the public status page: the same tokens and base, a narrow centred column.
const PUBLIC_RULES: &str = "\
body{max-inline-size:46rem;margin:var(--spb-6) auto;padding:0 var(--sp-4)}\
h1{font-size:var(--fs-xl);line-height:1.3}\
.m{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);\
padding:var(--spb-3) var(--sp-4);margin:var(--spb-3) 0}\
.up{color:var(--ok)}.down{color:var(--danger)}.unknown{color:var(--muted)}.s{font-weight:600}\
small{color:var(--muted);font-size:var(--fs-sm)}\
a{color:var(--link)}\
:focus-visible{outline:3px solid var(--focus);outline-offset:2px}";

/// The whole stylesheet for the chosen appearance.
pub fn stylesheet(a: &Appearance) -> String {
    format!("{}{BASE}{RULES}{}", root_block(a), bar_widths())
}

/// One class per whole percent for the load bars: the page policy refuses `style=`.
fn bar_widths() -> String {
    (0..=100)
        .map(|p| format!(".bar i.w{p}{{inline-size:{p}%}}"))
        .collect()
}

/// The stylesheet of the public status page, built from the same token block.
pub fn public_stylesheet(a: &Appearance) -> String {
    format!("{}{BASE}{PUBLIC_RULES}", root_block(a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qalaa_core::appearance::{DARK_SURFACE, LIGHT_BG, contrast, parse_hex};

    fn get(set: &[(&str, &'static str)], k: &str) -> [u8; 3] {
        let v = set.iter().find(|(n, _)| *n == k).map(|(_, v)| *v).unwrap();
        parse_hex(v).unwrap()
    }

    #[test]
    fn text_colors_reach_aa_on_both_backgrounds_in_both_themes() {
        for set in [&LIGHT, &DARK] {
            for bg in ["bg", "surface"] {
                for fg in ["text", "muted", "link", "danger", "focus", "ok"] {
                    let c = contrast(get(set, fg), get(set, bg));
                    assert!(c >= 4.5, "{fg} on {bg}: {c}");
                }
                let c = contrast(get(set, "line"), get(set, bg));
                assert!(c >= 3.0, "line on {bg}: {c}");
            }
        }
    }

    #[test]
    fn the_accent_check_uses_the_real_backgrounds() {
        assert_eq!(parse_hex(DARK_SURFACE), Some(get(&DARK, "surface")));
        assert_eq!(parse_hex(LIGHT_BG), Some(get(&LIGHT, "bg")));
    }

    #[test]
    fn the_stylesheet_carries_the_accent_and_both_schemes() {
        let a = Appearance::new("#C2410C", "auto", "comfortable", "").unwrap();
        let css = stylesheet(&a);
        assert!(css.contains("--accent:#c2410c;"));
        assert!(css.contains("prefers-color-scheme:dark"));
        assert!(css.contains(":root[data-theme=dark]"));
        assert!(css.contains("min-block-size:44px"));
        assert!(css.contains(":focus-visible"));
    }

    /// The first declaration in `rules` whose property is a font size, margin or padding and
    /// whose value holds a raw `rem` number.
    fn raw_size(rules: &str) -> Option<String> {
        rules
            .split([';', '{', '}'])
            .map(str::trim)
            .find(|d| {
                let sized = d.starts_with("font-size:")
                    || d.starts_with("margin")
                    || d.starts_with("padding");
                sized && d.contains("rem")
            })
            .map(str::to_owned)
    }

    #[test]
    fn sizes_and_gaps_come_from_the_scale_not_from_raw_rem() {
        for rules in [BASE, RULES, PUBLIC_RULES] {
            assert_eq!(raw_size(rules), None);
        }
        assert_eq!(
            raw_size("p{margin-block:.5rem}"),
            Some("margin-block:.5rem".to_owned())
        );
        assert!(raw_size("a{padding:calc(1rem*var(--d))}").is_some());
        let css = stylesheet(&Appearance::default());
        for k in ["--fs-xl", "--fs-base", "--sp-4", "--spb-4"] {
            assert!(css.contains(&format!("{k}:")), "{k}");
        }
    }

    #[test]
    fn compact_density_reaches_block_spacing_beyond_paragraphs_and_cells() {
        for rule in [
            "h1{font-size:var(--fs-xl);line-height:1.3;margin-block:var(--spb-5)",
            "section{margin-block-start:var(--spb-5)}",
            ".card{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);\
padding:var(--spb-4) var(--sp-4)}",
        ] {
            assert!(RULES.contains(rule), "{rule}");
        }
    }

    #[test]
    fn the_page_title_is_larger_than_the_panel_name_and_the_cards() {
        assert!(RULES.contains(".brand{margin:0;font-size:var(--fs-md)"));
        assert!(RULES.contains("h1{font-size:var(--fs-xl)"));
        assert!(RULES.contains(".card .big{margin:var(--spb-1) 0;font-size:var(--fs-lg)"));
    }

    #[test]
    fn every_interface_language_has_a_typography_hook() {
        let Ok(a) = Appearance::new("#C2410C", "auto", "comfortable", "") else {
            panic!("appearance");
        };
        let css = stylesheet(&a);
        for i in LOCALES.iter() {
            assert!(
                css.contains(&format!("html[lang={}]{{--font:", i.code)),
                "{}",
                i.code
            );
        }
    }

    #[test]
    fn arabic_has_its_own_size_and_line_height_and_no_capital_letter_styling() {
        let css = stylesheet(&Appearance::default());
        assert!(css.contains("html[lang=ar]{--fs-base:1.0625rem;--lh:1.85;"));
        assert!(
            css.contains("html[lang=en] .side .gh{text-transform:uppercase;letter-spacing:.04em}")
        );
        // The only upper-casing rule is the English one.
        assert_eq!(RULES.matches("text-transform").count(), 1);
        assert!(ARABIC.contains("Tahoma") && ARABIC.contains("Noto Sans Arabic"));
    }

    #[test]
    fn forced_colors_keep_the_status_marks_and_bars_visible() {
        let css = stylesheet(&Appearance::default());
        let at = css.find("@media (forced-colors:active)").unwrap();
        let block = &css[at..];
        for part in [".dot{", ".dot-up{", ".bar{", ".bar i.lv-crit", "CanvasText"] {
            assert!(block.contains(part), "{part}");
        }
    }

    #[test]
    fn tables_scroll_in_a_wrapper_and_the_table_keeps_its_display() {
        assert!(RULES.contains(".scroll{overflow-x:auto"));
        assert!(!RULES.contains("table{display:block"));
    }

    #[test]
    fn buttons_have_a_quiet_and_a_danger_variant() {
        assert!(RULES.contains("button.quiet,nav button{"));
        assert!(RULES.contains("button.danger{background:transparent;color:var(--danger)"));
    }

    #[test]
    fn the_public_page_shares_the_tokens_and_has_a_dark_set() {
        let css = public_stylesheet(&Appearance::default());
        assert!(css.contains("--accent:#2f6fdb;"));
        assert!(css.contains("--fs-base:") && css.contains("--sp-4:"));
        assert!(css.contains("@media (prefers-color-scheme:dark)"));
        assert!(css.contains("html[lang=ar]"));
        assert!(css.contains("var(--font)"));
    }
}
