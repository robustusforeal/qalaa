//! The one inline stylesheet. Colors are custom properties: a light set, a dark set that
//! applies by the device setting (`auto`) or by `data-theme`, and the Owner's accent.
//! Only `#rrggbb` values from `Appearance` and fixed literals below enter the text.

use qalaa_core::appearance::Appearance;

pub const LIGHT: [(&str, &str); 10] = [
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
];

pub const DARK: [(&str, &str); 10] = [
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
];

fn tokens(set: &[(&str, &str)], scheme: &str) -> String {
    let mut s = String::new();
    for (k, v) in set {
        s.push_str(&format!("--{k}:{v};"));
    }
    s.push_str(&format!("color-scheme:{scheme};"));
    s
}

const RULES: &str = "\
*{box-sizing:border-box}\
body{margin:0;background:var(--bg);color:var(--text);\
font:1rem/1.6 system-ui,-apple-system,'Segoe UI','Noto Sans Arabic','Noto Naskh Arabic',sans-serif}\
main{max-inline-size:62rem;margin-inline:auto;padding:calc(1.5rem*var(--d)) 1rem 2rem}\
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;\
gap:.5rem 1rem;padding-block-end:calc(.75rem*var(--d));border-block-end:1px solid var(--border)}\
.brand{margin:0;font-size:1.25rem;font-weight:700;color:var(--accent)}\
h1{font-size:1.6rem;line-height:1.3;margin-block:1.5rem 1rem}\
h2,h3{font-size:1.15rem;margin-block:1.5rem .5rem}\
.skip{position:absolute;inset-inline-start:.5rem;inset-block-start:-6rem;z-index:10;\
padding:.75rem 1rem;background:var(--surface);color:var(--text);border:2px solid var(--focus);\
border-radius:var(--r)}\
.skip:focus{inset-block-start:.5rem}\
main:focus{outline:none}\
.req{color:var(--danger)}\
.ferr{display:block}\
.empty{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);\
padding:.25rem 1rem 0}\
.empty h2{margin-block:.75rem .25rem}\
p{margin-block:calc(.75rem*var(--d))}\
a{color:var(--link)}\
nav{display:flex;flex-wrap:wrap;align-items:center;gap:.25rem}\
nav a{display:inline-flex;align-items:center;min-block-size:44px;padding-inline:.75rem;\
border-radius:var(--r);color:var(--text);text-decoration:none}\
nav a:hover{background:var(--surface);text-decoration:underline}\
nav form{display:inline-flex;margin:0}\
:focus-visible{outline:3px solid var(--focus);outline-offset:2px}\
button{font:inherit;font-weight:600;cursor:pointer;min-block-size:44px;min-inline-size:44px;\
padding:calc(.4rem*var(--d)) 1rem;border-radius:var(--r);border:1px solid var(--accent);\
background:var(--accent);color:var(--accent-ink)}\
button:hover{box-shadow:0 0 0 2px var(--border)}\
button:active{transform:translateY(1px)}\
nav button{background:transparent;color:var(--text);border-color:var(--line)}\
input,select,textarea{font:inherit;color:var(--text);background:var(--surface);min-block-size:44px;\
max-inline-size:100%;padding:.4rem .75rem;border:1px solid var(--line);border-radius:var(--r)}\
input:not([type=checkbox]):not([type=radio]):not([type=color]):not([type=hidden]),select,textarea\
{inline-size:min(100%,28rem)}\
input[type=checkbox],input[type=radio]{min-block-size:0;inline-size:1.25rem;block-size:1.25rem;\
padding:0;accent-color:var(--accent);vertical-align:middle;margin-inline-end:.5rem}\
input[type=color]{padding:.2rem;inline-size:4rem}\
label{font-weight:500}\
main>form{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);\
padding:.25rem 1rem;margin-block:1rem}\
section{margin-block-start:1.5rem}\
.err{color:var(--danger);font-weight:500}\
.banner{border-inline-start:4px solid var(--warn);padding:.5rem .75rem;background:var(--surface);\
border-radius:var(--r)}\
table{inline-size:100%;border-collapse:collapse;margin-block-start:1rem;background:var(--surface)}\
th,td{text-align:start;padding:calc(.5rem*var(--d)) .75rem;border-block-end:1px solid var(--border)}\
th{color:var(--muted);font-size:.875rem;font-weight:600}\
td.mono,code{direction:ltr;unicode-bidi:isolate;font-family:ui-monospace,monospace;font-size:.9rem}\
@media (max-width:40rem){table{display:block;overflow-x:auto}}\
footer{margin-block-start:3rem;color:var(--muted);font-size:.875rem}\
pre#term{direction:ltr;text-align:left;background:#05080b;color:#d8dee9;border:1px solid var(--line);\
padding:.6rem;block-size:30em;max-inline-size:100%;overflow:auto;white-space:pre;\
font-family:ui-monospace,monospace;font-size:.9rem;outline:none;border-radius:var(--r)}\
pre#term:focus{border-color:var(--accent);outline:3px solid var(--focus);outline-offset:2px}\
svg{color:var(--accent);vertical-align:middle}\
.srch{position:relative;margin:0;flex:1 1 14rem;max-inline-size:24rem}\
.srch input{inline-size:100%}\
#q-list{position:absolute;inset-inline:0;z-index:5;margin:.25rem 0 0;padding:.25rem;list-style:none;\
background:var(--surface);border:1px solid var(--border);border-radius:var(--r);max-block-size:60vh;overflow-y:auto}\
#q-list a{display:block;padding:.5rem .75rem;color:var(--text);text-decoration:none;border-radius:var(--r)}\
#q-list a:hover,#q-list a[aria-selected=true]{background:var(--bg);text-decoration:underline}\
#q-list .qh{padding:.5rem .75rem .1rem;font-size:.8rem;font-weight:600;color:var(--muted)}\
#q-list .qe{padding:.5rem .75rem;color:var(--muted)}\
.qn{font-weight:600}\
.qd{display:block;font-size:.85rem}\
mark{background:transparent;color:inherit;text-decoration:underline;text-underline-offset:.2em}\
.nw{white-space:nowrap}\
.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1rem;margin-block:1rem}\
.card{background:var(--surface);border:1px solid var(--border);border-radius:.5rem;padding:1rem}\
.card h2{margin:0;font-size:.9rem;font-weight:600}\
.card .big{margin:.25rem 0;font-size:1.75rem;font-weight:700}\
.card .sub{margin:0;min-block-size:1.25rem;font-size:.85rem}\
.attn{list-style:none;margin:0;padding:0}\
.attn-item{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.5rem;\
padding-block:.5rem;border-block-end:1px solid var(--border)}\
.attn-act{display:flex;align-items:center;gap:.5rem}\
.attn-act form{margin:0}\
.dot{display:inline-block;inline-size:.6rem;block-size:.6rem;border-radius:50%;background:var(--line)}\
.dot-up{background:#1a7f37}.dot-down{background:var(--danger)}\
.loads{min-inline-size:12rem}\
.ld{display:flex;align-items:center;gap:.4rem;font-size:.85rem;white-space:nowrap}\
.ld-l{inline-size:3.6rem;color:var(--muted)}\
.ld-n{min-inline-size:3rem}\
.bar{display:inline-block;inline-size:4rem;block-size:.5rem;border-radius:.25rem;background:var(--border);overflow:hidden}\
.bar i{display:block;block-size:100%;background:var(--accent)}\
.bar i.lv-warn,.ld-n.lv-warn{background:var(--warn)}.bar i.lv-crit,.ld-n.lv-crit{background:var(--danger)}\
.ld-n.lv-warn{background:none;color:var(--warn);font-weight:600}.ld-n.lv-crit{background:none;color:var(--danger);font-weight:700}\
.pager{display:flex;flex-wrap:wrap;gap:.75rem}\
.muted{color:var(--muted)}\
@media (max-width:60rem){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}}\
@media (max-width:30rem){.cards{grid-template-columns:minmax(0,1fr)}}\
.shell{display:flex;align-items:flex-start;min-block-size:100vh}\
.shell>main{flex:1 1 auto;min-inline-size:0}\
nav.side{flex:0 0 15rem;position:sticky;inset-block-start:0;max-block-size:100vh;overflow-y:auto;\
display:flex;flex-direction:column;flex-wrap:nowrap;align-items:stretch;justify-content:space-between;\
gap:.5rem;padding:.5rem;background:var(--surface);border-inline-end:1px solid var(--border);\
min-block-size:100vh}\
.side ul{list-style:none;margin:0;padding:0}\
.side .gh{margin:.75rem .5rem .25rem;font-size:.8rem;font-weight:600;color:var(--muted);\
text-transform:uppercase;letter-spacing:.04em}\
.side a,.side button{display:flex;align-items:center;gap:.6rem;inline-size:100%;min-block-size:44px;\
padding-inline:.6rem;border:0;border-inline-start:3px solid transparent;border-radius:var(--r);\
background:transparent;color:var(--text);font:inherit;font-weight:500;text-align:start;\
text-decoration:none;cursor:pointer}\
.side a:hover,.side button:hover{background:var(--bg);box-shadow:none}\
.side a[aria-current=page]{background:var(--bg);font-weight:700;border-inline-start-color:var(--accent)}\
.side :focus-visible{outline-offset:-3px}\
.side [hidden]{display:none}\
.side .ic{flex:none}\
.side .out{margin:0}\
.side .badge{margin-inline-start:auto;min-inline-size:1.5rem;padding:0 .4rem;border-radius:1rem;\
background:var(--accent);color:var(--accent-ink);font-size:.8rem;font-weight:700;text-align:center}\
.sr,html[data-side=min] .side .lbl{position:absolute;inline-size:1px;block-size:1px;overflow:hidden;\
clip-path:inset(50%);white-space:nowrap}\
html[data-side=min] nav.side{flex-basis:4rem}\
html[data-side=min] .side .gh{margin-block:.25rem;border-block-start:1px solid var(--border)}\
html[data-side=min] .side .badge{position:absolute;margin:0;min-inline-size:0;padding:0 .25rem;\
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
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}";

/// The whole stylesheet for the chosen appearance.
pub fn stylesheet(a: &Appearance) -> String {
    let light = tokens(&LIGHT, "light");
    let dark = tokens(&DARK, "dark");
    format!(
        ":root{{{light}--r:.5rem;--d:1;--accent:{accent};--accent-ink:{ink}}}\
         @media (prefers-color-scheme:dark){{:root:not([data-theme=light]){{{dark}}}}}\
         :root[data-theme=dark]{{{dark}}}\
         :root[data-density=compact]{{--d:.7}}{RULES}",
        accent = a.accent(),
        ink = a.accent_ink(),
    )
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
                for fg in ["text", "muted", "link", "danger", "focus"] {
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
}
