use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Family {
    CLike,
    Python,
    Shell,
    Markup,
    Data,
    Sql,
    Plain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Language {
    pub name: &'static str,
    pub color: &'static str,
    pub family: Family,
}

const fn lang(name: &'static str, color: &'static str, family: Family) -> Language {
    Language {
        name,
        color,
        family,
    }
}

const BY_EXTENSION: &[(&str, Language)] = &[
    ("rs", lang("Rust", "#dea584", Family::CLike)),
    ("py", lang("Python", "#3572A5", Family::Python)),
    ("pyw", lang("Python", "#3572A5", Family::Python)),
    ("js", lang("JavaScript", "#f1e05a", Family::CLike)),
    ("mjs", lang("JavaScript", "#f1e05a", Family::CLike)),
    ("cjs", lang("JavaScript", "#f1e05a", Family::CLike)),
    ("jsx", lang("JavaScript", "#f1e05a", Family::CLike)),
    ("ts", lang("TypeScript", "#3178c6", Family::CLike)),
    ("tsx", lang("TSX", "#3178c6", Family::CLike)),
    ("go", lang("Go", "#00ADD8", Family::CLike)),
    ("java", lang("Java", "#b07219", Family::CLike)),
    ("kt", lang("Kotlin", "#A97BFF", Family::CLike)),
    ("kts", lang("Kotlin", "#A97BFF", Family::CLike)),
    ("swift", lang("Swift", "#F05138", Family::CLike)),
    ("c", lang("C", "#555555", Family::CLike)),
    ("h", lang("C", "#555555", Family::CLike)),
    ("cpp", lang("C++", "#f34b7d", Family::CLike)),
    ("cc", lang("C++", "#f34b7d", Family::CLike)),
    ("cxx", lang("C++", "#f34b7d", Family::CLike)),
    ("hpp", lang("C++", "#f34b7d", Family::CLike)),
    ("cs", lang("C#", "#178600", Family::CLike)),
    ("php", lang("PHP", "#4F5D95", Family::CLike)),
    ("dart", lang("Dart", "#00B4AB", Family::CLike)),
    ("scala", lang("Scala", "#c22d40", Family::CLike)),
    ("rb", lang("Ruby", "#701516", Family::Python)),
    ("lua", lang("Lua", "#000080", Family::Plain)),
    ("r", lang("R", "#198CE7", Family::Python)),
    ("sh", lang("Shell", "#89e051", Family::Shell)),
    ("bash", lang("Shell", "#89e051", Family::Shell)),
    ("zsh", lang("Shell", "#89e051", Family::Shell)),
    ("ps1", lang("PowerShell", "#012456", Family::Shell)),
    ("psm1", lang("PowerShell", "#012456", Family::Shell)),
    ("bat", lang("Batchfile", "#C1F12E", Family::Shell)),
    ("cmd", lang("Batchfile", "#C1F12E", Family::Shell)),
    ("html", lang("HTML", "#e34c26", Family::Markup)),
    ("htm", lang("HTML", "#e34c26", Family::Markup)),
    ("xml", lang("XML", "#0060ac", Family::Markup)),
    ("svg", lang("SVG", "#ff9900", Family::Markup)),
    ("vue", lang("Vue", "#41b883", Family::Markup)),
    ("svelte", lang("Svelte", "#ff3e00", Family::Markup)),
    ("css", lang("CSS", "#563d7c", Family::CLike)),
    ("scss", lang("SCSS", "#c6538c", Family::CLike)),
    ("json", lang("JSON", "#292929", Family::Data)),
    (
        "jsonc",
        lang("JSON with Comments", "#292929", Family::CLike),
    ),
    ("toml", lang("TOML", "#9c4221", Family::Data)),
    ("yaml", lang("YAML", "#cb171e", Family::Data)),
    ("yml", lang("YAML", "#cb171e", Family::Data)),
    ("ini", lang("INI", "#d1dbe0", Family::Data)),
    ("sql", lang("SQL", "#e38c00", Family::Sql)),
    ("md", lang("Markdown", "#083fa1", Family::Plain)),
    ("markdown", lang("Markdown", "#083fa1", Family::Plain)),
    ("txt", lang("Text", "#8b949e", Family::Plain)),
    ("csv", lang("CSV", "#237346", Family::Plain)),
    ("lock", lang("Lockfile", "#8b949e", Family::Data)),
];

const BY_NAME: &[(&str, Language)] = &[
    ("dockerfile", lang("Dockerfile", "#384d54", Family::Shell)),
    ("makefile", lang("Makefile", "#427819", Family::Shell)),
    ("cargo.lock", lang("TOML", "#9c4221", Family::Data)),
    (".gitignore", lang("Ignore List", "#000000", Family::Shell)),
    (
        ".gitattributes",
        lang("Git Attributes", "#F44D27", Family::Shell),
    ),
];

pub fn of(file_name: &str) -> Option<Language> {
    let lower = file_name.to_ascii_lowercase();
    if let Some((_, l)) = BY_NAME.iter().find(|(n, _)| *n == lower) {
        return Some(*l);
    }
    let (_, ext) = lower.rsplit_once('.')?;
    BY_EXTENSION
        .iter()
        .find(|(e, _)| *e == ext)
        .map(|(_, l)| *l)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exp_1_languages_come_from_the_name_with_their_usual_colours() {
        assert_eq!(of("main.rs").unwrap().name, "Rust");
        assert_eq!(of("App.TSX").unwrap().color, "#3178c6");
        assert_eq!(of("Dockerfile").unwrap().family, Family::Shell);
        assert_eq!(of("Cargo.lock").unwrap().name, "TOML");
        assert_eq!(of("noext"), None);
        assert_eq!(of("weird.zzz"), None);
        for (_, l) in BY_EXTENSION.iter().chain(BY_NAME) {
            assert!(l.color.len() == 7 && l.color.starts_with('#'), "{}", l.name);
            assert!(
                l.color[1..].bytes().all(|b| b.is_ascii_hexdigit()),
                "{}",
                l.name
            );
        }
    }
}
