use ra_ap_rustc_lexer::{FrontmatterAllowed, TokenKind, strip_shebang, tokenize};
use std::{fs, path::Path};

fn comment_line(source: &str) -> Option<usize> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut offset = strip_shebang(source).unwrap_or(0);
    for token in tokenize(&source[offset..], FrontmatterAllowed::No) {
        if matches!(
            token.kind,
            TokenKind::LineComment { .. } | TokenKind::BlockComment { .. }
        ) {
            return Some(
                1 + source.as_bytes()[..offset]
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count(),
            );
        }
        offset += token.len as usize;
    }
    None
}

pub fn check_tree(root: &Path, source_tree: bool) -> Result<(), String> {
    let io_error = |path: &Path, error| format!("{}: {error}", path.display());
    let mut entries = fs::read_dir(root)
        .map_err(|error| io_error(root, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| io_error(root, error))?;
    entries.sort_unstable_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let kind = entry.file_type().map_err(|error| io_error(&path, error))?;
        if kind.is_dir() {
            if source_tree && matches!(entry.file_name().to_str(), Some(".git" | "target")) {
                continue;
            }
            check_tree(&path, false)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let source = fs::read_to_string(&path).map_err(|error| io_error(&path, error))?;
            if let Some(line) = comment_line(&source) {
                return Err(format!(
                    "{}:{line}: Rust comments are forbidden",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_all_comment_kinds() {
        for comment in [
            "// text",
            "/// doc",
            "//! doc",
            "/* nested /* x */ */",
            "/*! doc */",
            "/*",
        ] {
            assert_eq!(
                comment_line(&format!("const X: &str = \"é\";\n{comment}")),
                Some(2)
            );
        }
    }

    #[test]
    fn ignores_markers_in_literals() {
        let source = r##"("//", b"/*", c"//", r#"/* //"#, br#"//"#, cr#"/*"#)"##;
        assert_eq!(comment_line(source), None);
        assert_eq!(comment_line("#!/usr/bin/env rust-script\n// line"), Some(2));
    }

    #[test]
    fn scans_nested_files_and_reports_the_first_comment() {
        let root = std::env::temp_dir().join(format!("rs-fvalidity-lexer-{}", std::process::id()));
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(
            root.join("nested/a.rs"),
            "const X: &str = \"//\";\n/* comment */",
        )
        .unwrap();
        fs::write(root.join("nested/b.rs"), "// later file").unwrap();
        let result = check_tree(&root, false);
        fs::remove_dir_all(&root).unwrap();
        assert!(
            result
                .unwrap_err()
                .ends_with("nested/a.rs:2: Rust comments are forbidden")
        );
    }
}
