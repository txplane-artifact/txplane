//! Infer entry module names from source-file locations; crate roots need an
//! explicit `module = ident` instead of guessing from `module_path!()`.

/// Infer Move module name from the source file path (matches `rust_gen_abi` layout).
pub fn move_module_name_from_source_file(file: &str) -> Option<String> {
    let normalized = file.replace('\\', "/");
    let after_src = if let Some((_, tail)) = normalized.rsplit_once("/src/") {
        tail
    } else if let Some(stripped) = normalized.strip_prefix("src/") {
        stripped
    } else {
        return None;
    };
    let without_rs = after_src.strip_suffix(".rs")?;
    if without_rs.is_empty() || without_rs == "lib" || without_rs == "main" {
        return None;
    }
    Some(without_rs.replace('/', "_"))
}

pub fn move_module_name_from_span(span: proc_macro2::Span) -> syn::Result<String> {
    let file = span.file();
    if file.is_empty() {
        return Err(syn::Error::new(
            span,
            "entry: unable to infer Move module from source location; pass `module = ident`",
        ));
    }
    move_module_name_from_source_file(&file).ok_or_else(|| {
        syn::Error::new(
            span,
            format!(
                "entry: unable to infer Move module from `{}`; pass `module = ident`",
                file
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::move_module_name_from_source_file;

    #[test]
    fn crate_roots_and_non_source_paths_require_explicit_module() {
        for path in [
            "src/lib.rs",
            "/workspace/app/src/main.rs",
            "",
            "probe.rs",
            "src/probe.txt",
            "src/.rs",
        ] {
            assert_eq!(move_module_name_from_source_file(path), None, "{path}");
        }
    }

    #[test]
    fn single_source_module() {
        assert_eq!(
            move_module_name_from_source_file("src/clock.rs"),
            Some("clock".to_owned())
        );
    }

    #[test]
    fn windows_nested_source_path_uses_last_src_root() {
        assert_eq!(
            move_module_name_from_source_file(r"C:\src\project\src\probe\entry.rs"),
            Some("probe_entry".to_owned())
        );
    }

    #[test]
    fn source_file_relative_probe_entry_module() {
        assert_eq!(
            crate::move_module_name::move_module_name_from_source_file("src/probe/entry.rs"),
            Some("probe_entry".to_string())
        );
    }

}
