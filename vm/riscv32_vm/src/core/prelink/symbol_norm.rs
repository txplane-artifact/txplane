//! Canonical keys for dynamic symbols that differ only by build metadata.
//!
//! Rust v0 names embed crate disambiguators (hashes) and may carry an LLVM
//! suffix. Those change between SDK / contract builds even when the function is
//! the same, so the linker matches on a hash-stripped form after an exact lookup.

/// Key used for cross-library lookup after an exact-name miss.
pub fn normalize_symbol_name(name: &str) -> String {
    let name = strip_vendor_suffix(name);
    if name.starts_with("_R") || name.starts_with("_ZN") {
        let pretty = format!("{:#}", rustc_demangle::demangle(name));
        if pretty != name && !pretty.is_empty() && pretty != "{size limit reached}" {
            return pretty;
        }
        return strip_v0_disambiguators(name);
    }
    name.to_string()
}

/// Drop rustc/LLVM vendor suffixes (`…llvm.<hex>`, `…$$…`).
fn strip_vendor_suffix(name: &str) -> &str {
    if let Some(i) = name.find(".llvm.") {
        return &name[..i];
    }
    if let Some(i) = name.find("$$") {
        return &name[..i];
    }
    name
}

/// Last-resort strip of v0 `s<base62>_` disambiguators when demangle fails.
fn strip_v0_disambiguators(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b's' {
            let mut j = i + 1;
            while j < bytes.len() && is_base62(bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'_' {
                i = j + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_base62(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_names_are_unchanged() {
        assert_eq!(normalize_symbol_name("memcpy"), "memcpy");
        assert_eq!(
            normalize_symbol_name("entry_fib_fib_boot"),
            "entry_fib_fib_boot"
        );
    }

    #[test]
    fn v0_crate_hashes_collapse() {
        let from_git = "_RNvNtCs2bxM5mZlqNF_15txplane_runtime9abi_guest18load_abi_arguments";
        let from_assets = "_RNvNtCshjkf5Q5UbvP_15txplane_runtime9abi_guest18load_abi_arguments";
        assert_eq!(
            normalize_symbol_name(from_git),
            normalize_symbol_name(from_assets)
        );
        assert_eq!(
            normalize_symbol_name(from_git),
            "txplane_runtime::abi_guest::load_abi_arguments"
        );
    }

    #[test]
    fn v0_instantiating_crate_and_backref_collapse() {
        let full = "_RNvMNtCsbyv2Yq10x84_5alloc7raw_vecINtB2_6RawVecINtNtB4_3vec3VechEE3newCs2bxM5mZlqNF_15txplane_runtime";
        let other_hash = "_RNvMNtCsbyv2Yq10x84_5alloc7raw_vecINtB2_6RawVecINtNtB4_3vec3VechEE3newCshjkf5Q5UbvP_15txplane_runtime";
        assert_eq!(
            normalize_symbol_name(full),
            normalize_symbol_name(other_hash)
        );

        let crate_backref =
            "_RNvMNtCsbyv2Yq10x84_5alloc7raw_vecINtB2_6RawVecINtNtB4_3vec3VechEE3newB4_";
        assert_eq!(
            normalize_symbol_name(full),
            normalize_symbol_name(crate_backref)
        );
    }

    #[test]
    fn llvm_suffix_is_stripped() {
        let base = "_RNvNtCs2bxM5mZlqNF_15txplane_runtime9abi_guest18load_abi_arguments";
        let with_llvm = format!("{base}.llvm.A1B2C3D4");
        assert_eq!(
            normalize_symbol_name(&with_llvm),
            normalize_symbol_name(base)
        );
    }

    #[test]
    fn v0_hash_suffix_is_stripped() {
        assert_eq!(normalize_symbol_name("_ZN3foo17h05af221e174051e9E"), "foo");
    }
}
