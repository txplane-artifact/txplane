//! Shared source inventory for the frozen RV32 T6 group ABI.
//!
//! This is deliberately not a Rust macro expander. It follows the declared
//! module tree and excludes test/known-inactive RV32 branches. Conditional
//! group declarations depending on features, custom cfgs or cfg_attr are
//! rejected rather than guessed; callers must not embed mismatched IDs.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use syn::fold::Fold;
use syn::visit::Visit;
use syn::{Attribute, Expr, Item, Meta, Token};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupCall {
    pub target_member: String,
    pub export_name: String,
}

pub struct GroupSources {
    pub syntax: syn::File,
    /// Files and directories Cargo must watch, including module discovery.
    pub inputs: BTreeSet<PathBuf>,
}

/// Read the declared library root (including `[lib].path`) and its modules.
/// Unreferenced `.rs` files and other Cargo targets never contribute bindings.
pub fn scan_group_sources(manifest_path: &Path) -> Result<GroupSources, String> {
    let manifest: toml::Value = fs::read_to_string(manifest_path)
        .map_err(|e| e.to_string())?
        .parse()
        .map_err(|e| format!("parse {}: {e}", manifest_path.display()))?;
    let dir = manifest_path.parent().ok_or("manifest has no parent")?;
    let root = manifest
        .get("lib")
        .and_then(|lib| lib.get("path"))
        .and_then(toml::Value::as_str)
        .unwrap_or("src/lib.rs");
    let root = dir.join(root);
    // Non-library helper packages have no group ABI.
    if !root.is_file() && manifest.get("lib").is_none() {
        return Ok(GroupSources {
            syntax: syn::parse_file("").unwrap(),
            inputs: [dir.to_owned()].into(),
        });
    }
    let mut scanner = Scanner {
        dir: dir.to_owned(),
        path_dir: dir.to_owned(),
        inputs: [manifest_path.to_owned()].into(),
        stack: Vec::new(),
        error: None,
    };
    let syntax = scanner.read_file(&root, true)?;
    if let Some(error) = scanner.error {
        return Err(error);
    }
    Ok(GroupSources {
        syntax,
        inputs: scanner.inputs,
    })
}

/// Canonical ImportID ordering shared by build.rs and metadata generation.
pub fn group_calls(syntax: &syn::File) -> Result<Vec<GroupCall>, String> {
    let mut visitor = Calls::default();
    visitor.visit_file(syntax);
    if let Some(error) = visitor.error {
        return Err(error);
    }
    Ok(visitor.calls.into_iter().collect())
}

#[derive(Default)]
struct Calls {
    calls: BTreeSet<GroupCall>,
    error: Option<String>,
}
impl<'ast> Visit<'ast> for Calls {
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "group_call")
        {
            let parsed = syn::parse2::<syn::ExprCall>(node.tokens.clone());
            if let Ok(call) = parsed
                && let Expr::Path(path) = *call.func
            {
                let segments: Vec<_> = path.path.segments.iter().collect();
                if segments.len() == 2
                    && path.qself.is_none()
                    && path.path.leading_colon.is_none()
                    && segments
                        .iter()
                        .all(|s| matches!(s.arguments, syn::PathArguments::None))
                    && call.args.len() <= txplane_artifact::MAX_SCALAR_POSITIONS
                {
                    self.calls.insert(GroupCall {
                        target_member: segments[0].ident.to_string(),
                        export_name: segments[1].ident.to_string(),
                    });
                    // Nested calls in the argument have their own ImportIDs.
                    for arg in &call.args {
                        self.visit_expr(arg);
                    }
                    return;
                }
            }
            self.error = Some(
                "group_call! requires member::export(arguments) within the parameter budget".into(),
            );
        }
    }
}

// Only cfg facts fixed by the RV32 contract ABI are resolved here. In
// particular, do not use the host build-script's own architecture or invent
// a target member's Cargo feature set during cyclic A -> B -> A collection.
fn cfg_value(meta: &Meta) -> Option<bool> {
    match meta {
        Meta::Path(path) if path.is_ident("test") => Some(false),
        Meta::NameValue(value) => {
            let Expr::Lit(value_expr) = &value.value else {
                return None;
            };
            let syn::Lit::Str(text) = &value_expr.lit else {
                return None;
            };
            if value.path.is_ident("target_arch") {
                Some(text.value() == "riscv32")
            } else if value.path.is_ident("target_pointer_width") {
                Some(text.value() == "32")
            } else if value.path.is_ident("target_endian") {
                Some(text.value() == "little")
            } else {
                None
            }
        }
        Meta::List(list) => {
            let args = list
                .parse_args_with(syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated)
                .ok()?;
            let values: Vec<_> = args.iter().map(cfg_value).collect();
            if list.path.is_ident("not") && values.len() == 1 {
                values[0].map(|v| !v)
            } else if list.path.is_ident("all") {
                if values.contains(&Some(false)) {
                    Some(false)
                } else if values.contains(&None) {
                    None
                } else {
                    Some(true)
                }
            } else if list.path.is_ident("any") {
                if values.contains(&Some(true)) {
                    Some(true)
                } else if values.contains(&None) {
                    None
                } else {
                    Some(false)
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

fn enabled(attrs: &[Attribute]) -> Option<bool> {
    let mut result = Some(true);
    for attr in attrs {
        let value = if attr.path().is_ident("cfg") {
            attr.parse_args::<Meta>().ok().and_then(|m| cfg_value(&m))
        } else if attr.path().is_ident("cfg_attr") {
            None
        } else {
            continue;
        };
        if value == Some(false) {
            return Some(false);
        }
        if value.is_none() {
            result = None;
        }
    }
    result
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    macro_rules! attrs { ($($variant:ident),*) => { match expr { $(Expr::$variant(e) => &e.attrs,)* _ => &[] } }; }
    attrs!(
        Array, Assign, Async, Await, Binary, Block, Break, Call, Cast, Closure, Const, Continue,
        Field, ForLoop, Group, If, Index, Infer, Let, Lit, Loop, Macro, Match, MethodCall, Paren,
        Path, Range, RawAddr, Reference, Repeat, Return, Struct, Try, TryBlock, Tuple, Unary,
        Unsafe, While, Yield
    )
}

#[derive(Default)]
struct HasGroup(bool);
impl<'ast> Visit<'ast> for HasGroup {
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        self.0 |= m
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "group_call" || s.ident == "txplane_domain_entry");
    }
    fn visit_attribute(&mut self, a: &'ast Attribute) {
        self.0 |= a
            .path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "group_export");
        if a.path().is_ident("cfg_attr")
            && let Ok(args) =
                a.parse_args_with(syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated)
        {
            self.0 |= args.iter().skip(1).any(|m| {
                m.path()
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "group_export")
            });
        }
    }
}

struct Scanner {
    dir: PathBuf,
    path_dir: PathBuf,
    inputs: BTreeSet<PathBuf>,
    stack: Vec<PathBuf>,
    error: Option<String>,
}
impl Scanner {
    fn read_file(&mut self, path: &Path, root: bool) -> Result<syn::File, String> {
        let real = path
            .canonicalize()
            .map_err(|e| format!("read module {}: {e}", path.display()))?;
        if self.stack.contains(&real) {
            return Err(format!("recursive module path {}", path.display()));
        }
        self.inputs.insert(path.to_owned());
        let parent = path.parent().ok_or("source has no parent")?;
        self.inputs.insert(parent.to_owned());
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let syntax =
            syn::parse_file(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
        let dir = if root || path.file_name().is_some_and(|s| s == "mod.rs") {
            parent.to_owned()
        } else {
            parent.join(path.file_stem().unwrap())
        };
        let old = std::mem::replace(&mut self.dir, dir);
        let old_path_dir = std::mem::replace(&mut self.path_dir, parent.to_owned());
        self.stack.push(real);
        let result = self.fold_file(syntax);
        self.stack.pop();
        self.dir = old;
        self.path_dir = old_path_dir;
        Ok(result)
    }
    fn ambiguous(&mut self, has_group: bool) {
        if has_group {
            self.error = Some("conditional group_call!/group_export/txplane_domain_entry! cannot be resolved deterministically; keep interfaces unconditional (RV32/test cfg is supported)".into());
        }
    }
}
impl Fold for Scanner {
    fn fold_stmt(&mut self, stmt: syn::Stmt) -> syn::Stmt {
        let attrs = match &stmt {
            syn::Stmt::Macro(m) => &m.attrs[..],
            syn::Stmt::Local(l) => &l.attrs[..],
            _ => &[],
        };
        let state = enabled(attrs);
        if state == Some(false) {
            return syn::parse_quote!((););
        }
        let stmt = syn::fold::fold_stmt(self, stmt);
        if state.is_none() {
            let mut v = HasGroup::default();
            v.visit_stmt(&stmt);
            self.ambiguous(v.0);
        }
        stmt
    }
    fn fold_file(&mut self, file: syn::File) -> syn::File {
        let state = enabled(&file.attrs);
        if state == Some(false) {
            return syn::parse_file("").unwrap();
        }
        let file = syn::fold::fold_file(self, file);
        if state.is_none() {
            let mut v = HasGroup::default();
            v.visit_file(&file);
            self.ambiguous(v.0);
        }
        file
    }
    fn fold_item(&mut self, item: Item) -> Item {
        let state = enabled(item_attrs(&item));
        if state == Some(false) {
            return Item::Verbatim(Default::default());
        }
        let item = syn::fold::fold_item(self, item);
        if state.is_none() {
            let mut v = HasGroup::default();
            v.visit_item(&item);
            self.ambiguous(v.0);
        }
        item
    }
    fn fold_impl_item(&mut self, item: syn::ImplItem) -> syn::ImplItem {
        let attrs = match &item {
            syn::ImplItem::Const(i) => &i.attrs[..],
            syn::ImplItem::Fn(i) => &i.attrs[..],
            syn::ImplItem::Macro(i) => &i.attrs[..],
            syn::ImplItem::Type(i) => &i.attrs[..],
            _ => &[],
        };
        let state = enabled(attrs);
        if state == Some(false) {
            return syn::ImplItem::Verbatim(Default::default());
        }
        let item = syn::fold::fold_impl_item(self, item);
        if state.is_none() {
            let mut v = HasGroup::default();
            v.visit_impl_item(&item);
            self.ambiguous(v.0);
        }
        item
    }
    fn fold_trait_item(&mut self, item: syn::TraitItem) -> syn::TraitItem {
        let attrs = match &item {
            syn::TraitItem::Const(i) => &i.attrs[..],
            syn::TraitItem::Fn(i) => &i.attrs[..],
            syn::TraitItem::Macro(i) => &i.attrs[..],
            syn::TraitItem::Type(i) => &i.attrs[..],
            _ => &[],
        };
        let state = enabled(attrs);
        if state == Some(false) {
            return syn::TraitItem::Verbatim(Default::default());
        }
        let item = syn::fold::fold_trait_item(self, item);
        if state.is_none() {
            let mut v = HasGroup::default();
            v.visit_trait_item(&item);
            self.ambiguous(v.0);
        }
        item
    }
    fn fold_arm(&mut self, arm: syn::Arm) -> syn::Arm {
        let state = enabled(&arm.attrs);
        if state == Some(false) {
            // This tree is an interface inventory, not compiled Rust. Drop the
            // pattern, guard and body together, just like inactive expressions.
            return syn::parse_quote!(_ => (),);
        }
        let arm = syn::fold::fold_arm(self, arm);
        if state.is_none() {
            let mut v = HasGroup::default();
            v.visit_arm(&arm);
            self.ambiguous(v.0);
        }
        arm
    }
    fn fold_expr(&mut self, expr: Expr) -> Expr {
        let state = enabled(expr_attrs(&expr));
        if state == Some(false) {
            return syn::parse_quote!(());
        }
        let expr = syn::fold::fold_expr(self, expr);
        if state.is_none() {
            let mut v = HasGroup::default();
            v.visit_expr(&expr);
            self.ambiguous(v.0);
        }
        expr
    }
    fn fold_item_mod(&mut self, mut module: syn::ItemMod) -> syn::ItemMod {
        let path_attr = module.attrs.iter().find(|a| a.path().is_ident("path"));
        let explicit = path_attr.and_then(|a| match &a.meta {
            Meta::NameValue(v) => match &v.value {
                Expr::Lit(l) => match &l.lit {
                    syn::Lit::Str(s) => Some(s.value()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        });
        if module.content.is_some() {
            let old = self.dir.clone();
            let old_path_dir = self.path_dir.clone();
            self.dir = self
                .dir
                .join(explicit.unwrap_or_else(|| module.ident.to_string()));
            self.path_dir = self.dir.clone();
            module = syn::fold::fold_item_mod(self, module);
            self.dir = old;
            self.path_dir = old_path_dir;
        } else {
            self.inputs.insert(self.dir.clone());
            let explicit_path = explicit.is_some();
            let path = if let Some(path) = explicit {
                self.path_dir.join(path)
            } else {
                let flat = self.dir.join(format!("{}.rs", module.ident));
                let nested = self.dir.join(module.ident.to_string()).join("mod.rs");
                if flat.is_file() && nested.is_file() {
                    self.error = Some(format!(
                        "ambiguous module {}: both .rs and mod.rs exist",
                        module.ident
                    ));
                }
                if flat.is_file() { flat } else { nested }
            };
            match self.read_file(&path, explicit_path) {
                Ok(file) => {
                    module.content = Some((Default::default(), file.items));
                    module.semi = None;
                }
                Err(error) => self.error = Some(error),
            }
        }
        module
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Project(PathBuf);
    impl Project {
        fn new(root: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "txplane-group-scan-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            let p = Self(dir);
            p.write(
                "Cargo.toml",
                &format!("[package]\nname='test'\nversion='0.1.0'\n[lib]\npath='{root}'\n"),
            );
            p
        }
        fn write(&self, file: &str, text: &str) {
            let path = self.0.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fn scan(&self) -> Result<GroupSources, String> {
            scan_group_sources(&self.0.join("Cargo.toml"))
        }
        fn calls(&self) -> Vec<GroupCall> {
            group_calls(&self.scan().unwrap().syntax).unwrap()
        }
    }
    impl Drop for Project {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn follows_custom_root_paths_and_inline_modules_not_unreferenced_files() {
        let p = Project::new("contract.rs");
        p.write(
            "contract.rs",
            "#[path=\"parts/caller.rs\"] mod caller; mod inline { mod leaf; }",
        );
        p.write("parts/caller.rs", "mod child; #[path=\"renamed.rs\"] mod renamed; fn f(){ txplane_runtime::group_call!(z::last(1)); }");
        p.write("parts/child.rs", "fn f(){ group_call!(a::first(1)); }");
        p.write("parts/renamed.rs", "fn f(){ group_call!(a::first(2)); }");
        p.write("inline/leaf.rs", "fn f(){ group_call!(b::second(3)); }");
        p.write("src/unreferenced.rs", "not even valid Rust!");
        let calls = p.calls();
        assert_eq!(
            calls
                .iter()
                .map(|c| c.target_member.as_str())
                .collect::<Vec<_>>(),
            ["a", "b", "z"]
        );
        assert!(p.scan().unwrap().inputs.contains(&p.0.join("inline")));
    }
    #[test]
    fn excludes_test_and_inactive_rv32_branches_and_macro_statements() {
        let p = Project::new("src/lib.rs");
        p.write(
            "src/lib.rs",
            r#"
            #[cfg(test)] mod absent;
            #[cfg(not(target_arch="riscv32"))] fn host(){ group_call!(host::wrong(0)); }
            #[cfg(target_arch="riscv32")] fn guest(){
                #[cfg(any())] group_call!(dead::wrong(0));
                group_call!(live::ok(1));
            }
        "#,
        );
        assert_eq!(
            p.calls(),
            [GroupCall {
                target_member: "live".into(),
                export_name: "ok".into()
            }]
        );
    }
    #[test]
    fn fails_closed_for_feature_dependent_group_exports_or_calls() {
        let p = Project::new("src/lib.rs");
        for source in [
            "#[cfg(feature=\"special\")] fn f(){ group_call!(x::f(1)); }",
            "#[cfg(custom)] #[txplane_runtime::group_export(module=x)] fn f(n:u32)->u32{n}",
            "#[cfg_attr(custom, cfg(any()))] fn f(){ group_call!(x::f(1)); }",
            "#[cfg_attr(custom, txplane_runtime::group_export(module=x))] fn f(n:u32)->u32{n}",
        ] {
            p.write("src/lib.rs", source);
            assert!(p.scan().err().unwrap().contains("conditional group"));
        }
    }
    #[test]
    fn excludes_inactive_associated_items_and_match_arms() {
        let p = Project::new("src/lib.rs");
        p.write(
            "src/lib.rs",
            r#"
            struct Demo;
            impl Demo {
                #[cfg(test)] fn debug() { group_call!(ghost::method(1)); }
                #[cfg(any())] const VALUE: u32 = group_call!(ghost::constant(1));
                #[cfg(test)] type Array = [u8; group_call!(ghost::length(1))];
                #[cfg(any())] group_call!(ghost::macro_item(1));
                #[cfg(target_arch="riscv32")]
                fn live() { group_call!(live::method(1)); }
            }
            trait Example {
                #[cfg(test)] fn debug() { group_call!(ghost::default_method(1)); }
                #[cfg(any())] const VALUE: u32 = group_call!(ghost::default_constant(1));
                #[cfg(test)] type Array = [u8; group_call!(ghost::default_length(1))];
                #[cfg(any())] group_call!(ghost::trait_macro(1));
                #[cfg(not(test))] fn live() { group_call!(live::default_method(1)); }
            }
            fn execute(value: u32) {
                match value {
                    #[cfg(any())]
                    1 if group_call!(ghost::guard(1)) == 0 => group_call!(ghost::arm(1)),
                    #[cfg(target_pointer_width="32")]
                    2 if group_call!(live::guard(1)) == 0 => group_call!(live::arm(1)),
                    _ => 0,
                }
            }
            "#,
        );
        assert_eq!(
            p.calls(),
            ["arm", "default_method", "guard", "method"].map(|name| GroupCall {
                target_member: "live".into(),
                export_name: name.into(),
            })
        );
    }
    #[test]
    fn fails_closed_for_conditional_associated_items_and_match_arms() {
        let p = Project::new("src/lib.rs");
        for attr in [
            "#[cfg(feature=\"special\")]",
            "#[cfg(custom)]",
            "#[cfg_attr(custom, cfg(any()))]",
        ] {
            for body in [
                "impl Demo { ATTR fn f() { group_call!(x::f(1)); } }",
                "trait Demo { ATTR fn f() { group_call!(x::f(1)); } }",
                "impl Demo { ATTR const V: u32 = group_call!(x::f(1)); }",
                "trait Demo { ATTR const V: u32 = group_call!(x::f(1)); }",
                "impl Demo { ATTR type V = [u8; group_call!(x::f(1))]; }",
                "trait Demo { ATTR type V = [u8; group_call!(x::f(1))]; }",
                "impl Demo { ATTR group_call!(x::f(1)); }",
                "trait Demo { ATTR group_call!(x::f(1)); }",
                "fn f(v:u32) { match v { ATTR 1 => group_call!(x::f(1)), _ => 0 } }",
                "fn f(v:u32) { match v { ATTR 1 if group_call!(x::f(1)) == 0 => 1, _ => 0 } }",
                "impl Demo { ATTR #[txplane_runtime::group_export(module=x)] fn f(n:u32)->u32{n} }",
                "trait Demo { ATTR #[txplane_runtime::group_export(module=x)] fn f(n:u32)->u32{n} }",
            ] {
                let source = body.replace("ATTR", attr);
                p.write("src/lib.rs", &source);
                assert!(
                    p.scan().err().unwrap().contains("conditional group"),
                    "{source}"
                );
            }
        }
    }
    #[test]
    fn inactive_ancestors_hide_ambiguous_calls_and_unrelated_cfg_is_allowed() {
        let p = Project::new("src/lib.rs");
        p.write(
            "src/lib.rs",
            r#"
            impl Demo {
                #[cfg(test)] fn hidden() {
                    #[cfg(custom)] group_call!(ghost::f(1));
                }
                #[cfg(custom)] fn unrelated() {}
            }
            trait DemoTrait {
                #[cfg(custom)] const VALUE: u32 = 1;
            }
            fn f(v:u32) {
                match v {
                    #[cfg(any())] 1 => { #[cfg(custom)] group_call!(ghost::f(1)); }
                    #[cfg(custom)] 2 => {}
                    _ => {}
                }
                group_call!(live::f(1));
            }
            "#,
        );
        assert_eq!(
            p.calls(),
            [GroupCall {
                target_member: "live".into(),
                export_name: "f".into()
            }]
        );
    }
    #[test]
    fn detects_added_modules_and_rejects_missing_or_ambiguous_sources() {
        let p = Project::new("src/lib.rs");
        p.write("src/lib.rs", "fn f(){}");
        assert!(p.calls().is_empty());
        p.write("src/lib.rs", "mod added;");
        assert!(p.scan().is_err());
        p.write("src/added.rs", "fn f(){ group_call!(new_member::f(1)); }");
        assert_eq!(p.calls().len(), 1);
        p.write("src/added/mod.rs", "");
        assert!(p.scan().err().unwrap().contains("ambiguous module"));
    }
    #[test]
    fn malformed_calls_are_errors_and_nested_calls_get_ids() {
        for source in [
            "fn f(){ group_call!(x(1)); }",
            "fn f(){ group_call!(x::f::<u32>(1)); }",
        ] {
            assert!(group_calls(&syn::parse_file(source).unwrap()).is_err());
        }
        let calls = group_calls(
            &syn::parse_file("fn f(){ group_call!(b::f(group_call!(a::f(1)))); }").unwrap(),
        )
        .unwrap();
        assert_eq!(
            calls
                .iter()
                .map(|c| c.target_member.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
    }
}

/// Source-derived group interface. Version 1 retains its exact scalar C ABI;
/// version 2 carries bounded encoded inputs and a u32 result.
pub fn exports(
    syntax: &syn::File,
    member: &str,
) -> Result<Vec<txplane_artifact::GroupExportV1>, String> {
    struct Inventory(Vec<syn::ItemFn>);
    impl<'a> Visit<'a> for Inventory {
        fn visit_item_fn(&mut self, f: &'a syn::ItemFn) {
            if f.attrs.iter().any(|a| {
                a.path()
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "group_export")
            }) {
                self.0.push(f.clone());
            }
            syn::visit::visit_item_fn(self, f);
        }
    }
    let schemas = crate::value::schemas(syntax)?;
    let mut inventory = Inventory(Vec::new());
    inventory.visit_file(syntax);
    let mut result = Vec::new();
    for f in inventory.0 {
        if !f.sig.generics.params.is_empty() || f.sig.generics.where_clause.is_some() {
            return Err("group exports must be monomorphic".into());
        }
        let attr = f
            .attrs
            .iter()
            .find(|a| {
                a.path()
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "group_export")
            })
            .unwrap();
        let mut module = None;
        attr.parse_nested_meta(|m| {
            if !m.path.is_ident("module") {
                return Err(m.error("expected module"));
            }
            module = Some(m.value()?.parse::<syn::Ident>()?.to_string());
            Ok(())
        })
        .map_err(|e| e.to_string())?;
        if module.as_deref() != Some(&member.replace('-', "_")) {
            return Err("group export module must match its package".into());
        }
        let mut parameters = Vec::new();
        for (i, arg) in f.sig.inputs.iter().enumerate() {
            let syn::FnArg::Typed(arg) = arg else {
                return Err("group methods unsupported".into());
            };
            if crate::entry::is_unsupported_object_parameter(&arg.ty) {
                return Err("ObjectRef/ObjectMut group parameters are not supported".into());
            }
            if matches!(arg.ty.as_ref(),syn::Type::Path(p) if p.path.is_ident("u32")) {
                parameters.push("u32".into());
            } else if crate::entry::is_string(&arg.ty) && i + 1 == f.sig.inputs.len() {
                parameters.push("string".into());
            } else if crate::entry::is_vector_u32(&arg.ty) && i + 1 == f.sig.inputs.len() {
                parameters.push("vector<u32>".into());
            } else if let syn::Type::Path(path) = arg.ty.as_ref() {
                let schema = path
                    .path
                    .get_ident()
                    .and_then(|n| schemas.get(&n.to_string()))
                    .ok_or("unknown group value schema")?;
                if txplane_artifact::entry_abi::dynamic_ordinary_size(schema.tag).is_some()
                    && i + 1 != f.sig.inputs.len()
                {
                    return Err("dynamic group struct must be last".into());
                }
                parameters.push(schema.canonical.clone());
            } else {
                return Err("unsupported group parameter".into());
            }
        }
        if parameters.len() > txplane_artifact::MAX_SCALAR_POSITIONS {
            return Err("group position budget exceeded".into());
        }
        if !matches!(&f.sig.output,syn::ReturnType::Type(_,ty) if matches!(ty.as_ref(),syn::Type::Path(p) if p.path.is_ident("u32")))
        {
            return Err("group return type must be u32".into());
        }
        let abi_version = if parameters == ["u32"] { 1 } else { 2 };
        result.push(txplane_artifact::GroupExportV1 {
            abi_version,
            name: f.sig.ident.to_string(),
            group_export_id: 0,
            rva_symbol: format!("group_{}_{}", member.replace('-', "_"), f.sig.ident),
            parameters,
            returns: vec!["u32".into()],
        });
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    for i in 0..result.len() {
        if i > 0 && result[i - 1].name == result[i].name {
            return Err("duplicate group export".into());
        }
        result[i].group_export_id = i as u32;
    }
    Ok(result)
}

pub fn target_manifest(current: &Path, target: &str) -> Result<PathBuf, String> {
    for dir in current.parent().unwrap().ancestors() {
        let manifest = dir.join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let text = fs::read_to_string(&manifest).map_err(|e| e.to_string())?;
        let cargo: toml::Value = toml::from_str(&text).map_err(|e| e.to_string())?;
        let Some(members) = cargo
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(toml::Value::as_array)
        else {
            continue;
        };
        for m in members.iter().filter_map(toml::Value::as_str) {
            let path = dir.join(m).join("Cargo.toml");
            if !path.is_file() {
                continue;
            }
            let member: toml::Value =
                toml::from_str(&fs::read_to_string(&path).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            if member["package"]["name"]
                .as_str()
                .is_some_and(|n| n.replace('-', "_") == target.replace('-', "_"))
            {
                return Ok(path);
            }
        }
        return Err(format!("group target {target} is not a workspace member"));
    }
    Err("group calls require a Cargo workspace".into())
}

#[cfg(test)]
mod typed_tests {
    use super::*;
    #[test]
    fn group_source_keeps_versions_and_canonical_schemas() {
        let source = r#"
        #[entry_value(id=1,version=1)] struct Patch{price:u32,quantity:u32}
        #[group_export(module=probe)]fn a(v:u32)->u32{v}
        #[group_export(module=probe)]fn b(v:Vec<u32>)->u32{0}
        #[group_export(module=probe)]fn c(v:Patch)->u32{0}
        #[group_export(module=probe)]fn d(v:String)->u32{0}
        "#;
        let e = exports(&syn::parse_file(source).unwrap(), "probe").unwrap();
        assert_eq!(e[0].abi_version, 1);
        assert!(e[1..].iter().all(|e| e.abi_version == 2));
        assert_eq!(e[2].parameters, ["struct_u32<1,1;price,quantity>"]);
        for ty in [
            "u64",
            "Vec<u64>",
            "Vec<u32>,v:u32",
            "String,v:u32",
            "ObjectRef<Trade>",
            "ObjectMut<Trade>",
        ] {
            let text = format!("#[group_export(module=probe)]fn f(v:{ty})->u32{{0}}");
            assert!(exports(&syn::parse_file(&text).unwrap(), "probe").is_err());
        }
    }
}
