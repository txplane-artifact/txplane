//! Parse authored Rust, retaining source positions rather than pretty-printing.
//! JSON lines make this usable without linking anything into production crates.
use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{self, BufRead},
};
use syn::{
    parse::Parser,
    punctuated::Punctuated,
    spanned::Spanned,
    visit::{self, Visit},
    Attribute, Meta, Token,
};

#[derive(Deserialize)]
struct Request {
    source: String,
    cfg: BTreeSet<String>,
    #[serde(default)]
    tokens_only: bool,
}

#[derive(Serialize, Debug)]
struct Range {
    start: usize,
    end: usize,
    reason: String,
}
#[derive(Serialize, Debug)]
struct Link {
    kind: String,
    name: String,
    path: Option<String>,
    modules: Vec<String>,
    line: usize,
}
#[derive(Serialize)]
struct Response {
    removed: Vec<Range>,
    links: Vec<Link>,
    unsafe_sites: Vec<(usize, String)>,
    macro_cfg_lines: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    physical_sloc: Option<usize>,
}

fn cfg_value(meta: &Meta, cfg: &BTreeSet<String>) -> syn::Result<bool> {
    Ok(match meta {
        Meta::Path(p) => cfg.contains(&p.to_token_stream().to_string()),
        Meta::NameValue(n) => {
            let syn::Expr::Lit(value) = &n.value else {
                return Err(syn::Error::new(n.span(), "nonliteral cfg"));
            };
            let syn::Lit::Str(value) = &value.lit else {
                return Err(syn::Error::new(n.span(), "non-string cfg"));
            };
            cfg.contains(&format!("{}={}", n.path.to_token_stream(), value.value()))
        }
        Meta::List(l) => {
            let xs = Punctuated::<Meta, Token![,]>::parse_terminated.parse2(l.tokens.clone())?;
            let values = xs
                .iter()
                .map(|x| cfg_value(x, cfg))
                .collect::<syn::Result<Vec<_>>>()?;
            if l.path.is_ident("all") {
                values.iter().all(|x| *x)
            } else if l.path.is_ident("any") {
                values.iter().any(|x| *x)
            } else if l.path.is_ident("not") && values.len() == 1 {
                !values[0]
            } else {
                return Err(syn::Error::new(l.span(), "unsupported cfg predicate"));
            }
        }
    })
}

fn expand_meta(meta: &Meta, cfg: &BTreeSet<String>, out: &mut Vec<Meta>) -> syn::Result<()> {
    if meta.path().is_ident("cfg_attr") {
        let Meta::List(l) = meta else { unreachable!() };
        let xs = Punctuated::<Meta, Token![,]>::parse_terminated.parse2(l.tokens.clone())?;
        let Some(first) = xs.first() else {
            return Err(syn::Error::new(l.span(), "empty cfg_attr"));
        };
        if cfg_value(first, cfg)? {
            for x in xs.iter().skip(1) {
                expand_meta(x, cfg, out)?;
            }
        }
    } else {
        out.push(meta.clone());
    }
    Ok(())
}

struct Census<'a> {
    cfg: &'a BTreeSet<String>,
    source: &'a str,
    starts: Vec<usize>,
    removed: Vec<Range>,
    links: Vec<Link>,
    modules: Vec<String>,
    error: Option<syn::Error>,
}

fn with_separator(source: &[u8], end: usize) -> usize {
    // syn field/argument/expression spans omit their separator. Leaving a
    // comma or semicolon on the deleted line would manufacture one SLOC.
    let mut i = end;
    loop {
        while i < source.len() && source[i].is_ascii_whitespace() {
            i += 1;
        }
        if source.get(i..i + 2) == Some(b"//") {
            while i < source.len() && source[i] != b'\n' {
                i += 1;
            }
        } else if source.get(i..i + 2) == Some(b"/*") {
            i += 2;
            let mut depth = 1;
            while i < source.len() && depth > 0 {
                if source.get(i..i + 2) == Some(b"/*") {
                    depth += 1;
                    i += 2;
                } else if source.get(i..i + 2) == Some(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else {
            break;
        }
    }
    if matches!(source.get(i), Some(b',' | b';')) {
        i + 1
    } else {
        end
    }
}

impl Census<'_> {
    fn offset(&self, p: proc_macro2::LineColumn) -> usize {
        // proc_macro2 columns are Unicode character offsets, not UTF-8 bytes.
        let start = self.starts[p.line - 1];
        start
            + self.source[start..]
                .char_indices()
                .nth(p.column)
                .map_or(self.source.len() - start, |x| x.0)
    }
    fn range(&mut self, span: Span, attrs: &[Attribute], reason: String) {
        let start = attrs
            .iter()
            .map(|a| self.offset(a.span().start()))
            .chain(std::iter::once(self.offset(span.start())))
            .min()
            .unwrap();
        self.removed.push(Range {
            start,
            end: with_separator(self.source.as_bytes(), self.offset(span.end())),
            reason,
        });
    }
    fn active(&mut self, attrs: &[Attribute], span: Span) -> bool {
        for a in attrs {
            let mut metas = Vec::new();
            if let Err(e) = expand_meta(&a.meta, self.cfg, &mut metas) {
                self.error = Some(e);
                return false;
            }
            for m in metas {
                let enabled = if m.path().is_ident("test") || m.path().is_ident("bench") {
                    Ok(false)
                } else if m.path().is_ident("cfg") {
                    match &m {
                        Meta::List(l) => syn::parse2::<Meta>(l.tokens.clone())
                            .and_then(|p| cfg_value(&p, self.cfg)),
                        _ => Err(syn::Error::new(m.span(), "malformed cfg")),
                    }
                } else {
                    Ok(true)
                };
                match enabled {
                    Ok(false) => {
                        self.range(span, attrs, m.to_token_stream().to_string());
                        return false;
                    }
                    Err(e) => {
                        self.error = Some(e);
                        return false;
                    }
                    _ => {}
                }
            }
        }
        true
    }
    fn path(&mut self, attrs: &[Attribute]) -> Option<String> {
        let mut metas = Vec::new();
        for a in attrs {
            if let Err(e) = expand_meta(&a.meta, self.cfg, &mut metas) {
                self.error = Some(e);
            }
        }
        for m in metas {
            if let Meta::NameValue(n) = m {
                if n.path.is_ident("path") {
                    if let syn::Expr::Lit(x) = n.value {
                        if let syn::Lit::Str(s) = x.lit {
                            return Some(s.value());
                        }
                    }
                }
            }
        }
        None
    }
}

macro_rules! attrs {
    ($node:expr, $enum:ident, $($variant:ident),+) => { match $node {
        $($enum::$variant(n) => n.attrs.as_slice(),)+
        $enum::Verbatim(_) => &[],
        _ => &[],
    }};
}

impl<'ast> Visit<'ast> for Census<'_> {
    fn visit_attribute(&mut self, n: &'ast Attribute) {
        // The enclosing-node handlers normally consume false predicates.
        // Do not silently retain code if a new Rust syntax location is added.
        if !self.active(std::slice::from_ref(n), n.span()) {
            self.error = Some(syn::Error::new(
                n.span(),
                "disabled cfg in an unsupported syntax location",
            ));
        }
    }
    fn visit_file(&mut self, n: &'ast syn::File) {
        if self.active(&n.attrs, n.span()) {
            visit::visit_file(self, n);
        }
    }
    fn visit_item(&mut self, n: &'ast syn::Item) {
        use syn::Item;
        let a = attrs!(
            n,
            Item,
            Const,
            Enum,
            ExternCrate,
            Fn,
            ForeignMod,
            Impl,
            Macro,
            Mod,
            Static,
            Struct,
            Trait,
            TraitAlias,
            Type,
            Union,
            Use
        );
        if self.active(a, n.span()) {
            visit::visit_item(self, n);
        }
    }
    fn visit_item_mod(&mut self, n: &'ast syn::ItemMod) {
        let path = self.path(&n.attrs);
        if let Some((_, items)) = &n.content {
            self.modules
                .push(path.unwrap_or_else(|| n.ident.to_string()));
            for item in items {
                self.visit_item(item);
            }
            self.modules.pop();
        } else {
            self.links.push(Link {
                kind: "mod".into(),
                name: n.ident.to_string(),
                path,
                modules: self.modules.clone(),
                line: n.span().start().line,
            });
        }
    }
    fn visit_impl_item(&mut self, n: &'ast syn::ImplItem) {
        use syn::ImplItem;
        if self.active(attrs!(n, ImplItem, Const, Fn, Type, Macro), n.span()) {
            visit::visit_impl_item(self, n);
        }
    }
    fn visit_trait_item(&mut self, n: &'ast syn::TraitItem) {
        use syn::TraitItem;
        if self.active(attrs!(n, TraitItem, Const, Fn, Type, Macro), n.span()) {
            visit::visit_trait_item(self, n);
        }
    }
    fn visit_foreign_item(&mut self, n: &'ast syn::ForeignItem) {
        use syn::ForeignItem;
        if self.active(attrs!(n, ForeignItem, Fn, Static, Type, Macro), n.span()) {
            visit::visit_foreign_item(self, n);
        }
    }
    fn visit_expr(&mut self, n: &'ast syn::Expr) {
        use syn::Expr;
        let a = attrs!(
            n, Expr, Array, Assign, Async, Await, Binary, Block, Break, Call, Cast, Closure, Const,
            Continue, Field, ForLoop, Group, If, Index, Infer, Let, Lit, Loop, Macro, Match,
            MethodCall, Paren, Path, Range, RawAddr, Reference, Repeat, Return, Struct, Try,
            TryBlock, Tuple, Unary, Unsafe, While, Yield
        );
        if self.active(a, n.span()) {
            visit::visit_expr(self, n);
        }
    }
    fn visit_field(&mut self, n: &'ast syn::Field) {
        if self.active(&n.attrs, n.span()) {
            visit::visit_field(self, n);
        }
    }
    fn visit_field_value(&mut self, n: &'ast syn::FieldValue) {
        if self.active(&n.attrs, n.span()) {
            visit::visit_field_value(self, n);
        }
    }
    fn visit_field_pat(&mut self, n: &'ast syn::FieldPat) {
        if self.active(&n.attrs, n.span()) {
            visit::visit_field_pat(self, n);
        }
    }
    fn visit_fn_arg(&mut self, n: &'ast syn::FnArg) {
        let attrs = match n {
            syn::FnArg::Receiver(n) => &n.attrs,
            syn::FnArg::Typed(n) => &n.attrs,
        };
        if self.active(attrs, n.span()) {
            visit::visit_fn_arg(self, n);
        }
    }
    fn visit_generic_param(&mut self, n: &'ast syn::GenericParam) {
        let attrs = match n {
            syn::GenericParam::Lifetime(n) => &n.attrs,
            syn::GenericParam::Type(n) => &n.attrs,
            syn::GenericParam::Const(n) => &n.attrs,
        };
        if self.active(attrs, n.span()) {
            visit::visit_generic_param(self, n);
        }
    }
    fn visit_variant(&mut self, n: &'ast syn::Variant) {
        if self.active(&n.attrs, n.span()) {
            visit::visit_variant(self, n);
        }
    }
    fn visit_arm(&mut self, n: &'ast syn::Arm) {
        if self.active(&n.attrs, n.span()) {
            visit::visit_arm(self, n);
        }
    }
    fn visit_local(&mut self, n: &'ast syn::Local) {
        if self.active(&n.attrs, n.span()) {
            visit::visit_local(self, n);
        }
    }
    fn visit_stmt_macro(&mut self, n: &'ast syn::StmtMacro) {
        if self.active(&n.attrs, n.span()) {
            visit::visit_stmt_macro(self, n);
        }
    }
    fn visit_macro(&mut self, n: &'ast syn::Macro) {
        if n.path.is_ident("compile_error") {
            self.error = Some(syn::Error::new(
                n.span(),
                format!(
                    "active compile_error in selected configuration: {}",
                    n.tokens
                ),
            ));
        }
        if n.path.is_ident("include") {
            self.links.push(Link {
                kind: "include".into(),
                name: n.tokens.to_string(),
                path: syn::parse2::<syn::LitStr>(n.tokens.clone())
                    .ok()
                    .map(|s| s.value()),
                modules: self.modules.clone(),
                line: n.span().start().line,
            });
        }
        // global_asm!(include_str!(...)) is authored assembly, not a generated expansion.
        if n.path
            .segments
            .last()
            .is_some_and(|s| s.ident == "global_asm")
        {
            fn includes(tokens: TokenStream, found: &mut Vec<String>) {
                let xs: Vec<_> = tokens.into_iter().collect();
                for (i, t) in xs.iter().enumerate() {
                    if let TokenTree::Ident(id) = t {
                        if id == "include_str" {
                            if let Some(TokenTree::Group(g)) = xs.get(i + 2) {
                                if let Ok(s) = syn::parse2::<syn::LitStr>(g.stream()) {
                                    found.push(s.value());
                                }
                            }
                        }
                    }
                    if let TokenTree::Group(g) = t {
                        includes(g.stream(), found);
                    }
                }
            }
            let mut paths = Vec::new();
            includes(n.tokens.clone(), &mut paths);
            for path in paths {
                self.links.push(Link {
                    kind: "assembly".into(),
                    name: path.clone(),
                    path: Some(path),
                    modules: self.modules.clone(),
                    line: n.span().start().line,
                });
            }
        }
    }
}

// Token-based source occurrences count macro templates once, never their expansions.
// Comments and strings cannot manufacture unsafe occurrences.
fn token_audit(
    ts: TokenStream,
    unsafe_sites: &mut Vec<(usize, String)>,
    cfg_lines: &mut Vec<usize>,
) {
    let xs: Vec<_> = ts.into_iter().collect();
    for (i, t) in xs.iter().enumerate() {
        if let TokenTree::Ident(id) = t {
            if id == "unsafe" {
                let kind = match xs.get(i + 1) {
                    Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Brace => {
                        "block".to_string()
                    }
                    Some(TokenTree::Group(g))
                        if g.delimiter() == proc_macro2::Delimiter::Parenthesis =>
                    {
                        "attribute".to_string()
                    }
                    Some(TokenTree::Ident(next)) => next.to_string(),
                    _ => "other".to_string(),
                };
                unsafe_sites.push((id.span().start().line, kind));
            }
            if id == "cfg" || id == "cfg_attr" {
                cfg_lines.push(id.span().start().line);
            }
        }
        if let TokenTree::Group(g) = t {
            token_audit(g.stream(), unsafe_sites, cfg_lines);
        }
    }
}

// Mark the physical source lines occupied by authored Rust tokens, before expansion.
fn mark_code_lines(tokens: TokenStream, source: &str, lines: &mut [bool]) {
    for token in tokens {
        let span = token.span();
        // proc_macro2 desugars doc comments into #, ! and [doc = ...] tokens.
        // All of those spans point back to the original comment.
        let possible_doc = matches!(&token, TokenTree::Punct(p) if matches!(p.as_char(), '#' | '!'))
            || matches!(&token, TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket);
        if possible_doc && source[span.byte_range()].starts_with('/') {
            continue;
        }
        let first = span.start().line - 1;
        match token {
            TokenTree::Group(group) => {
                if group.delimiter() != Delimiter::None {
                    lines[first] = true;
                    lines[group.span_close().start().line - 1] = true;
                }
                mark_code_lines(group.stream(), source, lines);
            }
            TokenTree::Literal(_) if span.end().line != first + 1 => {
                for (i, fragment) in source[span.byte_range()].split('\n').enumerate() {
                    if !fragment.trim().is_empty() {
                        lines[first + i] = true;
                    }
                }
            }
            _ => lines[first] = true,
        }
    }
}

fn analyze(r: Request) -> syn::Result<Response> {
    let source = r.source.strip_prefix('\u{feff}').unwrap_or(&r.source);
    if r.tokens_only {
        let (mut unsafe_sites, mut macro_cfg_lines) = (Vec::new(), Vec::new());
        // A Unix interpreter directive is one authored line. syn distinguishes it
        // from Rust inner attributes, including whitespace/comments before '['.
        let shebang = if source
            .strip_prefix("#!")
            .is_some_and(|s| !s.starts_with('['))
        {
            syn::parse_file(source)?.shebang
        } else {
            None
        };
        let body = &source[shebang.as_ref().map_or(0, String::len)..];
        let tokens = body.parse::<TokenStream>()?;
        let mut code_lines = vec![false; body.lines().count()];
        mark_code_lines(tokens.clone(), body, &mut code_lines);
        token_audit(tokens, &mut unsafe_sites, &mut macro_cfg_lines);
        return Ok(Response {
            removed: Vec::new(),
            links: Vec::new(),
            unsafe_sites,
            macro_cfg_lines,
            physical_sloc: Some(
                code_lines.into_iter().filter(|&code| code).count()
                    + usize::from(shebang.is_some()),
            ),
        });
    }
    let ast = syn::parse_file(source)?;
    // syn strips a BOM and shebang. Keep byte offsets in the original Git blob.
    let prefix_bytes = r.source.len() - source.len() + ast.shebang.as_ref().map_or(0, String::len);
    let mut starts = vec![prefix_bytes];
    for (i, b) in r.source.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    let mut v = Census {
        cfg: &r.cfg,
        source: &r.source,
        starts,
        removed: Vec::new(),
        links: Vec::new(),
        modules: Vec::new(),
        error: None,
    };
    v.visit_file(&ast);
    if let Some(e) = v.error {
        return Err(e);
    }
    let mut masked = r.source.as_bytes().to_vec();
    for range in &v.removed {
        for b in &mut masked[range.start..range.end] {
            if *b != b'\n' && *b != b'\r' {
                *b = b' ';
            }
        }
    }
    let ts = std::str::from_utf8(&masked[prefix_bytes..])
        .unwrap()
        .parse::<TokenStream>()?;
    let (mut unsafe_sites, mut cfg_lines) = (Vec::new(), Vec::new());
    token_audit(ts, &mut unsafe_sites, &mut cfg_lines);
    Ok(Response {
        removed: v.removed,
        links: v.links,
        unsafe_sites,
        macro_cfg_lines: cfg_lines,
        physical_sloc: None,
    })
}

fn main() {
    for line in io::stdin().lock().lines() {
        let answer = line
            .map_err(|e| e.to_string())
            .and_then(|line| serde_json::from_str::<Request>(&line).map_err(|e| e.to_string()))
            .and_then(|r| analyze(r).map_err(|e| format!("line {}: {}", e.span().start().line, e)));
        match answer {
            Ok(r) => println!("{}", serde_json::to_string(&r).unwrap()),
            Err(error) => println!("{}", serde_json::json!({"error": error})),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(s: &str, cfg: &[&str]) -> Response {
        analyze(Request {
            source: s.into(),
            cfg: cfg.iter().map(|s| s.to_string()).collect(),
            tokens_only: false,
        })
        .unwrap()
    }
    fn sloc(source: &str) -> usize {
        analyze(Request {
            source: source.into(),
            cfg: BTreeSet::new(),
            tokens_only: true,
        })
        .unwrap()
        .physical_sloc
        .unwrap()
    }
    #[test]
    fn comments_and_doc_comments_do_not_add_rust_lines() {
        assert_eq!(
            sloc("/* outer\n /* nested */\n still comment\n*/\nfn ok() {}"),
            1
        );
        assert_eq!(
            sloc("//! inner\n/// outer\n/*! block */\n/** docs\n * more\n */"),
            0
        );
        assert_eq!(sloc("/** docs */ fn ok() {} // comment"), 1);
        assert_eq!(sloc("#[doc = \"explicit attribute\"]\nfn f() {}"), 2);
        assert_eq!(sloc("fn f(\n  // arguments\n) {\n  /* nothing */\n}"), 3);
    }
    #[test]
    fn multiline_literals_count_data_including_comment_markers() {
        let source = "const café: &str = r##\"\r\n// literal\r\n\t  \r\n/* literal */\r\n\"##;";
        assert_eq!(sloc(source), 4);
        assert_eq!(sloc("const X: &[u8] = b\"a\n// b\n\nc\"; // tail"), 3);
    }
    #[test]
    fn file_prefixes_preserve_source_positions() {
        let source = "\u{feff}#[cfg(test)] fn résumé() {} fn live() {}";
        let range = &run(source, &[]).removed[0];
        assert_eq!(&source[range.start..range.end], "#[cfg(test)] fn résumé() {}");
        assert_eq!(sloc("\u{feff}/// doc\nfn f() {}"), 1);
        let script = "#!/path/with'apostrophe\n#![allow(unused)]\nunsafe fn f() {}";
        assert_eq!(sloc(script), 3);
        assert_eq!(run(script, &[]).unsafe_sites, vec![(3, "fn".into())]);
        assert_eq!(
            sloc("#! /* inner attribute */ [allow(unused)]\nfn f() {}"),
            2
        );
    }
    #[test]
    fn count_follows_physical_newlines_and_eof() {
        assert_eq!(sloc(""), 0);
        assert_eq!(sloc("  \r\n\t"), 0);
        assert_eq!(sloc("fn f() { first(); second(); }"), 1);
        assert_eq!(sloc("fn f() {\n    first();\n    second();\n}"), 4);
        assert_eq!(
            sloc("fn f() {\r\n    first();\r\n    second();\r\n}\r\n"),
            4
        );
    }
    #[test]
    fn physical_sloc_has_no_column_limit() {
        let statement = "let _ = 1;";
        let half = statement.repeat(5_000);
        assert_eq!(sloc(&format!("fn f() {{ {half} {half} }}")), 1);
        assert_eq!(sloc(&format!("fn f() {{\n{half}\n{half}\n}}")), 4);
    }
    #[test]
    fn nested_test_and_cfg_attr_paths() {
        let r = run("#[cfg(test)] mod tests { unsafe fn bad(){} }\n#[cfg_attr(not(feature=\"on\"),path=\"off.rs\")] mod branch;\nunsafe fn real(){}", &[]);
        assert_eq!(r.removed.len(), 1);
        assert_eq!(r.unsafe_sites.len(), 1);
        assert_eq!(r.links[0].path.as_deref(), Some("off.rs"));
    }
    #[test]
    fn fields_methods_statements_and_strings() {
        let r = run("struct A { #[cfg(test)] x:u8, y:u8 } impl A { #[cfg(test)] unsafe fn test(){} fn f(){ #[cfg(test)] let x = unsafe { 1 }; let s=\"unsafe {}\"; } }", &[]);
        assert_eq!(r.removed.len(), 3);
        assert!(r.unsafe_sites.is_empty());
    }
    #[test]
    fn unicode_offsets_and_macro_source_occurrences() {
        let r = run("fn café() {} #[cfg(test)] unsafe fn naïve() {}\nmacro_rules! one { () => { unsafe { work() } } }", &[]);
        assert_eq!(r.unsafe_sites, vec![(2, "block".into())]);
    }
    #[test]
    fn same_line_live_code_survives_and_unknown_predicate_fails() {
        let r = run("#[cfg(test)] fn gone(){} unsafe fn live(){}", &[]);
        assert_eq!(r.unsafe_sites.len(), 1);
        assert!(analyze(Request {
            source: "#[cfg(mystery(x))] fn f(){}".into(),
            cfg: BTreeSet::new(),
            tokens_only: false
        })
        .is_err());
    }
    #[test]
    fn invalid_build_configuration_is_not_a_production_count() {
        assert!(analyze(Request {
            source: "compile_error!(\"invalid\");".into(),
            cfg: BTreeSet::new(),
            tokens_only: false
        })
        .is_err());
        run(
            "#[cfg(test)] compile_error!(\"test-only\"); fn live(){}",
            &[],
        );
    }
}
