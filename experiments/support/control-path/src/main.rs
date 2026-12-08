//! Syntax evidence only. Unresolved calls/macros are retained, never called a proof.
use quote::ToTokens;
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, BufRead},
};
use syn::{
    spanned::Spanned,
    visit::{self, Visit},
};

fn tokens(value: &impl ToTokens) -> String {
    value.to_token_stream().to_string()
}
fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("test")
            || (a.path().is_ident("cfg")
                && matches!(&a.meta, syn::Meta::List(l) if tokens(&l.tokens) == "test"))
    })
}

#[derive(Default)]
struct Body {
    calls: Vec<Value>,
    branches: Vec<Value>,
    macros: Vec<Value>,
}
impl<'a> Visit<'a> for Body {
    fn visit_expr_call(&mut self, e: &'a syn::ExprCall) {
        self.calls
            .push(json!({"kind":"call", "target":tokens(&e.func), "line":e.span().start().line}));
        visit::visit_expr_call(self, e);
    }
    fn visit_expr_method_call(&mut self, e: &'a syn::ExprMethodCall) {
        self.calls
            .push(json!({"kind":"method", "target":e.method.to_string(),
            "receiver":tokens(&e.receiver), "line":e.span().start().line}));
        visit::visit_expr_method_call(self, e);
    }
    fn visit_expr_if(&mut self, e: &'a syn::ExprIf) {
        self.branches
            .push(json!({"kind":"if", "condition":tokens(&e.cond), "line":e.span().start().line}));
        visit::visit_expr_if(self, e);
    }
    fn visit_expr_match(&mut self, e: &'a syn::ExprMatch) {
        self.branches.push(json!({"kind":"match", "condition":tokens(&e.expr),
            "arms":e.arms.iter().map(|a| tokens(&a.pat)).collect::<Vec<_>>(), "line":e.span().start().line}));
        visit::visit_expr_match(self, e);
    }
    fn visit_expr_return(&mut self, e: &'a syn::ExprReturn) {
        self.branches
            .push(json!({"kind":"return", "value":tokens(e), "line":e.span().start().line}));
        visit::visit_expr_return(self, e);
    }
    fn visit_expr_try(&mut self, e: &'a syn::ExprTry) {
        self.branches.push(
            json!({"kind":"propagate", "value":tokens(&e.expr), "line":e.span().start().line}),
        );
        visit::visit_expr_try(self, e);
    }
    fn visit_macro(&mut self, m: &'a syn::Macro) {
        self.macros.push(json!({"name":tokens(&m.path), "tokens":tokens(&m.tokens), "line":m.span().start().line}));
    }
    // Nested functions are indexed separately; do not attribute their calls to the enclosing body.
    fn visit_item_fn(&mut self, _: &'a syn::ItemFn) {}
}

#[derive(Default)]
struct Index {
    scope: Vec<String>,
    functions: Vec<Value>,
    macros: Vec<Value>,
}
impl Index {
    fn function(&mut self, sig: &syn::Signature, attrs: &[syn::Attribute], block: &syn::Block) {
        if test_only(attrs) {
            return;
        }
        let mut body = Body::default();
        body.visit_block(block);
        let scope = self.scope.join("::");
        self.functions
            .push(json!({"name":sig.ident.to_string(), "scope":scope,
            "line":sig.span().start().line, "end_line":block.span().end().line,
            "signature":tokens(sig), "attributes":attrs.iter().map(tokens).collect::<Vec<_>>(),
            "calls":body.calls, "branches":body.branches, "macros":body.macros}));
        self.scope.push(sig.ident.to_string());
        visit::visit_block(self, block);
        self.scope.pop();
    }
}
impl<'a> Visit<'a> for Index {
    fn visit_item_mod(&mut self, m: &'a syn::ItemMod) {
        if test_only(&m.attrs) {
            return;
        }
        self.scope.push(m.ident.to_string());
        visit::visit_item_mod(self, m);
        self.scope.pop();
    }
    fn visit_item_impl(&mut self, i: &'a syn::ItemImpl) {
        if test_only(&i.attrs) {
            return;
        }
        let name = match &i.trait_ {
            Some((_, t, _)) => format!("{} as {}", tokens(&i.self_ty), tokens(t)),
            None => tokens(&i.self_ty),
        };
        self.scope.push(name);
        visit::visit_item_impl(self, i);
        self.scope.pop();
    }
    fn visit_item_fn(&mut self, f: &'a syn::ItemFn) {
        self.function(&f.sig, &f.attrs, &f.block);
    }
    fn visit_impl_item_fn(&mut self, f: &'a syn::ImplItemFn) {
        self.function(&f.sig, &f.attrs, &f.block);
    }
    fn visit_trait_item_fn(&mut self, f: &'a syn::TraitItemFn) {
        if let Some(block) = &f.default {
            self.function(&f.sig, &f.attrs, block);
        }
    }
    fn visit_item_macro(&mut self, m: &'a syn::ItemMacro) {
        if !test_only(&m.attrs) {
            self.macros.push(json!({"name":tokens(&m.mac.path),
            "tokens":tokens(&m.mac.tokens), "line":m.span().start().line}));
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::path::PathBuf::from(env::args().nth(1).ok_or("source root required")?);
    for line in io::stdin().lock().lines() {
        let file = line?;
        let relative = std::path::Path::new(&file);
        if relative.is_absolute()
            || relative
                .components()
                .any(|p| p == std::path::Component::ParentDir)
        {
            return Err("source path escapes root".into());
        }
        let syntax = syn::parse_file(&fs::read_to_string(root.join(&file))?)?;
        let mut index = Index::default();
        index.visit_file(&syntax);
        println!(
            "{}",
            json!({"file":file,"functions":index.functions,"item_macros":index.macros})
        );
    }
    Ok(())
}
