#![forbid(unsafe_code)]
//! Zero-external-dependency procedural derive macro for [`PodContinuation`]
//! (`EXEC-MODEL-SPEC v0.6.0 §4.1`, `ARCH-QA-LOG QA-018 §1`).
//!
//! Parses Rust struct declarations directly from sysroot `proc_macro::TokenStream`
//! with zero third-party crates, enforcing at compile time:
//! 1. Non-generic `#[repr(C)]` named-field struct with at least one field
//!    (rejecting enums, unions, tuple/unit/empty structs, generics/lifetimes,
//!    and `packed`/`simd`/`transparent`/integer `repr` modifiers).
//! 2. Recursive `PodContinuation` bounds on every field type.
//! 3. Exact zero implicit padding (`size_of::<Self>() == sum(size_of::<FieldTy>())`).
//! 4. Deterministic compile-time BLAKE3 `SCHEMA_HASH` under context
//!    `"HALOS-v0.6.0-NATIVE-FRAME-SCHEMA-v2"`.
//! 5. Field-wise `validate_bytes(&[u8]) -> bool` verification before forming `&mut Self`.

extern crate proc_macro;

use proc_macro::{Delimiter, Spacing, TokenStream, TokenTree};
use std::fmt::Write as _;

struct ParsedField {
    ident_raw: String,
    name_str: String,
    ty_tokens: String,
}

struct ParsedStruct {
    ident_raw: String,
    name_str: String,
    fields: Vec<ParsedField>,
}

fn compile_error(msg: &str) -> TokenStream {
    let escaped = format!("{msg:?}");
    format!("compile_error!({escaped});")
        .parse()
        .expect("valid compile_error! token stream")
}

/// Derive `halos_rt::PodContinuation` for a flat, zero-padding `#[repr(C)]`
/// stackless continuation struct (`EXEC-MODEL-SPEC v0.6.0 §4.1`, `QA-018 §1`).
#[proc_macro_derive(PodContinuation)]
pub fn derive_pod_continuation(input: TokenStream) -> TokenStream {
    match parse_and_expand(input) {
        Ok(ts) => ts,
        Err(msg) => compile_error(&msg),
    }
}

fn parse_and_expand(input: TokenStream) -> Result<TokenStream, String> {
    let parsed = parse_struct(input)?;
    let code = generate_impl(&parsed);
    code.parse::<TokenStream>()
        .map_err(|e| format!("PodContinuation macro failed to emit valid tokens: {e}"))
}

fn parse_struct(input: TokenStream) -> Result<ParsedStruct, String> {
    let tokens: Vec<TokenTree> = input.into_iter().collect();
    let mut pos = 0usize;
    let mut has_repr_c = false;

    // 1. Parse outer attributes (`#[...]`).
    while pos < tokens.len() {
        match &tokens[pos] {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                pos += 1;
                if pos >= tokens.len() {
                    return Err("unexpected end of input after `#`".into());
                }
                match &tokens[pos] {
                    TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket => {
                        check_outer_attr(g.stream(), &mut has_repr_c)?;
                        pos += 1;
                    }
                    _ => {
                        return Err("expected `[...]` attribute group after `#`".into());
                    }
                }
            }
            _ => break,
        }
    }

    // 2. Skip optional visibility (`pub` or `pub(...)`).
    if let Some(TokenTree::Ident(id)) = tokens.get(pos)
        && id.to_string() == "pub"
    {
        pos += 1;
        if let Some(TokenTree::Group(g)) = tokens.get(pos)
            && g.delimiter() == Delimiter::Parenthesis
        {
            pos += 1;
        }
    }

    // 3. Expect `struct` keyword (reject `enum`, `union`, etc.).
    match tokens.get(pos) {
        Some(TokenTree::Ident(id)) if id.to_string() == "struct" => {
            pos += 1;
        }
        Some(TokenTree::Ident(id)) => {
            return Err(format!(
                "PodContinuation can only be derived on #[repr(C)] named-field structs, not `{id}`"
            ));
        }
        _ => {
            return Err("PodContinuation expected `struct` item".into());
        }
    }

    // 4. Struct identifier.
    let (ident_raw, name_str) = match tokens.get(pos) {
        Some(TokenTree::Ident(id)) => {
            pos += 1;
            let raw = id.to_string();
            let clean = raw.strip_prefix("r#").unwrap_or(&raw).to_string();
            (raw, clean)
        }
        _ => return Err("PodContinuation expected struct identifier".into()),
    };

    // 5. Reject generics, `where` clauses, tuple structs, and unit structs.
    match tokens.get(pos) {
        Some(TokenTree::Punct(p)) if p.as_char() == '<' => {
            return Err(
                "PodContinuation does not allow generic type or lifetime parameters".into(),
            );
        }
        Some(TokenTree::Ident(id)) if id.to_string() == "where" => {
            return Err("PodContinuation does not allow `where` clauses".into());
        }
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
            return Err(
                "PodContinuation does not allow tuple structs; declare named fields".into(),
            );
        }
        Some(TokenTree::Punct(p)) if p.as_char() == ';' => {
            return Err(
                "PodContinuation does not allow unit structs; at least one field is required"
                    .into(),
            );
        }
        _ => {}
    }

    // 6. Enforce `#[repr(C)]`.
    if !has_repr_c {
        return Err(
            "PodContinuation requires `#[repr(C)]` on the struct (optionally with `align(N)`)"
                .into(),
        );
    }

    // 7. Parse braced named fields `{ ... }`.
    let fields_stream = match tokens.get(pos) {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
            pos += 1;
            g.stream()
        }
        _ => {
            return Err(
                "PodContinuation expected braced named fields `{ field: Type, ... }`".into(),
            );
        }
    };

    if pos != tokens.len() {
        return Err("unexpected trailing tokens after struct definition".into());
    }

    let fields = parse_named_fields(fields_stream)?;
    if fields.is_empty() {
        return Err(
            "PodContinuation requires at least one field (empty structs are forbidden)".into(),
        );
    }

    Ok(ParsedStruct {
        ident_raw,
        name_str,
        fields,
    })
}

fn check_outer_attr(stream: TokenStream, has_repr_c: &mut bool) -> Result<(), String> {
    let attr_tokens: Vec<TokenTree> = stream.into_iter().collect();
    let Some(TokenTree::Ident(first)) = attr_tokens.first() else {
        return Ok(());
    };
    if first.to_string() != "repr" {
        return Ok(());
    }
    let Some(TokenTree::Group(args)) = attr_tokens.get(1) else {
        return Err("malformed `#[repr]` attribute on PodContinuation struct".into());
    };
    if args.delimiter() != Delimiter::Parenthesis || attr_tokens.len() != 2 {
        return Err("malformed `#[repr(...)]` attribute on PodContinuation struct".into());
    }

    let inner: Vec<TokenTree> = args.stream().into_iter().collect();
    let mut i = 0usize;
    while i < inner.len() {
        let TokenTree::Ident(modifier) = &inner[i] else {
            return Err(format!(
                "unexpected token `{}` inside #[repr(...)] on PodContinuation struct",
                inner[i]
            ));
        };
        let mod_name = modifier.to_string();
        i += 1;
        match mod_name.as_str() {
            "C" => {
                *has_repr_c = true;
            }
            "align" => {
                // Allow `#[repr(C, align(N))]`; the generated zero-padding assertion
                // still rejects any implicit tail padding.
                match inner.get(i) {
                    Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
                        i += 1;
                    }
                    _ => {
                        return Err(
                            "expected `align(N)` inside #[repr(...)] on PodContinuation struct"
                                .into(),
                        );
                    }
                }
            }
            other => {
                return Err(format!(
                    "PodContinuation forbids #[repr({other})]; only #[repr(C)] (optionally with align(N)) is permitted"
                ));
            }
        }
        if let Some(TokenTree::Punct(p)) = inner.get(i) {
            if p.as_char() == ',' {
                i += 1;
            } else {
                return Err(format!(
                    "unexpected punctuation `{p}` inside #[repr(...)] on PodContinuation struct"
                ));
            }
        } else if i < inner.len() {
            return Err("expected `,` between #[repr(...)] modifiers".into());
        }
    }
    Ok(())
}

fn parse_named_fields(stream: TokenStream) -> Result<Vec<ParsedField>, String> {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut pos = 0usize;
    let mut fields = Vec::new();

    while pos < tokens.len() {
        // Skip field attributes (`#[...]`, e.g., doc comments).
        while pos < tokens.len() {
            if let TokenTree::Punct(p) = &tokens[pos]
                && p.as_char() == '#'
            {
                pos += 1;
                match tokens.get(pos) {
                    Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Bracket => {
                        pos += 1;
                    }
                    _ => {
                        return Err("expected `[...]` attribute group on struct field".into());
                    }
                }
            } else {
                break;
            }
        }

        if pos >= tokens.len() {
            break;
        }

        // Skip optional field visibility (`pub` / `pub(...)`).
        if let Some(TokenTree::Ident(id)) = tokens.get(pos)
            && id.to_string() == "pub"
        {
            pos += 1;
            if let Some(TokenTree::Group(g)) = tokens.get(pos)
                && g.delimiter() == Delimiter::Parenthesis
            {
                pos += 1;
            }
        }

        // Field name.
        let (ident_raw, name_str) = match tokens.get(pos) {
            Some(TokenTree::Ident(id)) => {
                pos += 1;
                let raw = id.to_string();
                let clean = raw.strip_prefix("r#").unwrap_or(&raw).to_string();
                (raw, clean)
            }
            _ => return Err("expected named field identifier in PodContinuation struct".into()),
        };

        // Expect `:`.
        match tokens.get(pos) {
            Some(TokenTree::Punct(p)) if p.as_char() == ':' => {
                pos += 1;
            }
            _ => {
                return Err(format!(
                    "expected `:` after field `{name_str}` in PodContinuation struct"
                ));
            }
        }

        // Collect field type tokens up to top-level `,` or end of brace.
        let ty_start = pos;
        let mut angle_depth = 0usize;
        while pos < tokens.len() {
            match &tokens[pos] {
                TokenTree::Punct(p) if p.as_char() == ',' && angle_depth == 0 => {
                    break;
                }
                TokenTree::Punct(p) if p.as_char() == '<' => {
                    angle_depth += 1;
                    pos += 1;
                }
                TokenTree::Punct(p) if p.as_char() == '>' => {
                    let is_arrow = pos > ty_start
                        && matches!(
                            &tokens[pos - 1],
                            TokenTree::Punct(prev)
                                if prev.as_char() == '-' && prev.spacing() == Spacing::Joint
                        );
                    if !is_arrow {
                        angle_depth = angle_depth.saturating_sub(1);
                    }
                    pos += 1;
                }
                _ => {
                    pos += 1;
                }
            }
        }

        if pos == ty_start {
            return Err(format!(
                "missing type for field `{name_str}` in PodContinuation struct"
            ));
        }

        let mut ty_tokens = String::new();
        format_tokens(&tokens[ty_start..pos], &mut ty_tokens);
        let ty_tokens = ty_tokens.trim().to_string();

        // Consume optional comma.
        if let Some(TokenTree::Punct(p)) = tokens.get(pos)
            && p.as_char() == ','
        {
            pos += 1;
        }

        fields.push(ParsedField {
            ident_raw,
            name_str,
            ty_tokens,
        });
    }

    Ok(fields)
}

fn format_tokens(tokens: &[TokenTree], out: &mut String) {
    for (idx, tt) in tokens.iter().enumerate() {
        let joint = match tt {
            TokenTree::Punct(p) => {
                out.push(p.as_char());
                p.spacing() == Spacing::Joint
            }
            TokenTree::Group(g) => {
                let (open, close) = match g.delimiter() {
                    Delimiter::Parenthesis => ("(", ")"),
                    Delimiter::Bracket => ("[", "]"),
                    Delimiter::Brace => ("{", "}"),
                    Delimiter::None => ("", ""),
                };
                out.push_str(open);
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                format_tokens(&inner, out);
                out.push_str(close);
                false
            }
            other => {
                let _ = write!(out, "{other}");
                false
            }
        };
        if !joint && idx + 1 < tokens.len() {
            out.push(' ');
        }
    }
}

fn generate_impl(parsed: &ParsedStruct) -> String {
    let struct_ident = &parsed.ident_raw;
    let struct_name_lit = format!("{:?}", parsed.name_str);
    let struct_name_len = parsed.name_str.len() as u32;
    let field_count = parsed.fields.len() as u32;

    let mut field_bounds = String::new();
    let mut sum_expr = String::new();
    let mut hash_fields = String::new();
    let mut validate_fields = String::new();

    for (idx, field) in parsed.fields.iter().enumerate() {
        let f_ident = &field.ident_raw;
        let f_name_lit = format!("{:?}", field.name_str);
        let f_name_len = field.name_str.len() as u32;
        let f_ty = &field.ty_tokens;

        let _ = writeln!(&mut field_bounds, "    __assert_pod_field::<{f_ty}>();");

        if idx > 0 {
            sum_expr.push_str(" + ");
        }
        let _ = write!(&mut sum_expr, "::core::mem::size_of::<{f_ty}>()");

        let _ = writeln!(
            &mut hash_fields,
            "        __h.update(&({f_name_len}u32).to_le_bytes());\n\
             \x20       __h.update(({f_name_lit}).as_bytes());\n\
             \x20       __h.update(&(::core::mem::offset_of!(Self, {f_ident}) as u32).to_le_bytes());\n\
             \x20       __h.update(&(::core::mem::size_of::<{f_ty}>() as u32).to_le_bytes());\n\
             \x20       __h.update(&<{f_ty} as ::halos_rt::PodContinuation>::SCHEMA_HASH);"
        );

        let _ = writeln!(
            &mut validate_fields,
            "        {{\n\
             \x20           let __off = ::core::mem::offset_of!(Self, {f_ident});\n\
             \x20           let __sz = ::core::mem::size_of::<{f_ty}>();\n\
             \x20           if !<{f_ty} as ::halos_rt::PodContinuation>::validate_bytes(&bytes[__off..__off + __sz]) {{\n\
             \x20               return false;\n\
             \x20           }}\n\
             \x20       }}"
        );
    }

    format!(
        "const _: () = {{\n\
         \x20   const fn __assert_pod_field<T: ::halos_rt::PodContinuation>() {{}}\n\
         {field_bounds}\
         \x20   const __SUM_FIELD_BYTES: usize = {sum_expr};\n\
         \x20   assert!(\n\
         \x20       ::core::mem::size_of::<{struct_ident}>() > 0,\n\
         \x20       \"PodContinuation struct must have non-zero size\"\n\
         \x20   );\n\
         \x20   assert!(\n\
         \x20       ::core::mem::size_of::<{struct_ident}>() == __SUM_FIELD_BYTES,\n\
         \x20       \"PodContinuation struct must have zero implicit padding (add explicit `_pad: [u8; N]` fields)\"\n\
         \x20   );\n\
         \x20   assert!(\n\
         \x20       ::core::mem::align_of::<{struct_ident}>() <= 16,\n\
         \x20       \"PodContinuation alignment must be <= 16 bytes\"\n\
         \x20   );\n\
         }};\n\
         \n\
         // SAFETY: `#[derive(PodContinuation)]` verified #[repr(C)], non-generic named fields,\n\
         // recursive `PodContinuation` bounds on every field, zero implicit padding, and\n\
         // deterministic BLAKE3 `SCHEMA_HASH` + field-wise `validate_bytes`.\n\
         unsafe impl ::halos_rt::PodContinuation for {struct_ident} {{\n\
         \x20   const SCHEMA_HASH: [u8; 32] = {{\n\
         \x20       let mut __h = ::halos_rt::__private::Hasher::new_derive_key(\n\
         \x20           ::halos_rt::POD_SCHEMA_HASH_CONTEXT,\n\
         \x20       );\n\
         \x20       __h.update(b\"struct:\");\n\
         \x20       __h.update(&({struct_name_len}u32).to_le_bytes());\n\
         \x20       __h.update(({struct_name_lit}).as_bytes());\n\
         \x20       __h.update(&(::core::mem::size_of::<Self>() as u32).to_le_bytes());\n\
         \x20       __h.update(&(::core::mem::align_of::<Self>() as u32).to_le_bytes());\n\
         \x20       __h.update(&({field_count}u32).to_le_bytes());\n\
         {hash_fields}\
         \x20       __h.finalize()\n\
         \x20   }};\n\
         \n\
         \x20   #[inline]\n\
         \x20   fn validate_bytes(bytes: &[u8]) -> bool {{\n\
         \x20       if bytes.len() != ::core::mem::size_of::<Self>() {{\n\
         \x20           return false;\n\
         \x20       }}\n\
         {validate_fields}\
         \x20       true\n\
         \x20   }}\n\
         }}\n"
    )
}
