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
    match format!("compile_error!({escaped});").parse() {
        Ok(ts) => ts,
        Err(err) => panic!("valid compile_error! token stream: {err}"),
    }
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

fn skip_outer_attrs(
    tokens: &[TokenTree],
    pos: &mut usize,
    has_repr_c: &mut bool,
) -> Result<(), String> {
    while *pos < tokens.len() {
        match &tokens[*pos] {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                *pos += 1;
                if *pos >= tokens.len() {
                    return Err("unexpected end of input after `#`".into());
                }
                match &tokens[*pos] {
                    TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket => {
                        check_outer_attr(g.stream(), has_repr_c)?;
                        *pos += 1;
                    }
                    _ => {
                        return Err("expected `[...]` attribute group after `#`".into());
                    }
                }
            }
            _ => break,
        }
    }
    Ok(())
}

fn skip_visibility(tokens: &[TokenTree], pos: &mut usize) {
    if let Some(TokenTree::Ident(id)) = tokens.get(*pos)
        && id.to_string() == "pub"
    {
        *pos += 1;
        if let Some(TokenTree::Group(g)) = tokens.get(*pos)
            && g.delimiter() == Delimiter::Parenthesis
        {
            *pos += 1;
        }
    }
}

fn reject_non_braced_struct_modifiers(tokens: &[TokenTree], pos: usize) -> Result<(), String> {
    match tokens.get(pos) {
        Some(TokenTree::Punct(p)) if p.as_char() == '<' => Err(
            "PodContinuation does not allow generic type or lifetime parameters".into(),
        ),
        Some(TokenTree::Ident(id)) if id.to_string() == "where" => {
            Err("PodContinuation does not allow `where` clauses".into())
        }
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => Err(
            "PodContinuation does not allow tuple structs; declare named fields".into(),
        ),
        Some(TokenTree::Punct(p)) if p.as_char() == ';' => Err(
            "PodContinuation does not allow unit structs; at least one field is required".into(),
        ),
        _ => Ok(()),
    }
}

fn parse_struct(input: TokenStream) -> Result<ParsedStruct, String> {
    let tokens: Vec<TokenTree> = input.into_iter().collect();
    let mut pos = 0usize;
    let mut has_repr_c = false;

    skip_outer_attrs(&tokens, &mut pos, &mut has_repr_c)?;
    skip_visibility(&tokens, &mut pos);

    // Expect `struct` keyword (reject `enum`, `union`, etc.).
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

    let (ident_raw, name_str) = match tokens.get(pos) {
        Some(TokenTree::Ident(id)) => {
            pos += 1;
            let raw = id.to_string();
            let clean = raw.strip_prefix("r#").unwrap_or(&raw).to_string();
            (raw, clean)
        }
        _ => return Err("PodContinuation expected struct identifier".into()),
    };

    reject_non_braced_struct_modifiers(&tokens, pos)?;

    if !has_repr_c {
        return Err(
            "PodContinuation requires `#[repr(C)]` on the struct (optionally with `align(N)`)"
                .into(),
        );
    }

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

fn skip_field_attrs(tokens: &[TokenTree], pos: &mut usize) -> Result<(), String> {
    while *pos < tokens.len() {
        if let TokenTree::Punct(p) = &tokens[*pos]
            && p.as_char() == '#'
        {
            *pos += 1;
            match tokens.get(*pos) {
                Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Bracket => {
                    *pos += 1;
                }
                _ => {
                    return Err("expected `[...]` attribute group on struct field".into());
                }
            }
        } else {
            break;
        }
    }
    Ok(())
}

fn scan_field_type_end(tokens: &[TokenTree], ty_start: usize) -> usize {
    let mut pos = ty_start;
    let mut angle_depth = 0usize;
    while pos < tokens.len() {
        match &tokens[pos] {
            TokenTree::Punct(p) if p.as_char() == ',' && angle_depth == 0 => break,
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
            _ => pos += 1,
        }
    }
    pos
}

fn parse_named_fields(stream: TokenStream) -> Result<Vec<ParsedField>, String> {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut pos = 0usize;
    let mut fields = Vec::new();

    while pos < tokens.len() {
        skip_field_attrs(&tokens, &mut pos)?;
        if pos >= tokens.len() {
            break;
        }
        skip_visibility(&tokens, &mut pos);

        let (ident_raw, name_str) = match tokens.get(pos) {
            Some(TokenTree::Ident(id)) => {
                pos += 1;
                let raw = id.to_string();
                let clean = raw.strip_prefix("r#").unwrap_or(&raw).to_string();
                (raw, clean)
            }
            _ => return Err("expected named field identifier in PodContinuation struct".into()),
        };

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

        let ty_start = pos;
        pos = scan_field_type_end(&tokens, ty_start);
        if pos == ty_start {
            return Err(format!(
                "missing type for field `{name_str}` in PodContinuation struct"
            ));
        }

        let mut ty_tokens = String::new();
        format_tokens(&tokens[ty_start..pos], &mut ty_tokens);
        let ty_tokens = ty_tokens.trim().to_string();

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

fn push_fmt(out: &mut String, args: core::fmt::Arguments<'_>) {
    assert!(out.write_fmt(args).is_ok(), "String formatting is infallible");
}

fn usize_to_u32_checked(val: usize, label: &str) -> u32 {
    match u32::try_from(val) {
        Ok(n) => n,
        Err(err) => panic!("{label} length exceeds u32: {err}"),
    }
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
                push_fmt(out, format_args!("{other}"));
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
    let struct_name_len = usize_to_u32_checked(parsed.name_str.len(), "struct name");
    let field_count = usize_to_u32_checked(parsed.fields.len(), "field count");

    let mut field_bounds = String::new();
    let mut sum_expr = String::new();
    let mut hash_fields = String::new();
    let mut validate_fields = String::new();

    for (idx, field) in parsed.fields.iter().enumerate() {
        let f_ident = &field.ident_raw;
        let f_name_lit = format!("{:?}", field.name_str);
        let f_name_len = usize_to_u32_checked(field.name_str.len(), "field name");
        let f_ty = &field.ty_tokens;

        push_fmt(
            &mut field_bounds,
            format_args!("    __assert_pod_field::<{f_ty}>();\n"),
        );

        if idx > 0 {
            sum_expr.push_str(" + ");
        }
        push_fmt(&mut sum_expr, format_args!("::core::mem::size_of::<{f_ty}>()"));

        push_fmt(
            &mut hash_fields,
            format_args!(
                "        __h.update(&({f_name_len}u32).to_le_bytes());\n\
                 \x20       __h.update(({f_name_lit}).as_bytes());\n\
                 \x20       __h.update(&__usize_to_u32_le(::core::mem::offset_of!(Self, {f_ident})));\n\
                 \x20       __h.update(&__usize_to_u32_le(::core::mem::size_of::<{f_ty}>()));\n\
                 \x20       __h.update(&<{f_ty} as ::halos_rt::PodContinuation>::SCHEMA_HASH);\n"
            ),
        );

        push_fmt(
            &mut validate_fields,
            format_args!(
                "        {{\n\
                 \x20           let __off = ::core::mem::offset_of!(Self, {f_ident});\n\
                 \x20           let __sz = ::core::mem::size_of::<{f_ty}>();\n\
                 \x20           if !<{f_ty} as ::halos_rt::PodContinuation>::validate_bytes(&bytes[__off..__off + __sz]) {{\n\
                 \x20               return false;\n\
                 \x20           }}\n\
                 \x20       }}\n"
            ),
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
         \x20       \"PodContinuation struct must have zero implicit padding (add explicit `pad: [u8; N]` fields)\"\n\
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
         \x20       const fn __usize_to_u32_le(v: usize) -> [u8; 4] {{\n\
         \x20           assert!(v <= 0xFFFF_FFFFusize, \"PodContinuation layout exceeds u32\");\n\
         \x20           let b = v.to_le_bytes();\n\
         \x20           [b[0], b[1], b[2], b[3]]\n\
         \x20       }}\n\
         \x20       let mut __h = ::halos_rt::__private::Hasher::new_derive_key(\n\
         \x20           ::halos_rt::POD_SCHEMA_HASH_CONTEXT,\n\
         \x20       );\n\
         \x20       __h.update(b\"struct:\");\n\
         \x20       __h.update(&({struct_name_len}u32).to_le_bytes());\n\
         \x20       __h.update(({struct_name_lit}).as_bytes());\n\
         \x20       __h.update(&__usize_to_u32_le(::core::mem::size_of::<Self>()));\n\
         \x20       __h.update(&__usize_to_u32_le(::core::mem::align_of::<Self>()));\n\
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
