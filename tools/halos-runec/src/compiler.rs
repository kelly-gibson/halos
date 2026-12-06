//! Static analyzer, `#[sentinelproc]` flat-state AST lowerer, and `HRNEUNIT`
//! bytecode compiler.
//!
//! Enforces every compile-time invariant specified in `SENTINELPROC-CONTRACT.md`:
//! - Compile-time `invoke!` CSpace slot bounds (`slot < CSpace::capacity() = 64`).
//! - Static call-graph cycle rejection in `#[sentinelproc]` (`RecursionForbidden`).
//! - Exhaustive 4-function `bound_native` allowlist (`UnknownFunction`).
//! - Flat-state variable hoisting onto `FrameHeader` + `i64` slots (`root_frame_size = 16 + slots * 8`).

use std::collections::{HashMap, HashSet};
use std::fmt;

use halos_cap::CSpace;
use halos_rune_vm::{
    DECISION_ESCALATE, DECISION_IGNORE, DECISION_RESTART, DECISION_RESTART_GROUP,
    DECISION_TEARDOWN, EVENT_FIELD_EPOCH, EVENT_FIELD_FAULT_KIND, EVENT_FIELD_GROUP_ID,
    EVENT_FIELD_KIND, EVENT_FIELD_PID, EVENT_FIELD_TIMESTAMP, FRAME_HEADER_BYTES,
    MAX_CAP_INVOKE_ARGS, MAX_GLOBALS, MAX_LOCALS, Opcode, Unit, UnitBuilder, UnitError, UnitKind,
};

use crate::ast::{BinOp, DecisionExpr, Expr, FnDecl, Module, Stmt, UnOp};
use crate::lexer::{LexError, Span, tokenize};
use crate::parser::{ParseError, parse_module};

/// Compile-time error returned by [`compile_source`].
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum CompileError {
    Lex(LexError),
    Parse(ParseError),
    /// `invoke!` CSpace slot index lies outside `0..MAX_CSPACE_SLOTS` (`64`).
    CSpaceSlotOutOfBounds {
        slot: i64,
        max: usize,
        span: Span,
    },
    /// `invoke!` slot argument is not a compile-time constant expression.
    NonConstantCSpaceSlot {
        span: Span,
    },
    /// Direct or indirect recursion detected in a `#[sentinelproc]` program.
    RecursionForbidden {
        function: String,
        span: Span,
    },
    /// Call to an undefined or disallowed native function (violates the
    /// exhaustive 4-function `SENTINEL §4.4` allowlist).
    UnknownFunction {
        name: String,
        span: Span,
    },
    /// General semantic / validation error.
    Semantic {
        span: Span,
        message: String,
    },
    /// Underlying `HRNEUNIT` encoder error.
    UnitEncode(UnitError),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lex(e) => write!(f, "lex error at {}:{}: {}", e.span.line, e.span.col, e.message),
            Self::Parse(e) => {
                write!(f, "parse error at {}:{}: {}", e.span.line, e.span.col, e.message)
            }
            Self::CSpaceSlotOutOfBounds { slot, max, span } => write!(
                f,
                "CSpaceSlotOutOfBounds at {}:{}: invoke! slot {slot} outside 0..{max}",
                span.line, span.col
            ),
            Self::NonConstantCSpaceSlot { span } => write!(
                f,
                "NonConstantCSpaceSlot at {}:{}: invoke! slot must be a compile-time constant",
                span.line, span.col
            ),
            Self::RecursionForbidden { function, span } => write!(
                f,
                "RecursionForbidden at {}:{}: recursion is forbidden in #[sentinelproc] (`{function}`)",
                span.line, span.col
            ),
            Self::UnknownFunction { name, span } => write!(
                f,
                "UnknownFunction at {}:{}: `{name}` is neither a local function nor in the 4-function bound_native allowlist",
                span.line, span.col
            ),
            Self::Semantic { span, message } => {
                write!(f, "compile error at {}:{}: {message}", span.line, span.col)
            }
            Self::UnitEncode(e) => write!(f, "HRNEUNIT encode error: {e:?}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// Compilation metadata returned alongside encoded `HRNEUNIT` bytes.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct CompiledUnit {
    pub bytes: Vec<u8>,
    pub kind: UnitKind,
    pub root_frame_size: u32,
    pub frame_slots: u16,
    pub global_slots: u16,
    pub suspend_points: u32,
    pub blake3: [u8; 32],
}

/// Compile `.rn` source text into canonical, BLAKE3-verified `HRNEUNIT` bytes.
pub fn compile_source(src: &str) -> Result<CompiledUnit, CompileError> {
    let tokens = tokenize(src).map_err(CompileError::Lex)?;
    let module = parse_module(&tokens).map_err(CompileError::Parse)?;
    compile_module(&module)
}

fn compile_module(module: &Module) -> Result<CompiledUnit, CompileError> {
    // 1. Fold top-level `const` declarations.
    let mut consts: HashMap<String, i64> = HashMap::new();
    for c in &module.consts {
        if consts.contains_key(&c.name) {
            return Err(CompileError::Semantic {
                span: c.span,
                message: format!("duplicate const `{}`", c.name),
            });
        }
        let val = eval_const_expr(&c.value, &consts)?;
        consts.insert(c.name.clone(), val);
    }

    // 2. Collect top-level `state` declarations.
    let mut state_inits: Vec<(String, i64, Span)> = Vec::new();
    let mut state_names: HashSet<String> = HashSet::new();
    for st in &module.states {
        if !state_names.insert(st.name.clone()) {
            return Err(CompileError::Semantic {
                span: st.span,
                message: format!("duplicate state `{}`", st.name),
            });
        }
        let val = eval_const_expr(&st.init, &consts)?;
        state_inits.push((st.name.clone(), val, st.span));
    }

    // 3. Index functions & identify the single module entry point.
    let mut fn_map: HashMap<String, &FnDecl> = HashMap::new();
    let mut entry_fn: Option<(&FnDecl, UnitKind)> = None;
    for func in &module.functions {
        if fn_map.insert(func.name.clone(), func).is_some() {
            return Err(CompileError::Semantic {
                span: func.span,
                message: format!("duplicate function `{}`", func.name),
            });
        }
        if func.is_async && !func.is_sentinelproc {
            return Err(CompileError::Semantic {
                span: func.span,
                message: "`async fn` is only supported with `#[sentinelproc]`".into(),
            });
        }
        let candidate = if func.is_sentinelproc {
            if !func.is_async {
                return Err(CompileError::Semantic {
                    span: func.span,
                    message: "#[sentinelproc] function must be declared `async fn`".into(),
                });
            }
            if !func.params.is_empty() {
                return Err(CompileError::Semantic {
                    span: func.span,
                    message: "#[sentinelproc] entry function takes zero parameters".into(),
                });
            }
            Some((func, UnitKind::SentinelProcStackless))
        } else if func.name == "on_event" {
            if func.params.len() != 1 {
                return Err(CompileError::Semantic {
                    span: func.span,
                    message: "`on_event` must take exactly one event parameter `ev`".into(),
                });
            }
            Some((func, UnitKind::Policy))
        } else if func.name == "main" {
            if !func.params.is_empty() {
                return Err(CompileError::Semantic {
                    span: func.span,
                    message: "`main` must take zero parameters".into(),
                });
            }
            Some((func, UnitKind::Stackful))
        } else {
            None
        };

        if let Some(found) = candidate {
            if entry_fn.is_some() {
                return Err(CompileError::Semantic {
                    span: func.span,
                    message: "module must define exactly one entry point (`on_event`, `#[sentinelproc]`, or `main`)".into(),
                });
            }
            entry_fn = Some(found);
        }
    }

    let (entry, kind) = entry_fn.ok_or(CompileError::Semantic {
        span: Span { line: 1, col: 1 },
        message: "missing entry point (`fn on_event(ev)`, `#[sentinelproc] async fn run()`, or `fn main()`)".into(),
    })?;

    // 4. Static validation: allowlist, `invoke!` CSpace bounds, and recursion check.
    for func in &module.functions {
        validate_stmts(&func.body, kind, func.is_sentinelproc, &fn_map, &consts)?;
    }

    if kind == UnitKind::SentinelProcStackless {
        check_no_recursion(entry.name.as_str(), &fn_map)?;
    }

    // 5. Assign global slots for `state` variables.
    let needs_nonzero_init = state_inits.iter().any(|(_, v, _)| *v != 0);
    let slot_offset: u16 = u16::from(needs_nonzero_init);
    let total_globals = (slot_offset as usize) + state_inits.len();
    if total_globals > MAX_GLOBALS {
        return Err(CompileError::Semantic {
            span: entry.span,
            message: format!("state slots ({total_globals}) exceed MAX_GLOBALS ({MAX_GLOBALS})"),
        });
    }
    let mut globals: HashMap<String, u16> = HashMap::new();
    for (idx, (name, _, _)) in state_inits.iter().enumerate() {
        globals.insert(name.clone(), slot_offset + idx as u16);
    }

    // 6. Emit bytecode into `UnitBuilder`.
    let mut codegen = Codegen {
        builder: UnitBuilder::new(kind),
        consts: &consts,
        globals: &globals,
        fn_map: &fn_map,
        fn_pcs: HashMap::new(),
        call_patches: Vec::new(),
        kind,
    };
    codegen.builder.set_global_slots(total_globals as u16);

    let mut frame_slots: u16 = 0;
    let mut root_frame_size: u32 = 0;
    let mut suspend_points: u32 = 0;

    match kind {
        UnitKind::Policy => {
            codegen.fn_pcs.insert(entry.name.clone(), 0);
            if needs_nonzero_init {
                codegen.emit_nonzero_state_init(&state_inits)?;
            }
            let event_param = entry.params[0].clone();
            let mut scope = FnScope::new_regular(&entry.params, Some(event_param), false);
            codegen.emit_stmts(&entry.body, &mut scope)?;
            // Implicit fallback return `Decision::Ignore`.
            codegen.emit_decision_ignore()?;
        }
        UnitKind::SentinelProcStackless => {
            let (slots, suspends) = codegen.emit_sentinelproc_entry(entry)?;
            frame_slots = slots;
            root_frame_size = (FRAME_HEADER_BYTES + (slots as usize) * 8) as u32;
            suspend_points = suspends;
            codegen
                .builder
                .set_frame_layout(root_frame_size, frame_slots);
        }
        UnitKind::Stackful => {
            codegen.fn_pcs.insert(entry.name.clone(), 0);
            let mut scope = FnScope::new_regular(&entry.params, None, false);
            codegen.emit_stmts(&entry.body, &mut scope)?;
            codegen.emit(Opcode::PushInt(0))?;
            codegen.emit(Opcode::Halt)?;
        }
    }

    // Emit helper functions after entry point.
    for func in &module.functions {
        if func.name == entry.name {
            continue;
        }
        let pc = codegen.builder.current_pc();
        codegen.fn_pcs.insert(func.name.clone(), pc);
        let mut scope = FnScope::new_regular(&func.params, None, true);
        codegen.emit_stmts(&func.body, &mut scope)?;
        // Implicit `return 0;` for helper functions.
        codegen.emit(Opcode::PushInt(0))?;
        codegen.emit(Opcode::Ret)?;
    }

    // Backpatch all `Call` targets.
    for patch in &codegen.call_patches {
        let &target_pc = codegen.fn_pcs.get(&patch.target_name).ok_or_else(|| {
            CompileError::UnknownFunction {
                name: patch.target_name.clone(),
                span: patch.span,
            }
        })?;
        codegen
            .builder
            .patch(patch.pc, Opcode::Call(target_pc, patch.argc))
            .map_err(CompileError::UnitEncode)?;
    }

    // Encode and self-verify the canonical `HRNEUNIT` bytes.
    let len = codegen.builder.encoded_len();
    let mut bytes = vec![0u8; len];
    let written = codegen
        .builder
        .encode(&mut bytes)
        .map_err(CompileError::UnitEncode)?;
    bytes.truncate(written);

    let view = Unit::parse(&bytes).map_err(CompileError::UnitEncode)?;
    let blake3 = *view.blake3();

    Ok(CompiledUnit {
        bytes,
        kind,
        root_frame_size,
        frame_slots,
        global_slots: total_globals as u16,
        suspend_points,
        blake3,
    })
}

/// Evaluate a compile-time constant expression (used for `const`, `state`
/// initializers, and `invoke!` CSpace slot indices).
fn eval_const_expr(expr: &Expr, consts: &HashMap<String, i64>) -> Result<i64, CompileError> {
    match expr {
        Expr::Int(v, _) => Ok(*v),
        Expr::Bool(b, _) => Ok(i64::from(*b)),
        Expr::Var(name, span) => consts.get(name).copied().ok_or_else(|| CompileError::Semantic {
            span: *span,
            message: format!("`{name}` is not a compile-time constant"),
        }),
        Expr::Unary { op, expr, .. } => {
            let v = eval_const_expr(expr, consts)?;
            Ok(match op {
                UnOp::Neg => v.wrapping_neg(),
                UnOp::Not => i64::from(v == 0),
            })
        }
        Expr::Binary { op, lhs, rhs, span } => {
            let a = eval_const_expr(lhs, consts)?;
            match op {
                BinOp::And => {
                    if a == 0 {
                        return Ok(0);
                    }
                    let b = eval_const_expr(rhs, consts)?;
                    return Ok(i64::from(b != 0));
                }
                BinOp::Or => {
                    if a != 0 {
                        return Ok(1);
                    }
                    let b = eval_const_expr(rhs, consts)?;
                    return Ok(i64::from(b != 0));
                }
                _ => {}
            }
            let b = eval_const_expr(rhs, consts)?;
            match op {
                BinOp::Add => Ok(a.wrapping_add(b)),
                BinOp::Sub => Ok(a.wrapping_sub(b)),
                BinOp::Mul => Ok(a.wrapping_mul(b)),
                BinOp::Div => {
                    if b == 0 {
                        Err(CompileError::Semantic {
                            span: *span,
                            message: "division by zero in constant expression".into(),
                        })
                    } else {
                        Ok(a.wrapping_div(b))
                    }
                }
                BinOp::Mod => {
                    if b == 0 {
                        Err(CompileError::Semantic {
                            span: *span,
                            message: "modulo by zero in constant expression".into(),
                        })
                    } else {
                        Ok(a.wrapping_rem(b))
                    }
                }
                BinOp::Eq => Ok(i64::from(a == b)),
                BinOp::Ne => Ok(i64::from(a != b)),
                BinOp::Lt => Ok(i64::from(a < b)),
                BinOp::Le => Ok(i64::from(a <= b)),
                BinOp::Gt => Ok(i64::from(a > b)),
                BinOp::Ge => Ok(i64::from(a >= b)),
                BinOp::And | BinOp::Or => unreachable!(),
            }
        }
        other => Err(CompileError::Semantic {
            span: other.span(),
            message: "expression is not a compile-time constant".into(),
        }),
    }
}

/// Static validation pass over statements and expressions.
fn validate_stmts(
    stmts: &[Stmt],
    kind: UnitKind,
    in_sentinelproc: bool,
    fn_map: &HashMap<String, &FnDecl>,
    consts: &HashMap<String, i64>,
) -> Result<(), CompileError> {
    for stmt in stmts {
        match stmt {
            Stmt::Let { init, .. } => validate_expr(init, kind, fn_map, consts)?,
            Stmt::Assign { value, .. } => validate_expr(value, kind, fn_map, consts)?,
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                validate_expr(cond, kind, fn_map, consts)?;
                validate_stmts(then_body, kind, in_sentinelproc, fn_map, consts)?;
                validate_stmts(else_body, kind, in_sentinelproc, fn_map, consts)?;
            }
            Stmt::While { cond, body, .. } => {
                validate_expr(cond, kind, fn_map, consts)?;
                validate_stmts(body, kind, in_sentinelproc, fn_map, consts)?;
            }
            Stmt::Return { value, .. } => {
                if let Some(expr) = value {
                    validate_expr(expr, kind, fn_map, consts)?;
                }
            }
            Stmt::AwaitYield { span } => {
                if !in_sentinelproc {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: "`await yield_state()` is only valid inside a `#[sentinelproc]` function".into(),
                    });
                }
            }
            Stmt::Expr { expr, .. } => validate_expr(expr, kind, fn_map, consts)?,
        }
    }
    Ok(())
}

fn validate_expr(
    expr: &Expr,
    kind: UnitKind,
    fn_map: &HashMap<String, &FnDecl>,
    consts: &HashMap<String, i64>,
) -> Result<(), CompileError> {
    match expr {
        Expr::Int(_, _) | Expr::Bool(_, _) | Expr::Var(_, _) | Expr::FieldAccess { .. } => Ok(()),
        Expr::Unary { expr, .. } => validate_expr(expr, kind, fn_map, consts),
        Expr::Binary { lhs, rhs, .. } => {
            validate_expr(lhs, kind, fn_map, consts)?;
            validate_expr(rhs, kind, fn_map, consts)
        }
        Expr::Call { name, args, span } => {
            for a in args {
                validate_expr(a, kind, fn_map, consts)?;
            }
            match name.as_str() {
                "propose_restart" | "propose_teardown" => {
                    if args.len() != 2 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: format!("`{name}` expects 2 arguments (target_pid, reason_hint)"),
                        });
                    }
                    Ok(())
                }
                "trace" => {
                    if args.len() != 6 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`trace` expects 6 arguments (event_id, level, a0, a1, a2, a3)".into(),
                        });
                    }
                    Ok(())
                }
                _ => {
                    let Some(target) = fn_map.get(name) else {
                        return Err(CompileError::UnknownFunction {
                            name: name.clone(),
                            span: *span,
                        });
                    };
                    if target.params.len() != args.len() {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: format!(
                                "function `{name}` expects {} argument(s), got {}",
                                target.params.len(),
                                args.len()
                            ),
                        });
                    }
                    Ok(())
                }
            }
        }
        Expr::InvokeMacro {
            slot,
            selector,
            args,
            span,
        } => {
            // Compile-time CSpace slot bounds check (SENTINEL §4.4, EXEC-MODEL §5.6).
            let slot_val = eval_const_expr(slot, consts)
                .map_err(|_| CompileError::NonConstantCSpaceSlot { span: slot.span() })?;
            let max_slots = CSpace::capacity();
            if slot_val < 0 || (slot_val as usize) >= max_slots {
                return Err(CompileError::CSpaceSlotOutOfBounds {
                    slot: slot_val,
                    max: max_slots,
                    span: *span,
                });
            }
            if args.len() > MAX_CAP_INVOKE_ARGS {
                return Err(CompileError::Semantic {
                    span: *span,
                    message: format!(
                        "invoke! supports at most {MAX_CAP_INVOKE_ARGS} extra arguments"
                    ),
                });
            }
            validate_expr(selector, kind, fn_map, consts)?;
            for a in args {
                validate_expr(a, kind, fn_map, consts)?;
            }
            Ok(())
        }
        Expr::Decision { decision, span } => {
            if kind != UnitKind::Policy {
                return Err(CompileError::Semantic {
                    span: *span,
                    message: "`Decision::*` is only valid inside a Policy unit".into(),
                });
            }
            match decision {
                DecisionExpr::Ignore => Ok(()),
                DecisionExpr::Restart { pid, reason } | DecisionExpr::Teardown { pid, reason } => {
                    validate_expr(pid, kind, fn_map, consts)?;
                    validate_expr(reason, kind, fn_map, consts)
                }
                DecisionExpr::RestartGroup { group_id, reason }
                | DecisionExpr::Escalate { group_id, reason } => {
                    validate_expr(group_id, kind, fn_map, consts)?;
                    validate_expr(reason, kind, fn_map, consts)
                }
            }
        }
    }
}

/// Verify that no direct or indirect call cycle is reachable from a
/// `#[sentinelproc]` entry function (`CompileError::RecursionForbidden`).
fn check_no_recursion(
    entry_name: &str,
    fn_map: &HashMap<String, &FnDecl>,
) -> Result<(), CompileError> {
    let mut visiting: HashSet<String> = HashSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    dfs_no_cycles(entry_name, fn_map, &mut visiting, &mut visited)
}

fn dfs_no_cycles(
    func_name: &str,
    fn_map: &HashMap<String, &FnDecl>,
    visiting: &mut HashSet<String>,
    visited: &mut HashSet<String>,
) -> Result<(), CompileError> {
    if visited.contains(func_name) {
        return Ok(());
    }
    let Some(decl) = fn_map.get(func_name) else {
        return Ok(());
    };
    visiting.insert(func_name.to_string());
    let mut callees = Vec::new();
    collect_calls_in_stmts(&decl.body, &mut callees);
    for (callee, span) in callees {
        if fn_map.contains_key(&callee) {
            if visiting.contains(&callee) {
                return Err(CompileError::RecursionForbidden {
                    function: callee,
                    span,
                });
            }
            dfs_no_cycles(&callee, fn_map, visiting, visited)?;
        }
    }
    visiting.remove(func_name);
    visited.insert(func_name.to_string());
    Ok(())
}

fn collect_calls_in_stmts(stmts: &[Stmt], out: &mut Vec<(String, Span)>) {
    for s in stmts {
        match s {
            Stmt::Let { init, .. } => collect_calls_in_expr(init, out),
            Stmt::Assign { value, .. } => collect_calls_in_expr(value, out),
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_calls_in_expr(cond, out);
                collect_calls_in_stmts(then_body, out);
                collect_calls_in_stmts(else_body, out);
            }
            Stmt::While { cond, body, .. } => {
                collect_calls_in_expr(cond, out);
                collect_calls_in_stmts(body, out);
            }
            Stmt::Return { value, .. } => {
                if let Some(e) = value {
                    collect_calls_in_expr(e, out);
                }
            }
            Stmt::AwaitYield { .. } => {}
            Stmt::Expr { expr, .. } => collect_calls_in_expr(expr, out),
        }
    }
}

fn collect_calls_in_expr(expr: &Expr, out: &mut Vec<(String, Span)>) {
    match expr {
        Expr::Int(_, _) | Expr::Bool(_, _) | Expr::Var(_, _) | Expr::FieldAccess { .. } => {}
        Expr::Unary { expr, .. } => collect_calls_in_expr(expr, out),
        Expr::Binary { lhs, rhs, .. } => {
            collect_calls_in_expr(lhs, out);
            collect_calls_in_expr(rhs, out);
        }
        Expr::Call { name, args, span } => {
            out.push((name.clone(), *span));
            for a in args {
                collect_calls_in_expr(a, out);
            }
        }
        Expr::InvokeMacro {
            slot,
            selector,
            args,
            ..
        } => {
            collect_calls_in_expr(slot, out);
            collect_calls_in_expr(selector, out);
            for a in args {
                collect_calls_in_expr(a, out);
            }
        }
        Expr::Decision { decision, .. } => match decision {
            DecisionExpr::Ignore => {}
            DecisionExpr::Restart { pid, reason } | DecisionExpr::Teardown { pid, reason } => {
                collect_calls_in_expr(pid, out);
                collect_calls_in_expr(reason, out);
            }
            DecisionExpr::RestartGroup { group_id, reason }
            | DecisionExpr::Escalate { group_id, reason } => {
                collect_calls_in_expr(group_id, out);
                collect_calls_in_expr(reason, out);
            }
        },
    }
}

/// Count all `await yield_state()` suspension points in a `#[sentinelproc]` body.
fn count_sentinelproc_awaits(stmts: &[Stmt]) -> u32 {
    let mut awaits = 0u32;
    for stmt in stmts {
        match stmt {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                awaits += count_sentinelproc_awaits(then_body);
                awaits += count_sentinelproc_awaits(else_body);
            }
            Stmt::While { body, .. } => {
                awaits += count_sentinelproc_awaits(body);
            }
            Stmt::AwaitYield { .. } => {
                awaits += 1;
            }
            Stmt::Let { .. } | Stmt::Assign { .. } | Stmt::Return { .. } | Stmt::Expr { .. } => {}
        }
    }
    awaits
}

struct CallPatch {
    pc: u32,
    target_name: String,
    argc: u8,
    span: Span,
}

/// Variable storage allocation and lexical scope stack for a single function.
struct FnScope {
    /// Lexical scope stack mapping identifier -> `(slot_idx, is_mutable)`.
    /// Addresses hoisted `FrameSlot`s when `is_sentinelproc`, otherwise VM `Local`s.
    scopes: Vec<HashMap<String, (u16, bool)>>,
    /// Next unallocated slot index (monotonic across the function).
    next_slot: u16,
    /// Name of the `ev` parameter in `on_event(ev)` (never inserted into `scopes`).
    event_param: Option<String>,
    /// True for helper functions (returns via `Ret`), false for entry points.
    is_helper: bool,
    /// True when lowering a `#[sentinelproc]` entry point.
    is_sentinelproc: bool,
    /// Resume PCs recorded as each `AwaitYield` is lowered (`state 1..=M`).
    resume_pcs: Vec<u32>,
}

impl FnScope {
    fn new_regular(params: &[String], event_param: Option<String>, is_helper: bool) -> Self {
        let mut root = HashMap::new();
        let mut next_slot = 0u16;
        for p in params {
            if event_param.as_deref() == Some(p.as_str()) {
                continue;
            }
            root.insert(p.clone(), (next_slot, false));
            next_slot += 1;
        }
        Self {
            scopes: vec![root],
            next_slot,
            event_param,
            is_helper,
            is_sentinelproc: false,
            resume_pcs: Vec::new(),
        }
    }

    fn new_sentinelproc() -> Self {
        Self {
            scopes: vec![HashMap::new()],
            next_slot: 0,
            event_param: None,
            is_helper: false,
            is_sentinelproc: true,
            resume_pcs: Vec::new(),
        }
    }

    fn push_block(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_block(&mut self) {
        self.scopes.pop();
    }

    fn lookup(&self, name: &str) -> Option<(u16, bool)> {
        for map in self.scopes.iter().rev() {
            if let Some(&entry) = map.get(name) {
                return Some(entry);
            }
        }
        None
    }

    fn bind_local(
        &mut self,
        name: String,
        mutable: bool,
        span: Span,
    ) -> Result<u16, CompileError> {
        if !self.is_sentinelproc && (self.next_slot as usize) >= MAX_LOCALS {
            return Err(CompileError::Semantic {
                span,
                message: format!("local slots exceed MAX_LOCALS ({MAX_LOCALS})"),
            });
        }
        if self.is_sentinelproc && self.next_slot == u16::MAX {
            return Err(CompileError::Semantic {
                span,
                message: "too many hoisted frame locals".into(),
            });
        }
        let slot = self.next_slot;
        self.next_slot += 1;
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name, (slot, mutable));
        }
        Ok(slot)
    }
}

struct Codegen<'a> {
    builder: UnitBuilder,
    consts: &'a HashMap<String, i64>,
    globals: &'a HashMap<String, u16>,
    fn_map: &'a HashMap<String, &'a FnDecl>,
    fn_pcs: HashMap<String, u32>,
    call_patches: Vec<CallPatch>,
    kind: UnitKind,
}

impl<'a> Codegen<'a> {
    fn emit(&mut self, op: Opcode) -> Result<u32, CompileError> {
        self.builder.emit(op).map_err(CompileError::UnitEncode)
    }

    fn patch(&mut self, pc: u32, op: Opcode) -> Result<(), CompileError> {
        self.builder
            .patch(pc, op)
            .map_err(CompileError::UnitEncode)
    }

    fn emit_i64(&mut self, val: i64) -> Result<(), CompileError> {
        if let Ok(small) = i32::try_from(val) {
            self.emit(Opcode::PushInt(small))?;
        } else {
            let idx = self
                .builder
                .add_const(val)
                .map_err(CompileError::UnitEncode)?;
            self.emit(Opcode::PushConst(idx))?;
        }
        Ok(())
    }

    /// Emit one-time lazy initializer prelude for policies with non-zero `state` defaults.
    fn emit_nonzero_state_init(
        &mut self,
        state_inits: &[(String, i64, Span)],
    ) -> Result<(), CompileError> {
        // if globals[0] == 0 { init all non-zero states; globals[0] = 1; }
        self.emit(Opcode::LoadGlobal(0))?;
        let j_do_init = self.emit(Opcode::JumpIfFalse(0))?;
        let j_skip = self.emit(Opcode::Jump(0))?;

        let init_pc = self.builder.current_pc();
        self.patch(j_do_init, Opcode::JumpIfFalse(init_pc))?;
        for (name, val, _) in state_inits {
            if *val != 0 {
                let slot = self.globals[name];
                self.emit_i64(*val)?;
                self.emit(Opcode::StoreGlobal(slot))?;
            }
        }
        self.emit(Opcode::PushInt(1))?;
        self.emit(Opcode::StoreGlobal(0))?;

        let body_pc = self.builder.current_pc();
        self.patch(j_skip, Opcode::Jump(body_pc))?;
        Ok(())
    }

    /// Lower a `#[sentinelproc] async fn run()` into a flat-state dispatch table
    /// + hoisted `Frame` slot body (`SENTINELPROC-CONTRACT.md §3`).
    fn emit_sentinelproc_entry(&mut self, entry: &FnDecl) -> Result<(u16, u32), CompileError> {
        let await_count = count_sentinelproc_awaits(&entry.body);

        self.fn_pcs.insert(entry.name.clone(), 0);

        // Emit state dispatch table for states `0..=await_count`.
        let mut state_jumps: Vec<u32> = Vec::with_capacity((await_count + 1) as usize);
        for st in 0..=await_count {
            self.emit(Opcode::GetFrameState)?;
            self.emit(Opcode::PushInt(st as i32))?;
            self.emit(Opcode::Eq)?;
            let j_next = self.emit(Opcode::JumpIfFalse(0))?;
            let j_arm = self.emit(Opcode::Jump(0))?;
            state_jumps.push(j_arm);
            let next_check = self.builder.current_pc();
            self.patch(j_next, Opcode::JumpIfFalse(next_check))?;
        }
        // Unknown / already-completed state terminates cleanly with 0.
        self.emit(Opcode::PushInt(0))?;
        self.emit(Opcode::Halt)?;

        // State 0 arm starts here.
        let state0_pc = self.builder.current_pc();
        self.patch(state_jumps[0], Opcode::Jump(state0_pc))?;

        let mut scope = FnScope::new_sentinelproc();
        self.emit_stmts(&entry.body, &mut scope)?;
        // Implicit completion if body falls through.
        self.emit(Opcode::PushInt(0))?;
        self.emit(Opcode::SetFrameState(u32::MAX))?;
        self.emit(Opcode::Halt)?;

        // Patch resume state jumps `1..=await_count`.
        debug_assert_eq!(scope.resume_pcs.len(), await_count as usize);
        for (i, &resume_pc) in scope.resume_pcs.iter().enumerate() {
            self.patch(state_jumps[i + 1], Opcode::Jump(resume_pc))?;
        }

        Ok((scope.next_slot, await_count))
    }

    fn emit_stmts(&mut self, stmts: &[Stmt], scope: &mut FnScope) -> Result<(), CompileError> {
        for stmt in stmts {
            self.emit_stmt(stmt, scope)?;
        }
        Ok(())
    }

    fn emit_stmt(&mut self, stmt: &Stmt, scope: &mut FnScope) -> Result<(), CompileError> {
        match stmt {
            Stmt::Let {
                name,
                mutable,
                init,
                span,
            } => {
                // Evaluate initializer in the enclosing scope before introducing `name`.
                self.emit_expr(init, scope)?;
                let slot = scope.bind_local(name.clone(), *mutable, *span)?;
                if scope.is_sentinelproc {
                    self.emit(Opcode::StoreFrameSlot(slot))?;
                } else {
                    self.emit(Opcode::StoreLocal(slot))?;
                }
            }
            Stmt::Assign { name, value, span } => {
                if scope.event_param.as_deref() == Some(name.as_str()) {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: format!("cannot assign to immutable event parameter `{name}`"),
                    });
                }
                if let Some((slot, mutable)) = scope.lookup(name) {
                    if !mutable {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: format!("cannot assign to immutable local `{name}`"),
                        });
                    }
                    self.emit_expr(value, scope)?;
                    if scope.is_sentinelproc {
                        self.emit(Opcode::StoreFrameSlot(slot))?;
                    } else {
                        self.emit(Opcode::StoreLocal(slot))?;
                    }
                } else if let Some(&slot) = self.globals.get(name) {
                    self.emit_expr(value, scope)?;
                    self.emit(Opcode::StoreGlobal(slot))?;
                } else if self.consts.contains_key(name) {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: format!("cannot assign to constant `{name}`"),
                    });
                } else {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: format!("assignment to undeclared variable `{name}`"),
                    });
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.emit_expr(cond, scope)?;
                let j_else = self.emit(Opcode::JumpIfFalse(0))?;
                scope.push_block();
                self.emit_stmts(then_body, scope)?;
                scope.pop_block();
                if else_body.is_empty() {
                    let end_pc = self.builder.current_pc();
                    self.patch(j_else, Opcode::JumpIfFalse(end_pc))?;
                } else {
                    let j_end = self.emit(Opcode::Jump(0))?;
                    let else_pc = self.builder.current_pc();
                    self.patch(j_else, Opcode::JumpIfFalse(else_pc))?;
                    scope.push_block();
                    self.emit_stmts(else_body, scope)?;
                    scope.pop_block();
                    let end_pc = self.builder.current_pc();
                    self.patch(j_end, Opcode::Jump(end_pc))?;
                }
            }
            Stmt::While { cond, body, .. } => {
                let loop_start = self.builder.current_pc();
                self.emit_expr(cond, scope)?;
                let j_exit = self.emit(Opcode::JumpIfFalse(0))?;
                scope.push_block();
                self.emit_stmts(body, scope)?;
                scope.pop_block();
                self.emit(Opcode::Jump(loop_start))?;
                let exit_pc = self.builder.current_pc();
                self.patch(j_exit, Opcode::JumpIfFalse(exit_pc))?;
            }
            Stmt::Return { value, span } => {
                if self.kind == UnitKind::Policy && !scope.is_helper {
                    match value {
                        Some(Expr::Decision { decision, .. }) => {
                            self.emit_decision(decision, scope)?;
                        }
                        None => {
                            self.emit_decision_ignore()?;
                        }
                        Some(_) => {
                            return Err(CompileError::Semantic {
                                span: *span,
                                message: "`on_event` must return a `Decision::*` value".into(),
                            });
                        }
                    }
                } else {
                    match value {
                        Some(expr) => self.emit_expr(expr, scope)?,
                        None => {
                            self.emit(Opcode::PushInt(0))?;
                        }
                    }
                    if scope.is_helper {
                        self.emit(Opcode::Ret)?;
                    } else if scope.is_sentinelproc {
                        self.emit(Opcode::SetFrameState(u32::MAX))?;
                        self.emit(Opcode::Halt)?;
                    } else {
                        self.emit(Opcode::Halt)?;
                    }
                }
            }
            Stmt::AwaitYield { .. } => {
                let next_state = (scope.resume_pcs.len() as u32) + 1;
                self.emit(Opcode::YieldSuspend(next_state))?;
                let resume_pc = self.builder.current_pc();
                scope.resume_pcs.push(resume_pc);
            }
            Stmt::Expr { expr, .. } => {
                let produces_value = self.emit_expr_with_arity(expr, scope)?;
                if produces_value {
                    self.emit(Opcode::Pop)?;
                }
            }
        }
        Ok(())
    }

    fn emit_expr(&mut self, expr: &Expr, scope: &mut FnScope) -> Result<(), CompileError> {
        let produces_value = self.emit_expr_with_arity(expr, scope)?;
        if !produces_value {
            return Err(CompileError::Semantic {
                span: expr.span(),
                message: "void native call cannot be used as a value expression".into(),
            });
        }
        Ok(())
    }

    /// Emit `expr` and return `true` if it leaves a single `i64` value on top of
    /// the operand stack, or `false` if it is a void native call.
    fn emit_expr_with_arity(
        &mut self,
        expr: &Expr,
        scope: &mut FnScope,
    ) -> Result<bool, CompileError> {
        match expr {
            Expr::Int(v, _) => {
                self.emit_i64(*v)?;
                Ok(true)
            }
            Expr::Bool(b, _) => {
                self.emit(Opcode::PushInt(i32::from(*b)))?;
                Ok(true)
            }
            Expr::Var(name, span) => {
                if scope.event_param.as_deref() == Some(name.as_str()) {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: format!(
                            "policy event parameter `{name}` must be accessed via field (`{name}.field`)"
                        ),
                    });
                }
                if let Some((slot, _)) = scope.lookup(name) {
                    if scope.is_sentinelproc {
                        self.emit(Opcode::LoadFrameSlot(slot))?;
                    } else {
                        self.emit(Opcode::LoadLocal(slot))?;
                    }
                } else if let Some(&slot) = self.globals.get(name) {
                    self.emit(Opcode::LoadGlobal(slot))?;
                } else if let Some(&cval) = self.consts.get(name) {
                    self.emit_i64(cval)?;
                } else {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: format!("undeclared identifier `{name}`"),
                    });
                }
                Ok(true)
            }
            Expr::FieldAccess { base, field, span } => {
                if scope.event_param.as_deref() != Some(base.as_str()) {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: format!("field access `{base}.{field}` is only valid on policy event parameter"),
                    });
                }
                let field_id = match field.as_str() {
                    "kind" => EVENT_FIELD_KIND,
                    "pid" => EVENT_FIELD_PID,
                    "epoch" => EVENT_FIELD_EPOCH,
                    "group_id" => EVENT_FIELD_GROUP_ID,
                    "fault_kind" => EVENT_FIELD_FAULT_KIND,
                    "timestamp" => EVENT_FIELD_TIMESTAMP,
                    _ => {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: format!("unknown PolicyEvent field `{base}.{field}`"),
                        });
                    }
                };
                self.emit(Opcode::LoadEventField(field_id))?;
                Ok(true)
            }
            Expr::Unary { op, expr, .. } => {
                self.emit_expr(expr, scope)?;
                match op {
                    UnOp::Neg => self.emit(Opcode::Neg)?,
                    UnOp::Not => self.emit(Opcode::Not)?,
                };
                Ok(true)
            }
            Expr::Binary { op, lhs, rhs, .. } => {
                match op {
                    BinOp::And => {
                        self.emit_expr(lhs, scope)?;
                        let j_false = self.emit(Opcode::JumpIfFalse(0))?;
                        self.emit_expr(rhs, scope)?;
                        self.emit(Opcode::PushInt(0))?;
                        self.emit(Opcode::Ne)?;
                        let j_end = self.emit(Opcode::Jump(0))?;
                        let l_false = self.builder.current_pc();
                        self.patch(j_false, Opcode::JumpIfFalse(l_false))?;
                        self.emit(Opcode::PushInt(0))?;
                        let l_end = self.builder.current_pc();
                        self.patch(j_end, Opcode::Jump(l_end))?;
                        return Ok(true);
                    }
                    BinOp::Or => {
                        self.emit_expr(lhs, scope)?;
                        let j_eval_rhs = self.emit(Opcode::JumpIfFalse(0))?;
                        self.emit(Opcode::PushInt(1))?;
                        let j_end = self.emit(Opcode::Jump(0))?;
                        let l_eval_rhs = self.builder.current_pc();
                        self.patch(j_eval_rhs, Opcode::JumpIfFalse(l_eval_rhs))?;
                        self.emit_expr(rhs, scope)?;
                        self.emit(Opcode::PushInt(0))?;
                        self.emit(Opcode::Ne)?;
                        let l_end = self.builder.current_pc();
                        self.patch(j_end, Opcode::Jump(l_end))?;
                        return Ok(true);
                    }
                    _ => {}
                }
                self.emit_expr(lhs, scope)?;
                self.emit_expr(rhs, scope)?;
                let opcode = match op {
                    BinOp::Add => Opcode::Add,
                    BinOp::Sub => Opcode::Sub,
                    BinOp::Mul => Opcode::Mul,
                    BinOp::Div => Opcode::Div,
                    BinOp::Mod => Opcode::Mod,
                    BinOp::Eq => Opcode::Eq,
                    BinOp::Ne => Opcode::Ne,
                    BinOp::Lt => Opcode::Lt,
                    BinOp::Le => Opcode::Le,
                    BinOp::Gt => Opcode::Gt,
                    BinOp::Ge => Opcode::Ge,
                    BinOp::And | BinOp::Or => unreachable!(),
                };
                self.emit(opcode)?;
                Ok(true)
            }
            Expr::Call { name, args, span } => match name.as_str() {
                "propose_restart" => {
                    self.emit_expr(&args[0], scope)?;
                    self.emit_expr(&args[1], scope)?;
                    self.emit(Opcode::NativeProposeRestart)?;
                    Ok(false)
                }
                "propose_teardown" => {
                    self.emit_expr(&args[0], scope)?;
                    self.emit_expr(&args[1], scope)?;
                    self.emit(Opcode::NativeProposeTeardown)?;
                    Ok(false)
                }
                "trace" => {
                    for a in args {
                        self.emit_expr(a, scope)?;
                    }
                    self.emit(Opcode::NativeTrace)?;
                    Ok(false)
                }
                _ => {
                    if !self.fn_map.contains_key(name) {
                        return Err(CompileError::UnknownFunction {
                            name: name.clone(),
                            span: *span,
                        });
                    }
                    for a in args {
                        self.emit_expr(a, scope)?;
                    }
                    let argc = args.len() as u8;
                    let pc = self.emit(Opcode::Call(0, argc))?;
                    self.call_patches.push(CallPatch {
                        pc,
                        target_name: name.clone(),
                        argc,
                        span: *span,
                    });
                    Ok(true)
                }
            },
            Expr::InvokeMacro {
                slot,
                selector,
                args,
                ..
            } => {
                let slot_val = eval_const_expr(slot, self.consts)?;
                self.emit_i64(slot_val)?;
                self.emit_expr(selector, scope)?;
                for a in args {
                    self.emit_expr(a, scope)?;
                }
                self.emit(Opcode::NativeCapInvoke(args.len() as u8))?;
                // `NativeCapInvoke` pushes `(ret_val, status)` with `status` on top.
                // If `status == 0` (`SyscallStatus::Ok`), leave `ret_val` on the stack;
                // otherwise discard `ret_val` and return `-1` as the error sentinel.
                let j_ok = self.emit(Opcode::JumpIfFalse(0))?;
                self.emit(Opcode::Pop)?;
                self.emit(Opcode::PushInt(-1))?;
                let l_ok = self.builder.current_pc();
                self.patch(j_ok, Opcode::JumpIfFalse(l_ok))?;
                Ok(true)
            }
            Expr::Decision { span, .. } => Err(CompileError::Semantic {
                span: *span,
                message: "`Decision::*` may only appear directly inside `return Decision::...;`".into(),
            }),
        }
    }

    fn emit_decision_ignore(&mut self) -> Result<(), CompileError> {
        self.emit(Opcode::PushInt(DECISION_IGNORE as i32))?;
        self.emit(Opcode::PushInt(0))?;
        self.emit(Opcode::PushInt(0))?;
        self.emit(Opcode::ReturnDecision)?;
        Ok(())
    }

    fn emit_decision(
        &mut self,
        decision: &DecisionExpr,
        scope: &mut FnScope,
    ) -> Result<(), CompileError> {
        match decision {
            DecisionExpr::Ignore => self.emit_decision_ignore(),
            DecisionExpr::Restart { pid, reason } => {
                self.emit(Opcode::PushInt(DECISION_RESTART as i32))?;
                self.emit_expr(pid, scope)?;
                self.emit_expr(reason, scope)?;
                self.emit(Opcode::ReturnDecision)?;
                Ok(())
            }
            DecisionExpr::RestartGroup { group_id, reason } => {
                self.emit(Opcode::PushInt(DECISION_RESTART_GROUP as i32))?;
                self.emit_expr(group_id, scope)?;
                self.emit_expr(reason, scope)?;
                self.emit(Opcode::ReturnDecision)?;
                Ok(())
            }
            DecisionExpr::Teardown { pid, reason } => {
                self.emit(Opcode::PushInt(DECISION_TEARDOWN as i32))?;
                self.emit_expr(pid, scope)?;
                self.emit_expr(reason, scope)?;
                self.emit(Opcode::ReturnDecision)?;
                Ok(())
            }
            DecisionExpr::Escalate { group_id, reason } => {
                self.emit(Opcode::PushInt(DECISION_ESCALATE as i32))?;
                self.emit_expr(group_id, scope)?;
                self.emit_expr(reason, scope)?;
                self.emit(Opcode::ReturnDecision)?;
                Ok(())
            }
        }
    }
}
