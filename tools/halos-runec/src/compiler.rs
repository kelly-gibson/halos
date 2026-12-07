//! Static analyzer, `#[sentinelproc]` flat-state AST lowerer, and canonical
//! 96-byte `HRNEUNIT` v2 bytecode compiler (`SENTINELPROC-CONTRACT-v0_6_0.md`,
//! `HTRACE-SPEC-v0_6_0.md §5`, `ARCH-QA-LOG QA-019`).

use std::collections::{HashMap, HashSet};
use std::fmt;

use halos_abi::{
    CSpaceSlotSpec, CapClass, EpRights, ExpectedCapKind, IoClass, MAX_CSPACE_SLOTS, MountRights,
    PolicyEventKind, RestartMode, SyscallStatus, TraceClass, TraceLevel,
};
use halos_hash::Hasher;
use halos_rune_vm::{
    MAX_CAP_INVOKE_ARGS, MAX_FRAME_SLOTS, MAX_GLOBALS, MAX_LOCALS, Opcode, POLICY_FIELD_DOMAIN_ID,
    POLICY_FIELD_EPOCH, POLICY_FIELD_GROUP_ID, POLICY_FIELD_GROUP_LEN, POLICY_FIELD_KIND,
    POLICY_FIELD_PID, POLICY_FIELD_REASON_CODE, POLICY_FIELD_TIMESTAMP_TSC, PROBE_FIELD_ARG0,
    PROBE_FIELD_ARG1, PROBE_FIELD_ARG2, PROBE_FIELD_ARG3, PROBE_FIELD_CPU_ID, PROBE_FIELD_DOMAIN,
    PROBE_FIELD_FLAGS, PROBE_FIELD_PID, PROBE_FIELD_PROBE_ID, PROBE_FIELD_PROVIDER,
    PROBE_FIELD_TSC, ProbeOutcome, REBIND_SUB_ENDPOINT, REBIND_SUB_REVOKE_SLOT,
    RUNE_FRAME_SCHEMA_DOMAIN, SCALAR_OP_STATS, Unit, UnitBuilder, UnitError, UnitKind,
};
use halos_trace::{MAX_AGG_ENTRIES, NUM_SCRATCH_MAPS};

use crate::ast::{BinOp, Expr, FnDecl, InvokeExpr, Module, Stmt, UnOp};
use crate::lexer::{LexError, Span, tokenize};
use crate::parser::{ParseError, parse_module};

/// Compile-time error returned by [`compile_source`].
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum CompileError {
    Lex(LexError),
    Parse(ParseError),
    /// Feature, intrinsic, or declaration is forbidden in this `UnitKind` (`§2.1`).
    ForbiddenInUnitKind {
        feature: String,
        kind: UnitKind,
        span: Span,
    },
    /// `Slot 0` is reserved for `HeapGrant` and cannot be declared in `cspace { ... }` (`§3.2`).
    ReservedHeapSlot {
        span: Span,
    },
    /// `cspace` slot index lies outside `1..MAX_CSPACE_SLOTS` (`64`).
    CSpaceSlotOutOfBounds {
        slot: i64,
        max: usize,
        span: Span,
    },
    /// `cspace` slot expression is not a compile-time constant.
    NonConstantCSpaceSlot {
        span: Span,
    },
    /// `invoke!` or `await ipc_recv` referenced a slot symbol not declared in `cspace { ... }` (`§3.2`).
    UndeclaredCSpaceSlot {
        name: String,
        span: Span,
    },
    /// `await ipc_recv(SLOT)` referenced a slot whose kind is not `EndpointRecv`/`EndpointSendRecv`.
    IncompatibleSlotKind {
        slot_name: String,
        expected: &'static str,
        span: Span,
    },
    /// `invoke!(...)` was assigned to a single scalar or discarded instead of `(val, status)` / `match` (`§3.2`).
    UnhandledInvokeStatus {
        span: Span,
    },
    /// `agg_lquantize` / `emit_lquantize` bounds invalid (`base < 0 || step <= 0 || steps not in 1..=62`).
    InvalidLQuantizeBounds {
        span: Span,
        message: String,
    },
    /// Direct or indirect recursion detected in `SentinelProcStackless` or `TraceProbe`.
    RecursionForbidden {
        function: String,
        span: Span,
    },
    /// Call to an undefined function or intrinsic.
    UnknownFunction {
        name: String,
        span: Span,
    },
    /// General semantic / validation error.
    Semantic {
        span: Span,
        message: String,
    },
    /// Underlying `HRNEUNIT` v2 encoder or self-verification error.
    UnitEncode(UnitError),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lex(e) => write!(f, "lex error at {}:{}: {}", e.span.line, e.span.col, e.message),
            Self::Parse(e) => {
                write!(f, "parse error at {}:{}: {}", e.span.line, e.span.col, e.message)
            }
            Self::ForbiddenInUnitKind {
                feature,
                kind,
                span,
            } => write!(
                f,
                "ForbiddenInUnitKind at {}:{}: `{feature}` is forbidden in `{kind:?}` units",
                span.line, span.col
            ),
            Self::ReservedHeapSlot { span } => write!(
                f,
                "ReservedHeapSlot at {}:{}: CSpace slot 0 is reserved for HeapGrant",
                span.line, span.col
            ),
            Self::CSpaceSlotOutOfBounds { slot, max, span } => write!(
                f,
                "CSpaceSlotOutOfBounds at {}:{}: CSpace slot {slot} outside 1..{max}",
                span.line, span.col
            ),
            Self::NonConstantCSpaceSlot { span } => write!(
                f,
                "NonConstantCSpaceSlot at {}:{}: CSpace slot must be a compile-time constant",
                span.line, span.col
            ),
            Self::UndeclaredCSpaceSlot { name, span } => write!(
                f,
                "UndeclaredCSpaceSlot at {}:{}: `{name}` is not declared in `cspace {{ ... }}`",
                span.line, span.col
            ),
            Self::IncompatibleSlotKind {
                slot_name,
                expected,
                span,
            } => write!(
                f,
                "IncompatibleSlotKind at {}:{}: slot `{slot_name}` must have kind {expected}",
                span.line, span.col
            ),
            Self::UnhandledInvokeStatus { span } => write!(
                f,
                "UnhandledInvokeStatus at {}:{}: invoke! must be destructured with `let (val, status) = invoke!(...)` or `match invoke!(...) {{ Ok(v) => ..., Err(st) => ... }}`",
                span.line, span.col
            ),
            Self::InvalidLQuantizeBounds { span, message } => write!(
                f,
                "InvalidLQuantizeBounds at {}:{}: {message}",
                span.line, span.col
            ),
            Self::RecursionForbidden { function, span } => write!(
                f,
                "RecursionForbidden at {}:{}: recursion is forbidden (`{function}`)",
                span.line, span.col
            ),
            Self::UnknownFunction { name, span } => write!(
                f,
                "UnknownFunction at {}:{}: `{name}` is not a declared function or permitted intrinsic",
                span.line, span.col
            ),
            Self::Semantic { span, message } => {
                write!(f, "compile error at {}:{}: {message}", span.line, span.col)
            }
            Self::UnitEncode(e) => write!(f, "HRNEUNIT v2 encode error: {e:?}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// Compilation metadata returned alongside encoded `HRNEUNIT` v2 bytes.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct CompiledUnit {
    pub bytes: Vec<u8>,
    pub kind: UnitKind,
    pub frame_bytes: u32,
    pub frame_slots: u16,
    pub global_slots: u16,
    pub cspace_slot_count: u8,
    pub suspend_points: u32,
    pub schema_hash: [u8; 32],
    pub blake3: [u8; 32],
}

/// Compile `.rn` source text into canonical, domain-separated BLAKE3-verified
/// 96-byte `HRNEUNIT` v2 bytes.
pub fn compile_source(src: &str) -> Result<CompiledUnit, CompileError> {
    let tokens = tokenize(src).map_err(CompileError::Lex)?;
    let module = parse_module(&tokens).map_err(CompileError::Parse)?;
    compile_module(&module)
}

fn parse_expected_cap_kind(name: &str, span: Span) -> Result<(ExpectedCapKind, u8), CompileError> {
    match name {
        "EndpointSend" => Ok((ExpectedCapKind::EndpointSend, 0)),
        "EndpointRecv" => Ok((ExpectedCapKind::EndpointRecv, 0)),
        "EndpointSendRecv" => Ok((ExpectedCapKind::EndpointSendRecv, 0)),
        "ImageRead" => Ok((ExpectedCapKind::ImageRead, 0)),
        "SupervisorCore" => Ok((ExpectedCapKind::SupervisorCore, CapClass::OBSERVE.bits())),
        "DeviceIo" => Ok((ExpectedCapKind::DeviceIo, IoClass::ALL.bits())),
        "IoQueue" => Ok((ExpectedCapKind::IoQueue, 0)),
        "TraceSession" => Ok((ExpectedCapKind::TraceSession, TraceClass::ALL.bits())),
        "SystemShutdown" => Ok((ExpectedCapKind::SystemShutdown, 0)),
        "VfsMount" => Ok((ExpectedCapKind::VfsMount, MountRights::ReadOnly as u8)),
        _ => Err(CompileError::Semantic {
            span,
            message: format!("unknown ExpectedCapKind `{name}` in cspace block"),
        }),
    }
}

fn eval_builtin_path_const(enum_name: &str, variant: &str, span: Span) -> Result<i64, CompileError> {
    let val: Option<i64> = match (enum_name, variant) {
        ("EventKind" | "PolicyEventKind", "Fault") => Some(PolicyEventKind::Fault as u32 as i64),
        ("EventKind" | "PolicyEventKind", "Exit") => Some(PolicyEventKind::Exit as u32 as i64),
        ("EventKind" | "PolicyEventKind", "Start") => Some(PolicyEventKind::Start as u32 as i64),
        ("EventKind" | "PolicyEventKind", "Tick") => Some(PolicyEventKind::Tick as u32 as i64),
        ("EventKind" | "PolicyEventKind", "ParseFailed") => {
            Some(PolicyEventKind::ParseFailed as u32 as i64)
        }
        ("EventKind" | "PolicyEventKind", "CoreRecovered") => {
            Some(PolicyEventKind::CoreRecovered as u32 as i64)
        }

        ("RestartMode", "Cold") => Some(RestartMode::Cold as u32 as i64),
        ("RestartMode", "RehydrateIfAvailable") => {
            Some(RestartMode::RehydrateIfAvailable as u32 as i64)
        }

        ("EpRights", "Send") => Some(EpRights::Send as u8 as i64),
        ("EpRights", "Recv") => Some(EpRights::Recv as u8 as i64),
        ("EpRights", "SendRecv") => Some(EpRights::SendRecv as u8 as i64),

        ("SyscallStatus", "Ok") => Some(SyscallStatus::Ok as u64 as i64),
        ("SyscallStatus", "InvalidSelector") => Some(SyscallStatus::InvalidSelector as u64 as i64),
        ("SyscallStatus", "InvalidCapability") => {
            Some(SyscallStatus::InvalidCapability as u64 as i64)
        }
        ("SyscallStatus", "StaleEpoch") => Some(SyscallStatus::StaleEpoch as u64 as i64),
        ("SyscallStatus", "WouldBlock") => Some(SyscallStatus::WouldBlock as u64 as i64),
        ("SyscallStatus", "InvalidArgument") => Some(SyscallStatus::InvalidArgument as u64 as i64),
        ("SyscallStatus", "PermissionDenied") => {
            Some(SyscallStatus::PermissionDenied as u64 as i64)
        }
        ("SyscallStatus", "OutOfMemory") => Some(SyscallStatus::OutOfMemory as u64 as i64),
        ("SyscallStatus", "NotFound") => Some(SyscallStatus::NotFound as u64 as i64),
        ("SyscallStatus", "AlreadyExists") => Some(SyscallStatus::AlreadyExists as u64 as i64),
        ("SyscallStatus", "CapacityExceeded") => {
            Some(SyscallStatus::CapacityExceeded as u64 as i64)
        }
        ("SyscallStatus", "InvalidState") => Some(SyscallStatus::InvalidState as u64 as i64),
        ("SyscallStatus", "SchemaMismatch") => Some(SyscallStatus::SchemaMismatch as u64 as i64),
        ("SyscallStatus", "IntegrityError") => Some(SyscallStatus::IntegrityError as u64 as i64),

        ("TraceLevel", "Trace") => Some(TraceLevel::Trace as u32 as i64),
        ("TraceLevel", "Debug") => Some(TraceLevel::Debug as u32 as i64),
        ("TraceLevel", "Info") => Some(TraceLevel::Info as u32 as i64),
        ("TraceLevel", "Warn") => Some(TraceLevel::Warn as u32 as i64),
        ("TraceLevel", "Error") => Some(TraceLevel::Error as u32 as i64),

        ("ProbeOutcome", "FilterOut") => Some(ProbeOutcome::FilterOut as u8 as i64),
        ("ProbeOutcome", "RecordRawEvent" | "Keep") => {
            Some(ProbeOutcome::RecordRawEvent as u8 as i64)
        }
        _ => None,
    };
    val.ok_or_else(|| CompileError::Semantic {
        span,
        message: format!("unknown enum constant `{enum_name}::{variant}`"),
    })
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

    // 2. Collect top-level `state` declarations (`init_globals`, zero hidden flag slot!).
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
    if state_inits.len() > MAX_GLOBALS {
        return Err(CompileError::Semantic {
            span: state_inits[MAX_GLOBALS].2,
            message: format!(
                "state slots ({}) exceed MAX_GLOBALS ({MAX_GLOBALS})",
                state_inits.len()
            ),
        });
    }

    // 3. Index functions & identify the single module entry point across all 4 UnitKinds.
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
        } else if func.is_trace_probe || func.name == "on_probe" {
            if func.params.len() != 1 {
                return Err(CompileError::Semantic {
                    span: func.span,
                    message: "`on_probe` must take exactly one parameter `(p: ProbeEvent)`".into(),
                });
            }
            Some((func, UnitKind::TraceProbe))
        } else if func.name == "on_event" {
            if func.params.len() != 1 {
                return Err(CompileError::Semantic {
                    span: func.span,
                    message: "`on_event` must take exactly one parameter `(ev: PolicyEvent)`".into(),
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
                    message: "module must define exactly one entry point (`on_event`, `#[sentinelproc]`, `main`, or `on_probe`)".into(),
                });
            }
            entry_fn = Some(found);
        }
    }

    let (entry, kind) = entry_fn.ok_or(CompileError::Semantic {
        span: Span { line: 1, col: 1 },
        message: "missing entry point (`fn on_event(ev)`, `#[sentinelproc] async fn run()`, `fn main()`, or `fn on_probe(p)`)".into(),
    })?;

    // 4. Validate declarative `cspace { ... }` block (`SENTINELPROC-CONTRACT §2.1, §3.2`).
    let mut cspace_symbols: HashMap<String, CSpaceSlotSpec> = HashMap::new();
    let mut cspace_used_indices: HashSet<u8> = HashSet::new();
    let mut cspace_specs: Vec<CSpaceSlotSpec> = Vec::new();
    if !module.cspace.is_empty() && !kind.allows_cspace_layout() {
        return Err(CompileError::ForbiddenInUnitKind {
            feature: "cspace { ... }".into(),
            kind,
            span: module.cspace[0].span,
        });
    }
    for decl in &module.cspace {
        if cspace_symbols.contains_key(&decl.name) || consts.contains_key(&decl.name) {
            return Err(CompileError::Semantic {
                span: decl.span,
                message: format!("duplicate cspace slot symbol `{}`", decl.name),
            });
        }
        let slot_val = eval_const_expr(&decl.slot_expr, &consts)
            .map_err(|_| CompileError::NonConstantCSpaceSlot {
                span: decl.slot_expr.span(),
            })?;
        if slot_val == 0 {
            return Err(CompileError::ReservedHeapSlot { span: decl.span });
        }
        if slot_val < 0 || (slot_val as usize) >= MAX_CSPACE_SLOTS {
            return Err(CompileError::CSpaceSlotOutOfBounds {
                slot: slot_val,
                max: MAX_CSPACE_SLOTS,
                span: decl.span,
            });
        }
        let slot_u8 = slot_val as u8;
        if !cspace_used_indices.insert(slot_u8) {
            return Err(CompileError::Semantic {
                span: decl.span,
                message: format!("duplicate CSpace slot index `{slot_u8}`"),
            });
        }
        let (expected_kind, rights_mask) = parse_expected_cap_kind(&decl.kind_name, decl.span)?;
        let spec = CSpaceSlotSpec::new(slot_u8, expected_kind, rights_mask, 0);
        cspace_symbols.insert(decl.name.clone(), spec);
        cspace_specs.push(spec);
    }

    // 5. Static validation: §2.1 capability matrix, cspace slot symbols, invoke! destructuring,
    //    lquantize bounds, and call-graph acyclicity (`SentinelProcStackless` & `TraceProbe`).
    for func in &module.functions {
        validate_stmts(
            &func.body,
            kind,
            func.is_sentinelproc,
            &fn_map,
            &consts,
            &cspace_symbols,
        )?;
    }

    if kind.requires_acyclic_calls() {
        check_no_recursion(&module.functions, &fn_map)?;
    }

    // 6. Assign global slots directly (`0..state_inits.len()`) and populate `init_globals`.
    let mut globals: HashMap<String, u16> = HashMap::new();
    let mut init_values: Vec<i64> = Vec::with_capacity(state_inits.len());
    for (idx, (name, val, _)) in state_inits.iter().enumerate() {
        globals.insert(name.clone(), idx as u16);
        init_values.push(*val);
    }

    // 7. Emit bytecode into `UnitBuilder`.
    let mut codegen = Codegen {
        builder: UnitBuilder::new(kind),
        consts: &consts,
        globals: &globals,
        cspace_symbols: &cspace_symbols,
        fn_map: &fn_map,
        fn_pcs: HashMap::new(),
        call_patches: Vec::new(),
        kind,
    };
    codegen
        .builder
        .set_init_globals(&init_values)
        .map_err(CompileError::UnitEncode)?;
    for spec in &cspace_specs {
        codegen
            .builder
            .add_cspace_slot(*spec)
            .map_err(CompileError::UnitEncode)?;
    }

    let mut frame_slots: u16 = 0;
    let mut frame_bytes: u32 = 0;
    let mut suspend_points: u32 = 0;
    let mut schema_hash = [0u8; 32];

    match kind {
        UnitKind::Policy => {
            codegen.fn_pcs.insert(entry.name.clone(), 0);
            let event_param = entry.params[0].clone();
            let mut scope = FnScope::new_regular(&entry.params, Some(event_param), None, false);
            codegen.emit_stmts(&entry.body, &mut scope)?;
            // Normal fallthrough halts cleanly (empty batch = no-op).
            codegen.emit(Opcode::Halt)?;
        }
        UnitKind::SentinelProcStackless => {
            let (slots, suspends, hash) = codegen.emit_sentinelproc_entry(entry)?;
            frame_slots = slots;
            frame_bytes = (slots as u32) * 8;
            suspend_points = suspends;
            schema_hash = hash;
            codegen.builder.set_frame_layout(frame_slots, schema_hash);
        }
        UnitKind::Stackful => {
            codegen.fn_pcs.insert(entry.name.clone(), 0);
            let mut scope = FnScope::new_regular(&entry.params, None, None, false);
            codegen.emit_stmts(&entry.body, &mut scope)?;
            codegen.emit(Opcode::PushInt(0))?;
            codegen.emit(Opcode::Halt)?;
        }
        UnitKind::TraceProbe => {
            codegen.fn_pcs.insert(entry.name.clone(), 0);
            let probe_param = entry.params[0].clone();
            let mut scope = FnScope::new_regular(&entry.params, None, Some(probe_param), false);
            codegen.emit_stmts(&entry.body, &mut scope)?;
            // Implicit fallback returns ProbeOutcome::FilterOut (0).
            codegen.emit(Opcode::PushInt(ProbeOutcome::FilterOut as i32))?;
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
        let mut scope = FnScope::new_regular(&func.params, None, None, true);
        codegen.emit_stmts(&func.body, &mut scope)?;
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
            .patch(
                patch.pc,
                Opcode::Call {
                    target: target_pc,
                    argc: patch.argc,
                },
            )
            .map_err(CompileError::UnitEncode)?;
    }

    // Encode and self-verify the canonical 96-byte `HRNEUNIT` v2 bytes.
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
        frame_bytes,
        frame_slots,
        global_slots: init_values.len() as u16,
        cspace_slot_count: cspace_specs.len() as u8,
        suspend_points,
        schema_hash,
        blake3,
    })
}

/// Evaluate a compile-time constant expression.
fn eval_const_expr(expr: &Expr, consts: &HashMap<String, i64>) -> Result<i64, CompileError> {
    match expr {
        Expr::Int(v, _) => Ok(*v),
        Expr::Bool(b, _) => Ok(i64::from(*b)),
        Expr::PathConst {
            enum_name,
            variant,
            span,
        } => eval_builtin_path_const(enum_name, variant, *span),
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
                BinOp::BitAnd => Ok(a & b),
                BinOp::BitOr => Ok(a | b),
                BinOp::BitXor => Ok(a ^ b),
                BinOp::Shl => Ok(a.wrapping_shl((b as u32) & 63)),
                BinOp::Shr => Ok(a.wrapping_shr((b as u32) & 63)),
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

fn resolve_cspace_slot(
    slot_expr: &Expr,
    cspace_symbols: &HashMap<String, CSpaceSlotSpec>,
) -> Result<(String, CSpaceSlotSpec), CompileError> {
    match slot_expr {
        Expr::Var(name, span) => cspace_symbols
            .get(name)
            .copied()
            .map(|spec| (name.clone(), spec))
            .ok_or_else(|| CompileError::UndeclaredCSpaceSlot {
                name: name.clone(),
                span: *span,
            }),
        Expr::Int(v, span) => {
            if *v == 0 {
                Err(CompileError::ReservedHeapSlot { span: *span })
            } else if *v < 0 || (*v as usize) >= MAX_CSPACE_SLOTS {
                Err(CompileError::CSpaceSlotOutOfBounds {
                    slot: *v,
                    max: MAX_CSPACE_SLOTS,
                    span: *span,
                })
            } else {
                Err(CompileError::UndeclaredCSpaceSlot {
                    name: v.to_string(),
                    span: *span,
                })
            }
        }
        other => Err(CompileError::UndeclaredCSpaceSlot {
            name: "<expr>".into(),
            span: other.span(),
        }),
    }
}

fn validate_invoke(
    inv: &InvokeExpr,
    kind: UnitKind,
    fn_map: &HashMap<String, &FnDecl>,
    consts: &HashMap<String, i64>,
    cspace_symbols: &HashMap<String, CSpaceSlotSpec>,
) -> Result<(), CompileError> {
    if !matches!(kind, UnitKind::SentinelProcStackless | UnitKind::Stackful) {
        return Err(CompileError::ForbiddenInUnitKind {
            feature: "invoke!".into(),
            kind,
            span: inv.span,
        });
    }
    let _ = resolve_cspace_slot(&inv.slot, cspace_symbols)?;
    if inv.args.len() > MAX_CAP_INVOKE_ARGS {
        return Err(CompileError::Semantic {
            span: inv.span,
            message: format!("invoke! supports at most {MAX_CAP_INVOKE_ARGS} extra arguments"),
        });
    }
    validate_expr(&inv.selector, kind, false, fn_map, consts)?;
    for a in &inv.args {
        validate_expr(a, kind, false, fn_map, consts)?;
    }
    Ok(())
}

/// Static validation pass over statements and expressions (`SENTINELPROC-CONTRACT §2.1`).
fn validate_stmts(
    stmts: &[Stmt],
    kind: UnitKind,
    in_sentinelproc: bool,
    fn_map: &HashMap<String, &FnDecl>,
    consts: &HashMap<String, i64>,
    cspace_symbols: &HashMap<String, CSpaceSlotSpec>,
) -> Result<(), CompileError> {
    for stmt in stmts {
        match stmt {
            Stmt::Let { init, .. } => {
                validate_expr(init, kind, false, fn_map, consts)?;
            }
            Stmt::LetTuple {
                bindings,
                init,
                span,
            } => match init {
                Expr::InvokeMacro(inv) => {
                    if bindings.len() != 2 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "invoke! tuple destructuring requires 2 bindings `(val, status)`".into(),
                        });
                    }
                    if bindings[1].0 == "_" {
                        return Err(CompileError::UnhandledInvokeStatus { span: *span });
                    }
                    validate_invoke(inv, kind, fn_map, consts, cspace_symbols)?;
                }
                Expr::AwaitIpcRecv { slot, span: aspan } => {
                    if !in_sentinelproc {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: "await ipc_recv".into(),
                            kind,
                            span: *aspan,
                        });
                    }
                    if bindings.len() != 6 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`await ipc_recv(SLOT)` requires 6 bindings `(sender_pid, msg_tag, w0, w1, w2, w3)`".into(),
                        });
                    }
                    let (name, spec) = resolve_cspace_slot(slot, cspace_symbols)?;
                    if !matches!(
                        spec.expected_kind,
                        ExpectedCapKind::EndpointRecv | ExpectedCapKind::EndpointSendRecv
                    ) {
                        return Err(CompileError::IncompatibleSlotKind {
                            slot_name: name,
                            expected: "EndpointRecv or EndpointSendRecv",
                            span: slot.span(),
                        });
                    }
                }
                Expr::Call {
                    name,
                    args,
                    span: cspan,
                } if matches!(name.as_str(), "scratch_get" | "scratch_take") => {
                    if kind != UnitKind::TraceProbe {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *cspan,
                        });
                    }
                    if bindings.len() != 2 || args.len() != 2 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: format!(
                                "`{name}(map_id, key)` requires 2 args and 2 tuple bindings `(val, ok)`"
                            ),
                        });
                    }
                    let mid = eval_const_expr(&args[0], consts)?;
                    if mid < 0 || (mid as usize) >= NUM_SCRATCH_MAPS {
                        return Err(CompileError::Semantic {
                            span: args[0].span(),
                            message: format!("scratch map_id {mid} must be in 0..{NUM_SCRATCH_MAPS}"),
                        });
                    }
                    validate_expr(&args[1], kind, false, fn_map, consts)?;
                }
                _ => {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: "tuple destructuring is supported for `invoke!(...)`, `await ipc_recv(SLOT)`, `scratch_get(...)`, and `scratch_take(...)`".into(),
                    });
                }
            },
            Stmt::Assign { value, .. } => {
                validate_expr(value, kind, false, fn_map, consts)?;
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                validate_expr(cond, kind, false, fn_map, consts)?;
                validate_stmts(
                    then_body,
                    kind,
                    in_sentinelproc,
                    fn_map,
                    consts,
                    cspace_symbols,
                )?;
                validate_stmts(
                    else_body,
                    kind,
                    in_sentinelproc,
                    fn_map,
                    consts,
                    cspace_symbols,
                )?;
            }
            Stmt::While { cond, body, .. } => {
                validate_expr(cond, kind, false, fn_map, consts)?;
                validate_stmts(body, kind, in_sentinelproc, fn_map, consts, cspace_symbols)?;
            }
            Stmt::MatchInvoke {
                invoke,
                ok_body,
                err_body,
                ..
            } => {
                validate_invoke(invoke, kind, fn_map, consts, cspace_symbols)?;
                validate_stmts(
                    ok_body,
                    kind,
                    in_sentinelproc,
                    fn_map,
                    consts,
                    cspace_symbols,
                )?;
                validate_stmts(
                    err_body,
                    kind,
                    in_sentinelproc,
                    fn_map,
                    consts,
                    cspace_symbols,
                )?;
            }
            Stmt::MatchScratch {
                map_id,
                key,
                some_body,
                none_body,
                span,
                ..
            } => {
                if kind != UnitKind::TraceProbe {
                    return Err(CompileError::ForbiddenInUnitKind {
                        feature: "scratch_take_opt/scratch_get_opt".into(),
                        kind,
                        span: *span,
                    });
                }
                let mid = eval_const_expr(map_id, consts)?;
                if mid < 0 || (mid as usize) >= NUM_SCRATCH_MAPS {
                    return Err(CompileError::Semantic {
                        span: map_id.span(),
                        message: format!("scratch map_id {mid} must be in 0..{NUM_SCRATCH_MAPS}"),
                    });
                }
                validate_expr(key, kind, false, fn_map, consts)?;
                validate_stmts(
                    some_body,
                    kind,
                    in_sentinelproc,
                    fn_map,
                    consts,
                    cspace_symbols,
                )?;
                validate_stmts(
                    none_body,
                    kind,
                    in_sentinelproc,
                    fn_map,
                    consts,
                    cspace_symbols,
                )?;
            }
            Stmt::Return { value, .. } => {
                if let Some(expr) = value {
                    validate_expr(expr, kind, false, fn_map, consts)?;
                }
            }
            Stmt::AwaitYield { span } => {
                if !in_sentinelproc {
                    return Err(CompileError::ForbiddenInUnitKind {
                        feature: "await yield_state()".into(),
                        kind,
                        span: *span,
                    });
                }
            }
            Stmt::Expr { expr, .. } => {
                validate_expr(expr, kind, false, fn_map, consts)?;
            }
        }
    }
    Ok(())
}

fn validate_expr(
    expr: &Expr,
    kind: UnitKind,
    _allow_tuple: bool,
    fn_map: &HashMap<String, &FnDecl>,
    consts: &HashMap<String, i64>,
) -> Result<(), CompileError> {
    match expr {
        Expr::Int(_, _) | Expr::Bool(_, _) | Expr::Var(_, _) => Ok(()),
        Expr::PathConst {
            enum_name,
            variant,
            span,
        } => {
            let _ = eval_builtin_path_const(enum_name, variant, *span)?;
            Ok(())
        }
        Expr::FieldAccess { .. } => Ok(()),
        Expr::MethodCall {
            method, args, span, ..
        } => {
            if kind != UnitKind::Policy {
                return Err(CompileError::ForbiddenInUnitKind {
                    feature: format!("ev.{method}()"),
                    kind,
                    span: *span,
                });
            }
            for a in args {
                validate_expr(a, kind, false, fn_map, consts)?;
            }
            match method.as_str() {
                "group_len" if args.is_empty() => Ok(()),
                "group_member" if args.len() == 1 => Ok(()),
                _ => Err(CompileError::Semantic {
                    span: *span,
                    message: format!("unknown PolicyEvent method `{method}`"),
                }),
            }
        }
        Expr::Unary { expr, .. } => validate_expr(expr, kind, false, fn_map, consts),
        Expr::Binary { lhs, rhs, .. } => {
            validate_expr(lhs, kind, false, fn_map, consts)?;
            validate_expr(rhs, kind, false, fn_map, consts)
        }
        Expr::InvokeMacro(inv) => {
            // Standalone / scalar-assigned invoke! is ALWAYS rejected (`CompileError::UnhandledInvokeStatus`).
            if !matches!(kind, UnitKind::SentinelProcStackless | UnitKind::Stackful) {
                return Err(CompileError::ForbiddenInUnitKind {
                    feature: "invoke!".into(),
                    kind,
                    span: inv.span,
                });
            }
            Err(CompileError::UnhandledInvokeStatus { span: inv.span })
        }
        Expr::AwaitIpcRecv { span, .. } => Err(CompileError::Semantic {
            span: *span,
            message: "`await ipc_recv(SLOT)` must be destructured with `let (sender_pid, msg_tag, w0, w1, w2, w3) = await ipc_recv(SLOT);`".into(),
        }),
        Expr::Call { name, args, span } => {
            for a in args {
                validate_expr(a, kind, false, fn_map, consts)?;
            }
            match name.as_str() {
                "trace" => {
                    if args.len() != 6 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`trace` expects 6 arguments (event_id, level, a0, a1, a2, a3)".into(),
                        });
                    }
                    Ok(())
                }
                // Policy-only intrinsics
                "emit_restart" => {
                    if kind != UnitKind::Policy {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 3 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`emit_restart` expects 3 arguments (target_pid, RestartMode, reason_hint)".into(),
                        });
                    }
                    let mode = eval_const_expr(&args[1], consts)?;
                    if mode != 0 && mode != 1 {
                        return Err(CompileError::Semantic {
                            span: args[1].span(),
                            message: "`emit_restart` mode must be RestartMode::Cold (0) or RestartMode::RehydrateIfAvailable (1)".into(),
                        });
                    }
                    Ok(())
                }
                "emit_teardown" => {
                    if kind != UnitKind::Policy {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 2 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`emit_teardown` expects 2 arguments (target_pid, reason_hint)".into(),
                        });
                    }
                    Ok(())
                }
                "emit_start_program" => {
                    if kind != UnitKind::Policy {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 7 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`emit_start_program` expects 7 arguments (module_id, domain_id, group_id, arena_bytes, stack_bytes, max_regions, poll_quota_tsc)".into(),
                        });
                    }
                    Ok(())
                }
                "emit_rebind_endpoint" => {
                    if kind != UnitKind::Policy {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 4 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`emit_rebind_endpoint` expects 4 arguments (target_pid, target_slot, endpoint_id, EpRights)".into(),
                        });
                    }
                    Ok(())
                }
                "emit_revoke_slot" => {
                    if kind != UnitKind::Policy {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 2 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`emit_revoke_slot` expects 2 arguments (target_pid, target_slot)".into(),
                        });
                    }
                    Ok(())
                }

                // TraceProbe-only intrinsics
                "probe_tsc" | "probe_pid" | "probe_domain" | "probe_id" | "probe_provider"
                | "probe_cpu" | "probe_flags" => {
                    if kind != UnitKind::TraceProbe {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if !args.is_empty() {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: format!("`{name}()` takes 0 arguments"),
                        });
                    }
                    Ok(())
                }
                "probe_arg" => {
                    if kind != UnitKind::TraceProbe {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 1 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`probe_arg(idx)` expects 1 constant argument in 0..=3".into(),
                        });
                    }
                    let idx = eval_const_expr(&args[0], consts)?;
                    if !(0..=3).contains(&idx) {
                        return Err(CompileError::Semantic {
                            span: args[0].span(),
                            message: format!("`probe_arg` index {idx} must be in 0..=3"),
                        });
                    }
                    Ok(())
                }
                "scratch_set" => {
                    if kind != UnitKind::TraceProbe {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 3 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`scratch_set(map_id, key, val)` expects 3 arguments".into(),
                        });
                    }
                    let mid = eval_const_expr(&args[0], consts)?;
                    if mid < 0 || (mid as usize) >= NUM_SCRATCH_MAPS {
                        return Err(CompileError::Semantic {
                            span: args[0].span(),
                            message: format!("scratch map_id {mid} must be in 0..{NUM_SCRATCH_MAPS}"),
                        });
                    }
                    Ok(())
                }
                "scratch_delete" => {
                    if kind != UnitKind::TraceProbe {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 2 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "`scratch_delete(map_id, key)` expects 2 arguments".into(),
                        });
                    }
                    let mid = eval_const_expr(&args[0], consts)?;
                    if mid < 0 || (mid as usize) >= NUM_SCRATCH_MAPS {
                        return Err(CompileError::Semantic {
                            span: args[0].span(),
                            message: format!("scratch map_id {mid} must be in 0..{NUM_SCRATCH_MAPS}"),
                        });
                    }
                    Ok(())
                }
                "scratch_get" | "scratch_take" => Err(CompileError::Semantic {
                    span: *span,
                    message: format!("`{name}` must be destructured with `let (val, ok) = {name}(map_id, key);`"),
                }),
                "agg_count" | "emit_count" | "agg_quantize" | "emit_quantize" | "agg_scalar"
                | "emit_scalar" => {
                    if kind != UnitKind::TraceProbe {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 4 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: format!("`{name}` expects 4 arguments (agg_id, k0, k1, val)"),
                        });
                    }
                    let agg_id = eval_const_expr(&args[0], consts)?;
                    if agg_id < 0 || (agg_id as usize) >= MAX_AGG_ENTRIES {
                        return Err(CompileError::Semantic {
                            span: args[0].span(),
                            message: format!("agg_id {agg_id} must be in 0..{MAX_AGG_ENTRIES}"),
                        });
                    }
                    Ok(())
                }
                "agg_lquantize" | "emit_lquantize" => {
                    if kind != UnitKind::TraceProbe {
                        return Err(CompileError::ForbiddenInUnitKind {
                            feature: name.clone(),
                            kind,
                            span: *span,
                        });
                    }
                    if args.len() != 7 {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: format!(
                                "`{name}` expects 7 arguments (agg_id, k0, k1, sample, base, step, steps)"
                            ),
                        });
                    }
                    let agg_id = eval_const_expr(&args[0], consts)?;
                    if agg_id < 0 || (agg_id as usize) >= MAX_AGG_ENTRIES {
                        return Err(CompileError::Semantic {
                            span: args[0].span(),
                            message: format!("agg_id {agg_id} must be in 0..{MAX_AGG_ENTRIES}"),
                        });
                    }
                    let base = eval_const_expr(&args[4], consts).map_err(|_| {
                        CompileError::InvalidLQuantizeBounds {
                            span: args[4].span(),
                            message: "lquantize `base` must be a compile-time constant".into(),
                        }
                    })?;
                    let step = eval_const_expr(&args[5], consts).map_err(|_| {
                        CompileError::InvalidLQuantizeBounds {
                            span: args[5].span(),
                            message: "lquantize `step` must be a compile-time constant".into(),
                        }
                    })?;
                    let steps = eval_const_expr(&args[6], consts).map_err(|_| {
                        CompileError::InvalidLQuantizeBounds {
                            span: args[6].span(),
                            message: "lquantize `steps` must be a compile-time constant".into(),
                        }
                    })?;
                    if base < 0 || step <= 0 || step > u32::MAX as i64 || !(1..=62).contains(&steps)
                    {
                        return Err(CompileError::InvalidLQuantizeBounds {
                            span: *span,
                            message: format!(
                                "invalid lquantize bounds: base={base} (must be >= 0), step={step} (must be 1..=u32::MAX), steps={steps} (must be 1..=62)"
                            ),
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
    }
}

/// Verify that no direct or indirect call cycle exists anywhere in `module.functions`
/// (`SentinelProcStackless` & `TraceProbe`, including uncalled helper functions).
fn check_no_recursion(
    functions: &[FnDecl],
    fn_map: &HashMap<String, &FnDecl>,
) -> Result<(), CompileError> {
    let mut visiting: HashSet<String> = HashSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    for func in functions {
        dfs_no_cycles(&func.name, fn_map, &mut visiting, &mut visited)?;
    }
    Ok(())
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
            Stmt::Let { init, .. } | Stmt::LetTuple { init, .. } => collect_calls_in_expr(init, out),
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
            Stmt::MatchInvoke {
                invoke,
                ok_body,
                err_body,
                ..
            } => {
                collect_calls_in_expr(&invoke.selector, out);
                for a in &invoke.args {
                    collect_calls_in_expr(a, out);
                }
                collect_calls_in_stmts(ok_body, out);
                collect_calls_in_stmts(err_body, out);
            }
            Stmt::MatchScratch {
                key,
                some_body,
                none_body,
                ..
            } => {
                collect_calls_in_expr(key, out);
                collect_calls_in_stmts(some_body, out);
                collect_calls_in_stmts(none_body, out);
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
        Expr::Int(_, _)
        | Expr::Bool(_, _)
        | Expr::Var(_, _)
        | Expr::PathConst { .. }
        | Expr::FieldAccess { .. }
        | Expr::AwaitIpcRecv { .. } => {}
        Expr::MethodCall { args, .. } => {
            for a in args {
                collect_calls_in_expr(a, out);
            }
        }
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
        Expr::InvokeMacro(inv) => {
            collect_calls_in_expr(&inv.selector, out);
            for a in &inv.args {
                collect_calls_in_expr(a, out);
            }
        }
    }
}

/// Count all suspension points (`await yield_state()` and `await ipc_recv(SLOT)`)
/// in a `#[sentinelproc]` body.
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
            Stmt::MatchInvoke {
                ok_body, err_body, ..
            } => {
                awaits += count_sentinelproc_awaits(ok_body);
                awaits += count_sentinelproc_awaits(err_body);
            }
            Stmt::MatchScratch {
                some_body,
                none_body,
                ..
            } => {
                awaits += count_sentinelproc_awaits(some_body);
                awaits += count_sentinelproc_awaits(none_body);
            }
            Stmt::AwaitYield { .. } => {
                awaits += 1;
            }
            Stmt::LetTuple {
                init: Expr::AwaitIpcRecv { .. },
                ..
            } => {
                awaits += 1;
            }
            _ => {}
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
    scopes: Vec<HashMap<String, (u16, bool)>>,
    next_slot: u16,
    /// Slot names in allocation order (used for canonical `schema_hash` on `#[sentinelproc]`).
    slot_names: Vec<(String, u8)>,
    event_param: Option<String>,
    probe_param: Option<String>,
    is_helper: bool,
    is_sentinelproc: bool,
    /// `(resume_pc, ep_slot_or_0_for_yield)` recorded for states `1..=M`.
    resume_points: Vec<(u32, u16)>,
}

impl FnScope {
    fn new_regular(
        params: &[String],
        event_param: Option<String>,
        probe_param: Option<String>,
        is_helper: bool,
    ) -> Self {
        let mut root = HashMap::new();
        let mut next_slot = 0u16;
        for p in params {
            if event_param.as_deref() == Some(p.as_str())
                || probe_param.as_deref() == Some(p.as_str())
            {
                continue;
            }
            root.insert(p.clone(), (next_slot, false));
            next_slot += 1;
        }
        Self {
            scopes: vec![root],
            next_slot,
            slot_names: Vec::new(),
            event_param,
            probe_param,
            is_helper,
            is_sentinelproc: false,
            resume_points: Vec::new(),
        }
    }

    fn new_sentinelproc() -> Self {
        Self {
            scopes: vec![HashMap::new()],
            next_slot: 0,
            slot_names: Vec::new(),
            event_param: None,
            probe_param: None,
            is_helper: false,
            is_sentinelproc: true,
            resume_points: Vec::new(),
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
        role: u8,
        span: Span,
    ) -> Result<u16, CompileError> {
        if !self.is_sentinelproc && (self.next_slot as usize) >= MAX_LOCALS {
            return Err(CompileError::Semantic {
                span,
                message: format!("local slots exceed MAX_LOCALS ({MAX_LOCALS})"),
            });
        }
        if self.is_sentinelproc && (self.next_slot as usize) >= MAX_FRAME_SLOTS {
            return Err(CompileError::Semantic {
                span,
                message: format!(
                    "hoisted frame slots exceed MAX_FRAME_SLOTS ({MAX_FRAME_SLOTS})"
                ),
            });
        }
        let slot = self.next_slot;
        self.next_slot += 1;
        if self.is_sentinelproc {
            self.slot_names.push((name.clone(), role));
        }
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
    cspace_symbols: &'a HashMap<String, CSpaceSlotSpec>,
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

    fn store_var(&mut self, slot: u16, is_sentinelproc: bool) -> Result<(), CompileError> {
        if is_sentinelproc {
            self.emit(Opcode::StoreFrameSlot(slot))?;
        } else {
            self.emit(Opcode::StoreLocal(slot))?;
        }
        Ok(())
    }

    /// Lower a `#[sentinelproc] async fn run()` into a state dispatch table using
    /// `GetResumeState`, `TryRecvEndpoint` + `ParkAwait`, and `YieldCoop`,
    /// computing the canonical `RUNE_FRAME_SCHEMA_DOMAIN` `schema_hash`.
    fn emit_sentinelproc_entry(
        &mut self,
        entry: &FnDecl,
    ) -> Result<(u16, u32, [u8; 32]), CompileError> {
        let await_count = count_sentinelproc_awaits(&entry.body);
        self.fn_pcs.insert(entry.name.clone(), 0);

        let mut state_jumps: Vec<u32> = Vec::with_capacity((await_count + 1) as usize);
        for st in 0..=await_count {
            self.emit(Opcode::GetResumeState)?;
            self.emit(Opcode::PushInt(st as i32))?;
            self.emit(Opcode::Eq)?;
            let j_next = self.emit(Opcode::JumpIfFalse(0))?;
            let j_arm = self.emit(Opcode::Jump(0))?;
            state_jumps.push(j_arm);
            let next_check = self.builder.current_pc();
            self.patch(j_next, Opcode::JumpIfFalse(next_check))?;
        }
        // Unknown state exits cleanly with 0.
        self.emit(Opcode::PushInt(0))?;
        self.emit(Opcode::Halt)?;

        let state0_pc = self.builder.current_pc();
        self.patch(state_jumps[0], Opcode::Jump(state0_pc))?;

        let mut scope = FnScope::new_sentinelproc();
        self.emit_stmts(&entry.body, &mut scope)?;
        // Implicit completion if body falls through.
        self.emit(Opcode::PushInt(0))?;
        self.emit(Opcode::Halt)?;

        debug_assert_eq!(scope.resume_points.len(), await_count as usize);
        for (i, &(resume_pc, _)) in scope.resume_points.iter().enumerate() {
            self.patch(state_jumps[i + 1], Opcode::Jump(resume_pc))?;
        }

        // At least 1 frame slot (`frame_bytes >= 8`) per `HRNEUNIT` v2 §6.1.
        let frame_slots = scope.next_slot.max(1);
        let mut h = Hasher::new_derive_key(RUNE_FRAME_SCHEMA_DOMAIN);
        h.update(&frame_slots.to_le_bytes());
        h.update(&(await_count as u16).to_le_bytes());
        for (name, role) in &scope.slot_names {
            let name_hash = halos_hash::hash(name.as_bytes());
            h.update(&name_hash);
            h.update(&[*role]);
        }
        for (idx, &(_, ep_slot)) in scope.resume_points.iter().enumerate() {
            let state_id = (idx as u32) + 1;
            h.update(&state_id.to_le_bytes());
            h.update(&ep_slot.to_le_bytes());
        }
        let schema_hash = h.finalize();

        Ok((frame_slots, await_count, schema_hash))
    }

    fn emit_stmts(&mut self, stmts: &[Stmt], scope: &mut FnScope) -> Result<(), CompileError> {
        for stmt in stmts {
            self.emit_stmt(stmt, scope)?;
        }
        Ok(())
    }

    fn emit_invoke_push_pair(
        &mut self,
        inv: &InvokeExpr,
        scope: &mut FnScope,
    ) -> Result<(), CompileError> {
        let (_, spec) = resolve_cspace_slot(&inv.slot, self.cspace_symbols)?;
        self.emit_expr(&inv.selector, scope)?;
        for a in &inv.args {
            self.emit_expr(a, scope)?;
        }
        self.emit(Opcode::NativeCapInvoke {
            argc: inv.args.len() as u8,
            cap_slot: spec.slot as u16,
        })?;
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
                self.emit_expr(init, scope)?;
                if name == "_" {
                    self.emit(Opcode::Pop)?;
                } else {
                    let slot = scope.bind_local(name.clone(), *mutable, 1, *span)?;
                    self.store_var(slot, scope.is_sentinelproc)?;
                }
            }
            Stmt::LetTuple {
                bindings,
                init,
                span,
            } => match init {
                Expr::InvokeMacro(inv) => {
                    // Pushes [..., ret_val, status] (status on TOS).
                    self.emit_invoke_push_pair(inv, scope)?;
                    // Pop status first (binding[1]), then ret_val (binding[0]).
                    let (ref n1, m1) = bindings[1];
                    if n1 == "_" {
                        self.emit(Opcode::Pop)?;
                    } else {
                        let s1 = scope.bind_local(n1.clone(), m1, 2, *span)?;
                        self.store_var(s1, scope.is_sentinelproc)?;
                    }
                    let (ref n0, m0) = bindings[0];
                    if n0 == "_" {
                        self.emit(Opcode::Pop)?;
                    } else {
                        let s0 = scope.bind_local(n0.clone(), m0, 2, *span)?;
                        self.store_var(s0, scope.is_sentinelproc)?;
                    }
                }
                Expr::Call { name, args, .. }
                    if matches!(name.as_str(), "scratch_get" | "scratch_take") =>
                {
                    let map_id = eval_const_expr(&args[0], self.consts)? as u8;
                    let take = name == "scratch_take";
                    self.emit_expr(&args[1], scope)?;
                    self.emit(Opcode::ScratchGet { map_id, take })?;
                    // Pushes [..., val, ok] (ok on TOS).
                    let (ref n1, m1) = bindings[1];
                    if n1 == "_" {
                        self.emit(Opcode::Pop)?;
                    } else {
                        let s1 = scope.bind_local(n1.clone(), m1, 3, *span)?;
                        self.store_var(s1, scope.is_sentinelproc)?;
                    }
                    let (ref n0, m0) = bindings[0];
                    if n0 == "_" {
                        self.emit(Opcode::Pop)?;
                    } else {
                        let s0 = scope.bind_local(n0.clone(), m0, 3, *span)?;
                        self.store_var(s0, scope.is_sentinelproc)?;
                    }
                }
                Expr::AwaitIpcRecv { slot, .. } => {
                    let (_, spec) = resolve_cspace_slot(slot, self.cspace_symbols)?;
                    let ep_slot = spec.slot as u16;
                    let state_id = (scope.resume_points.len() as u32) + 1;
                    let l_poll_recv = self.builder.current_pc();
                    scope.resume_points.push((l_poll_recv, ep_slot));

                    self.emit(Opcode::TryRecvEndpoint(ep_slot))?;
                    let j_park = self.emit(Opcode::JumpIfFalse(0))?;
                    // Ready: stack has [sender_pid, msg_tag, w0, w1, w2, w3] with w3 on TOS.
                    // Pop in reverse order (5 down to 0).
                    let mut slots_to_bind = [None; 6];
                    for (idx, (bname, bmut)) in bindings.iter().enumerate() {
                        if bname != "_" {
                            slots_to_bind[idx] =
                                Some(scope.bind_local(bname.clone(), *bmut, 4, *span)?);
                        }
                    }
                    for slot_opt in slots_to_bind.iter().rev() {
                        if let Some(s) = *slot_opt {
                            self.store_var(s, scope.is_sentinelproc)?;
                        } else {
                            self.emit(Opcode::Pop)?;
                        }
                    }
                    let j_after = self.emit(Opcode::Jump(0))?;
                    let l_park = self.builder.current_pc();
                    self.patch(j_park, Opcode::JumpIfFalse(l_park))?;
                    self.emit(Opcode::ParkAwait {
                        ep_slot,
                        next_state: state_id,
                    })?;
                    let l_after = self.builder.current_pc();
                    self.patch(j_after, Opcode::Jump(l_after))?;
                }
                _ => {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: "unsupported tuple binding RHS".into(),
                    });
                }
            },
            Stmt::Assign { name, value, span } => {
                if scope.event_param.as_deref() == Some(name.as_str())
                    || scope.probe_param.as_deref() == Some(name.as_str())
                {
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
                    self.store_var(slot, scope.is_sentinelproc)?;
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
            Stmt::MatchInvoke {
                invoke,
                ok_var,
                ok_body,
                err_var,
                err_body,
                span,
            } => {
                // Push [ret_val, status]. Duplicate status to test `status == 0`.
                self.emit_invoke_push_pair(invoke, scope)?;
                self.emit(Opcode::Dup)?;
                self.emit(Opcode::PushInt(0))?;
                self.emit(Opcode::Eq)?;
                let j_err = self.emit(Opcode::JumpIfFalse(0))?;

                // Ok arm: pop status (0), bind ret_val -> ok_var.
                self.emit(Opcode::Pop)?;
                scope.push_block();
                if ok_var == "_" {
                    self.emit(Opcode::Pop)?;
                } else {
                    let s = scope.bind_local(ok_var.clone(), false, 2, *span)?;
                    self.store_var(s, scope.is_sentinelproc)?;
                }
                self.emit_stmts(ok_body, scope)?;
                scope.pop_block();
                let j_end = self.emit(Opcode::Jump(0))?;

                // Err arm: bind status -> err_var, then pop unused ret_val.
                let l_err = self.builder.current_pc();
                self.patch(j_err, Opcode::JumpIfFalse(l_err))?;
                scope.push_block();
                if err_var == "_" {
                    self.emit(Opcode::Pop)?;
                } else {
                    let s = scope.bind_local(err_var.clone(), false, 2, *span)?;
                    self.store_var(s, scope.is_sentinelproc)?;
                }
                self.emit(Opcode::Pop)?; // discard ret_val
                self.emit_stmts(err_body, scope)?;
                scope.pop_block();

                let l_end = self.builder.current_pc();
                self.patch(j_end, Opcode::Jump(l_end))?;
            }
            Stmt::MatchScratch {
                map_id,
                key,
                take,
                some_var,
                some_body,
                none_body,
                span,
            } => {
                let mid = eval_const_expr(map_id, self.consts)? as u8;
                self.emit_expr(key, scope)?;
                self.emit(Opcode::ScratchGet {
                    map_id: mid,
                    take: *take,
                })?;
                // Stack: [val, ok]. JumpIfFalse pops `ok`.
                let j_none = self.emit(Opcode::JumpIfFalse(0))?;

                // Some arm: bind val -> some_var.
                scope.push_block();
                if some_var == "_" {
                    self.emit(Opcode::Pop)?;
                } else {
                    let s = scope.bind_local(some_var.clone(), false, 3, *span)?;
                    self.store_var(s, scope.is_sentinelproc)?;
                }
                self.emit_stmts(some_body, scope)?;
                scope.pop_block();
                let j_end = self.emit(Opcode::Jump(0))?;

                // None arm: discard dummy 0 val.
                let l_none = self.builder.current_pc();
                self.patch(j_none, Opcode::JumpIfFalse(l_none))?;
                self.emit(Opcode::Pop)?;
                scope.push_block();
                self.emit_stmts(none_body, scope)?;
                scope.pop_block();

                let l_end = self.builder.current_pc();
                self.patch(j_end, Opcode::Jump(l_end))?;
            }
            Stmt::Return { value, span } => {
                if self.kind == UnitKind::Policy && !scope.is_helper {
                    if value.is_some() {
                        return Err(CompileError::Semantic {
                            span: *span,
                            message: "v0.6.0 `on_event` returns `()` (use `emit_restart`/`emit_teardown` and `return;`)".into(),
                        });
                    }
                    self.emit(Opcode::Halt)?;
                } else {
                    match value {
                        Some(expr) => self.emit_expr(expr, scope)?,
                        None => {
                            self.emit(Opcode::PushInt(0))?;
                        }
                    }
                    if scope.is_helper {
                        self.emit(Opcode::Ret)?;
                    } else {
                        self.emit(Opcode::Halt)?;
                    }
                }
            }
            Stmt::AwaitYield { .. } => {
                let next_state = (scope.resume_points.len() as u32) + 1;
                self.emit(Opcode::YieldCoop(next_state))?;
                let resume_pc = self.builder.current_pc();
                scope.resume_points.push((resume_pc, 0));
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
                message: "void intrinsic call cannot be used as a value expression".into(),
            });
        }
        Ok(())
    }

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
            Expr::PathConst {
                enum_name,
                variant,
                span,
            } => {
                let v = eval_builtin_path_const(enum_name, variant, *span)?;
                self.emit_i64(v)?;
                Ok(true)
            }
            Expr::Var(name, span) => {
                if scope.event_param.as_deref() == Some(name.as_str())
                    || scope.probe_param.as_deref() == Some(name.as_str())
                {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: format!(
                            "event parameter `{name}` must be accessed via field or method"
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
                } else if let Some(&spec) = self.cspace_symbols.get(name) {
                    self.emit_i64(spec.slot as i64)?;
                } else {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: format!("undeclared identifier `{name}`"),
                    });
                }
                Ok(true)
            }
            Expr::FieldAccess { base, field, span } => {
                if scope.event_param.as_deref() == Some(base.as_str()) {
                    let field_id = match field.as_str() {
                        "kind" => POLICY_FIELD_KIND,
                        "pid" => POLICY_FIELD_PID,
                        "epoch" => POLICY_FIELD_EPOCH,
                        "domain_id" => POLICY_FIELD_DOMAIN_ID,
                        "group_id" => POLICY_FIELD_GROUP_ID,
                        "reason_code" => POLICY_FIELD_REASON_CODE,
                        "timestamp_tsc" => POLICY_FIELD_TIMESTAMP_TSC,
                        _ => {
                            return Err(CompileError::Semantic {
                                span: *span,
                                message: format!("unknown PolicyEvent field `{base}.{field}`"),
                            });
                        }
                    };
                    self.emit(Opcode::LoadPolicyField(field_id))?;
                    return Ok(true);
                }
                if scope.probe_param.as_deref() == Some(base.as_str()) {
                    let field_id = match field.as_str() {
                        "timestamp_tsc" => PROBE_FIELD_TSC,
                        "pid" => PROBE_FIELD_PID,
                        "domain" => PROBE_FIELD_DOMAIN,
                        "probe_id" => PROBE_FIELD_PROBE_ID,
                        "provider" => PROBE_FIELD_PROVIDER,
                        "cpu_id" => PROBE_FIELD_CPU_ID,
                        "flags" => PROBE_FIELD_FLAGS,
                        "arg0" => PROBE_FIELD_ARG0,
                        "arg1" => PROBE_FIELD_ARG1,
                        "arg2" => PROBE_FIELD_ARG2,
                        "arg3" => PROBE_FIELD_ARG3,
                        _ => {
                            return Err(CompileError::Semantic {
                                span: *span,
                                message: format!("unknown ProbeEvent field `{base}.{field}`"),
                            });
                        }
                    };
                    self.emit(Opcode::LoadProbeField(field_id))?;
                    return Ok(true);
                }
                Err(CompileError::Semantic {
                    span: *span,
                    message: format!("field access `{base}.{field}` is only valid on event/probe parameter"),
                })
            }
            Expr::MethodCall {
                base,
                method,
                args,
                span,
            } => {
                if scope.event_param.as_deref() != Some(base.as_str()) {
                    return Err(CompileError::Semantic {
                        span: *span,
                        message: format!(
                            "method `{base}.{method}()` is only valid on PolicyEvent parameter"
                        ),
                    });
                }
                match method.as_str() {
                    "group_len" => {
                        self.emit(Opcode::LoadPolicyField(POLICY_FIELD_GROUP_LEN))?;
                        Ok(true)
                    }
                    "group_member" => {
                        self.emit_expr(&args[0], scope)?;
                        self.emit(Opcode::LoadPolicyGroupMember)?;
                        Ok(true)
                    }
                    _ => Err(CompileError::Semantic {
                        span: *span,
                        message: format!("unknown PolicyEvent method `{method}`"),
                    }),
                }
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
                    BinOp::BitAnd => Opcode::BitAnd,
                    BinOp::BitOr => Opcode::BitOr,
                    BinOp::BitXor => Opcode::BitXor,
                    BinOp::Shl => Opcode::Shl,
                    BinOp::Shr => Opcode::Shr,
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
                "trace" => {
                    for a in args {
                        self.emit_expr(a, scope)?;
                    }
                    self.emit(Opcode::NativeTrace)?;
                    Ok(false)
                }
                "emit_restart" => {
                    let mode = eval_const_expr(&args[1], self.consts)? as u8;
                    self.emit_expr(&args[0], scope)?;
                    self.emit_expr(&args[2], scope)?;
                    self.emit(Opcode::EmitPolicyRestart(mode))?;
                    Ok(false)
                }
                "emit_teardown" => {
                    self.emit_expr(&args[0], scope)?;
                    self.emit_expr(&args[1], scope)?;
                    self.emit(Opcode::EmitPolicyTeardown)?;
                    Ok(false)
                }
                "emit_start_program" => {
                    for a in args {
                        self.emit_expr(a, scope)?;
                    }
                    self.emit(Opcode::EmitPolicyStart)?;
                    Ok(false)
                }
                "emit_rebind_endpoint" => {
                    for a in args {
                        self.emit_expr(a, scope)?;
                    }
                    self.emit(Opcode::EmitPolicyRebind(REBIND_SUB_ENDPOINT))?;
                    Ok(false)
                }
                "emit_revoke_slot" => {
                    self.emit_expr(&args[0], scope)?;
                    self.emit_expr(&args[1], scope)?;
                    self.emit(Opcode::EmitPolicyRebind(REBIND_SUB_REVOKE_SLOT))?;
                    Ok(false)
                }
                "probe_tsc" => {
                    self.emit(Opcode::LoadProbeField(PROBE_FIELD_TSC))?;
                    Ok(true)
                }
                "probe_pid" => {
                    self.emit(Opcode::LoadProbeField(PROBE_FIELD_PID))?;
                    Ok(true)
                }
                "probe_domain" => {
                    self.emit(Opcode::LoadProbeField(PROBE_FIELD_DOMAIN))?;
                    Ok(true)
                }
                "probe_id" => {
                    self.emit(Opcode::LoadProbeField(PROBE_FIELD_PROBE_ID))?;
                    Ok(true)
                }
                "probe_provider" => {
                    self.emit(Opcode::LoadProbeField(PROBE_FIELD_PROVIDER))?;
                    Ok(true)
                }
                "probe_cpu" => {
                    self.emit(Opcode::LoadProbeField(PROBE_FIELD_CPU_ID))?;
                    Ok(true)
                }
                "probe_flags" => {
                    self.emit(Opcode::LoadProbeField(PROBE_FIELD_FLAGS))?;
                    Ok(true)
                }
                "probe_arg" => {
                    let idx = eval_const_expr(&args[0], self.consts)? as u8;
                    self.emit(Opcode::LoadProbeField(PROBE_FIELD_ARG0 + idx))?;
                    Ok(true)
                }
                "scratch_set" => {
                    let map_id = eval_const_expr(&args[0], self.consts)? as u8;
                    self.emit_expr(&args[1], scope)?;
                    self.emit_expr(&args[2], scope)?;
                    self.emit(Opcode::ScratchSet(map_id))?;
                    Ok(true)
                }
                "scratch_delete" => {
                    let map_id = eval_const_expr(&args[0], self.consts)? as u8;
                    self.emit_expr(&args[1], scope)?;
                    self.emit(Opcode::ScratchDelete(map_id))?;
                    Ok(false)
                }
                "agg_count" | "emit_count" => {
                    let agg_id = eval_const_expr(&args[0], self.consts)? as u16;
                    self.emit_expr(&args[1], scope)?;
                    self.emit_expr(&args[2], scope)?;
                    self.emit_expr(&args[3], scope)?;
                    self.emit(Opcode::EmitProbeCount(agg_id))?;
                    Ok(false)
                }
                "agg_quantize" | "emit_quantize" => {
                    let agg_id = eval_const_expr(&args[0], self.consts)? as u16;
                    self.emit_expr(&args[1], scope)?;
                    self.emit_expr(&args[2], scope)?;
                    self.emit_expr(&args[3], scope)?;
                    self.emit(Opcode::EmitProbeQuantize(agg_id))?;
                    Ok(false)
                }
                "agg_lquantize" | "emit_lquantize" => {
                    let agg_id = eval_const_expr(&args[0], self.consts)? as u16;
                    let base = eval_const_expr(&args[4], self.consts)?;
                    let step = eval_const_expr(&args[5], self.consts)? as u32;
                    let steps = eval_const_expr(&args[6], self.consts)? as u8;
                    self.emit_expr(&args[1], scope)?;
                    self.emit_expr(&args[2], scope)?;
                    self.emit_expr(&args[3], scope)?;
                    self.emit_i64(base)?;
                    self.emit(Opcode::EmitProbeLQuantize {
                        steps,
                        agg_id,
                        step,
                    })?;
                    Ok(false)
                }
                "agg_scalar" | "emit_scalar" => {
                    let agg_id = eval_const_expr(&args[0], self.consts)? as u16;
                    self.emit_expr(&args[1], scope)?;
                    self.emit_expr(&args[2], scope)?;
                    self.emit_expr(&args[3], scope)?;
                    self.emit(Opcode::EmitProbeScalar {
                        scalar_op: SCALAR_OP_STATS,
                        agg_id,
                    })?;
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
                    let pc = self.emit(Opcode::Call { target: 0, argc })?;
                    self.call_patches.push(CallPatch {
                        pc,
                        target_name: name.clone(),
                        argc,
                        span: *span,
                    });
                    Ok(true)
                }
            },
            Expr::InvokeMacro(inv) => Err(CompileError::UnhandledInvokeStatus { span: inv.span }),
            Expr::AwaitIpcRecv { span, .. } => Err(CompileError::Semantic {
                span: *span,
                message: "`await ipc_recv(SLOT)` must be destructured with `let (sender_pid, msg_tag, w0, w1, w2, w3) = await ipc_recv(SLOT);`".into(),
            }),
        }
    }
}
