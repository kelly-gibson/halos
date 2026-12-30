//! Abstract syntax tree for the HALOS v0.6.0 `.rn` language surface
//! (`SENTINELPROC-CONTRACT-v0_6_0.md §2–§3`, `HTRACE-SPEC-v0_6_0.md §5.2`).

use crate::lexer::Span;

/// Top-level compiled `.rn` module.
#[derive(Clone, Debug)]
pub struct Module {
    pub consts: Vec<ConstDecl>,
    pub states: Vec<StateDecl>,
    pub cspace: Vec<CSpaceSlotDecl>,
    pub functions: Vec<FnDecl>,
}

/// Top-level `const NAME: i64 = expr;` declaration.
#[derive(Clone, Debug)]
pub struct ConstDecl {
    pub name: String,
    pub value: Expr,
    pub span: Span,
}

/// Top-level `state name: i64 = expr;` persistent global declaration (`init_globals`).
#[derive(Clone, Debug)]
pub struct StateDecl {
    pub name: String,
    pub init: Expr,
    pub span: Span,
}

/// Top-level `cspace { slot NAME: ExpectedCapKind = <const_expr>; }` declaration.
#[derive(Clone, Debug)]
pub struct CSpaceSlotDecl {
    pub name: String,
    pub kind_name: String,
    pub slot_expr: Expr,
    pub span: Span,
}

/// Function declaration (`fn on_event(ev: PolicyEvent)`, `#[sentinelproc] async fn run()`,
/// `fn main()`, `fn on_probe(p: ProbeEvent) -> ProbeOutcome`, or module-local helper).
#[derive(Clone, Debug)]
pub struct FnDecl {
    pub is_sentinelproc: bool,
    pub is_trace_probe: bool,
    pub is_async: bool,
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

/// Parsed `invoke!(SLOT, selector, arg0..)` invocation.
#[derive(Clone, Debug)]
pub struct InvokeExpr {
    pub slot: Box<Expr>,
    pub selector: Box<Expr>,
    pub args: Vec<Expr>,
    pub span: Span,
}

/// Statement node.
#[derive(Clone, Debug)]
pub enum Stmt {
    Let {
        name: String,
        mutable: bool,
        init: Expr,
        span: Span,
    },
    /// Tuple destructuring binding:
    /// - `let (val, status) = invoke!(SLOT, ...);`
    /// - `let (v, ok) = scratch_get(map, key);` / `scratch_take(map, key);`
    /// - `let (sender_pid, msg_tag, w0, w1, w2, w3) = await ipc_recv(SLOT);`
    LetTuple {
        bindings: Vec<(String, bool)>,
        init: Expr,
        span: Span,
    },
    Assign {
        name: String,
        value: Expr,
        span: Span,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        span: Span,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
        span: Span,
    },
    /// `match invoke!(SLOT, ...) { Ok(v) => { ... } Err(st) => { ... } }`
    MatchInvoke {
        invoke: InvokeExpr,
        ok_var: String,
        ok_body: Vec<Stmt>,
        err_var: String,
        err_body: Vec<Stmt>,
        span: Span,
    },
    /// `match scratch_get_opt/scratch_take_opt(map, key) { Some(v) => { ... } None => { ... } }`
    MatchScratch {
        map_id: Expr,
        key: Expr,
        take: bool,
        some_var: String,
        some_body: Vec<Stmt>,
        none_body: Vec<Stmt>,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    /// Cooperative flat-state suspension (`await yield_state();`).
    AwaitYield {
        span: Span,
    },
    Expr {
        expr: Expr,
        span: Span,
    },
}

/// Unary operator.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum UnOp {
    Neg,
    Not,
}

/// Binary operator.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

/// Expression node.
#[derive(Clone, Debug)]
pub enum Expr {
    Int(i64, Span),
    Bool(bool, Span),
    Var(String, Span),
    /// Qualified built-in enum constant (`EventKind::Fault`, `RestartMode::Cold`,
    /// `EpRights::SendRecv`, `SyscallStatus::Ok`, `TraceLevel::Info`, `ProbeOutcome::FilterOut`).
    PathConst {
        enum_name: String,
        variant: String,
        span: Span,
    },
    FieldAccess {
        base: String,
        field: String,
        span: Span,
    },
    MethodCall {
        base: String,
        method: String,
        args: Vec<Expr>,
        span: Span,
    },
    Unary {
        op: UnOp,
        expr: Box<Expr>,
        span: Span,
    },
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
        span: Span,
    },
    Call {
        name: String,
        args: Vec<Expr>,
        span: Span,
    },
    InvokeMacro(InvokeExpr),
    AwaitIpcRecv {
        slot: Box<Expr>,
        span: Span,
    },
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Self::Int(_, s)
            | Self::Bool(_, s)
            | Self::Var(_, s)
            | Self::PathConst { span: s, .. }
            | Self::FieldAccess { span: s, .. }
            | Self::MethodCall { span: s, .. }
            | Self::Unary { span: s, .. }
            | Self::Binary { span: s, .. }
            | Self::Call { span: s, .. }
            | Self::AwaitIpcRecv { span: s, .. } => *s,
            Self::InvokeMacro(inv) => inv.span,
        }
    }
}
