//! Abstract syntax tree for the HALOS v0.5.0 `.rn` language subset.

use crate::lexer::Span;

/// Top-level compiled `.rn` module.
#[derive(Clone, Debug)]
pub struct Module {
    pub consts: Vec<ConstDecl>,
    pub states: Vec<StateDecl>,
    pub functions: Vec<FnDecl>,
}

/// Top-level `const NAME: i64 = expr;` declaration.
#[derive(Clone, Debug)]
pub struct ConstDecl {
    pub name: String,
    pub value: Expr,
    pub span: Span,
}

/// Top-level `state name: i64 = expr;` persistent policy global declaration.
#[derive(Clone, Debug)]
pub struct StateDecl {
    pub name: String,
    pub init: Expr,
    pub span: Span,
}

/// Function declaration (`fn on_event(ev)`, `#[sentinelproc] async fn run()`,
/// `fn main()`, or module-local helper).
#[derive(Clone, Debug)]
pub struct FnDecl {
    pub is_sentinelproc: bool,
    pub is_async: bool,
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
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
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

/// Policy `Decision::*` constructor expression.
#[derive(Clone, Debug)]
pub enum DecisionExpr {
    Ignore,
    Restart { pid: Box<Expr>, reason: Box<Expr> },
    RestartGroup { group_id: Box<Expr>, reason: Box<Expr> },
    Teardown { pid: Box<Expr>, reason: Box<Expr> },
    Escalate { group_id: Box<Expr>, reason: Box<Expr> },
}

/// Expression node.
#[derive(Clone, Debug)]
pub enum Expr {
    Int(i64, Span),
    Bool(bool, Span),
    Var(String, Span),
    FieldAccess {
        base: String,
        field: String,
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
    /// `invoke!(slot, selector, arg0, ...)` macro invocation with compile-time
    /// CSpace slot bounds verification.
    InvokeMacro {
        slot: Box<Expr>,
        selector: Box<Expr>,
        args: Vec<Expr>,
        span: Span,
    },
    Decision {
        decision: DecisionExpr,
        span: Span,
    },
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Self::Int(_, s)
            | Self::Bool(_, s)
            | Self::Var(_, s)
            | Self::FieldAccess { span: s, .. }
            | Self::Unary { span: s, .. }
            | Self::Binary { span: s, .. }
            | Self::Call { span: s, .. }
            | Self::InvokeMacro { span: s, .. }
            | Self::Decision { span: s, .. } => *s,
        }
    }
}
