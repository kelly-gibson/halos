//! Recursive-descent parser for the HALOS v0.6.0 `.rn` language surface.

use crate::ast::{
    BinOp, CSpaceSlotDecl, ConstDecl, Expr, FnDecl, InvokeExpr, Module, StateDecl, Stmt, UnOp,
};
use crate::lexer::{Span, Token, TokenKind};

/// Parse error with source coordinates.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct ParseError {
    pub span: Span,
    pub message: String,
}

/// Maximum recursive AST nesting depth permitted by the parser.
pub const MAX_AST_DEPTH: usize = 64;

/// Parse a token slice produced by [`crate::lexer::tokenize`] into a [`Module`].
pub fn parse_module(tokens: &[Token]) -> Result<Module, ParseError> {
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    parser.parse_module()
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn enter_depth(&mut self, span: Span) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_AST_DEPTH {
            return Err(ParseError {
                span,
                message: format!("maximum AST nesting depth ({MAX_AST_DEPTH}) exceeded"),
            });
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth -= 1;
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn peek_nth_kind(&self, offset: usize) -> &TokenKind {
        let idx = (self.pos + offset).min(self.tokens.len() - 1);
        &self.tokens[idx].kind
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &TokenKind) -> Result<Span, ParseError> {
        let tok = self.peek().clone();
        if &tok.kind == expected {
            self.advance();
            Ok(tok.span)
        } else {
            Err(ParseError {
                span: tok.span,
                message: format!("expected `{expected:?}`, found `{:?}`", tok.kind),
            })
        }
    }

    fn expect_ident(&mut self) -> Result<(String, Span), ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(name) => {
                self.advance();
                Ok((name, tok.span))
            }
            _ => Err(ParseError {
                span: tok.span,
                message: format!("expected identifier, found `{:?}`", tok.kind),
            }),
        }
    }

    fn parse_module(&mut self) -> Result<Module, ParseError> {
        let mut consts = Vec::new();
        let mut states = Vec::new();
        let mut cspace = Vec::new();
        let mut functions = Vec::new();

        while !matches!(self.peek_kind(), TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::Const => consts.push(self.parse_const_decl()?),
                TokenKind::State => states.push(self.parse_state_decl()?),
                TokenKind::Cspace => self.parse_cspace_block(&mut cspace)?,
                TokenKind::Hash | TokenKind::Pub | TokenKind::Async | TokenKind::Fn => {
                    functions.push(self.parse_fn_decl()?)
                }
                _ => {
                    let tok = self.peek();
                    return Err(ParseError {
                        span: tok.span,
                        message: format!(
                            "unexpected token `{:?}` at top level (expected `const`, `state`, `cspace`, `fn`, `#[sentinelproc]`, or `#[trace_probe]`)",
                            tok.kind
                        ),
                    });
                }
            }
        }

        Ok(Module {
            consts,
            states,
            cspace,
            functions,
        })
    }

    fn parse_const_decl(&mut self) -> Result<ConstDecl, ParseError> {
        let span = self.expect(&TokenKind::Const)?;
        let (name, _) = self.expect_ident()?;
        if matches!(self.peek_kind(), TokenKind::Colon) {
            self.advance();
            let _ = self.expect_ident()?;
        }
        self.expect(&TokenKind::Eq)?;
        let value = self.parse_expr()?;
        self.expect(&TokenKind::Semi)?;
        Ok(ConstDecl { name, value, span })
    }

    fn parse_state_decl(&mut self) -> Result<StateDecl, ParseError> {
        let span = self.expect(&TokenKind::State)?;
        let (name, _) = self.expect_ident()?;
        if matches!(self.peek_kind(), TokenKind::Colon) {
            self.advance();
            let _ = self.expect_ident()?;
        }
        self.expect(&TokenKind::Eq)?;
        let init = self.parse_expr()?;
        self.expect(&TokenKind::Semi)?;
        Ok(StateDecl { name, init, span })
    }

    fn parse_cspace_block(&mut self, out: &mut Vec<CSpaceSlotDecl>) -> Result<(), ParseError> {
        self.expect(&TokenKind::Cspace)?;
        self.expect(&TokenKind::LBrace)?;
        while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
            let span = self.expect(&TokenKind::Slot)?;
            let (name, _) = self.expect_ident()?;
            self.expect(&TokenKind::Colon)?;
            let (kind_name, _) = self.expect_ident()?;
            self.expect(&TokenKind::Eq)?;
            let slot_expr = self.parse_expr()?;
            self.expect(&TokenKind::Semi)?;
            out.push(CSpaceSlotDecl {
                name,
                kind_name,
                slot_expr,
                span,
            });
        }
        self.expect(&TokenKind::RBrace)?;
        Ok(())
    }

    fn parse_fn_decl(&mut self) -> Result<FnDecl, ParseError> {
        let start_span = self.peek().span;
        let mut is_sentinelproc = false;
        let mut is_trace_probe = false;

        while matches!(self.peek_kind(), TokenKind::Hash) {
            self.advance();
            self.expect(&TokenKind::LBracket)?;
            let (attr, attr_span) = self.expect_ident()?;
            self.expect(&TokenKind::RBracket)?;
            match attr.as_str() {
                "sentinelproc" => is_sentinelproc = true,
                "trace_probe" => is_trace_probe = true,
                _ => {
                    return Err(ParseError {
                        span: attr_span,
                        message: format!("unsupported attribute `#[{attr}]`"),
                    });
                }
            }
        }

        if matches!(self.peek_kind(), TokenKind::Pub) {
            self.advance();
        }

        let is_async = if matches!(self.peek_kind(), TokenKind::Async) {
            self.advance();
            true
        } else {
            false
        };

        self.expect(&TokenKind::Fn)?;
        let (name, _) = self.expect_ident()?;
        self.expect(&TokenKind::LParen)?;
        let mut params = Vec::new();
        while !matches!(self.peek_kind(), TokenKind::RParen) {
            let (p, _) = self.expect_ident()?;
            if matches!(self.peek_kind(), TokenKind::Colon) {
                self.advance();
                let _ = self.expect_ident()?;
            }
            params.push(p);
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RParen)?;

        // Optional return type annotation (`-> i32`, `-> i64`, `-> ProbeOutcome`, `-> ()`).
        if matches!(self.peek_kind(), TokenKind::Arrow) {
            self.advance();
            if matches!(self.peek_kind(), TokenKind::LParen) {
                self.advance();
                self.expect(&TokenKind::RParen)?;
            } else {
                let _ = self.expect_ident()?;
            }
        }

        let body = self.parse_block()?;
        Ok(FnDecl {
            is_sentinelproc,
            is_trace_probe,
            is_async,
            name,
            params,
            body,
            span: start_span,
        })
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, ParseError> {
        self.expect(&TokenKind::LBrace)?;
        let mut stmts = Vec::new();
        while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
            stmts.push(self.parse_stmt()?);
        }
        self.expect(&TokenKind::RBrace)?;
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, ParseError> {
        let span = self.peek().span;
        self.enter_depth(span)?;
        let res = self.parse_stmt_inner();
        self.leave_depth();
        res
    }

    fn parse_stmt_inner(&mut self) -> Result<Stmt, ParseError> {
        match self.peek_kind() {
            TokenKind::Let => self.parse_let_stmt(),
            TokenKind::If => self.parse_if_stmt(),
            TokenKind::While => self.parse_while_stmt(),
            TokenKind::Match => self.parse_match_stmt(),
            TokenKind::Return => self.parse_return_stmt(),
            TokenKind::Await => self.parse_await_stmt(),
            TokenKind::Ident(_) => match self.peek_nth_kind(1) {
                TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq => {
                    let (name, span) = self.expect_ident()?;
                    let op_tok = self.advance().kind;
                    let rhs = self.parse_expr()?;
                    self.expect(&TokenKind::Semi)?;
                    let value = match op_tok {
                        TokenKind::Eq => rhs,
                        TokenKind::PlusEq => Expr::Binary {
                            op: BinOp::Add,
                            lhs: Box::new(Expr::Var(name.clone(), span)),
                            rhs: Box::new(rhs),
                            span,
                        },
                        TokenKind::MinusEq => Expr::Binary {
                            op: BinOp::Sub,
                            lhs: Box::new(Expr::Var(name.clone(), span)),
                            rhs: Box::new(rhs),
                            span,
                        },
                        _ => unreachable!(),
                    };
                    Ok(Stmt::Assign { name, value, span })
                }
                _ => {
                    let expr = self.parse_expr()?;
                    let span = expr.span();
                    self.expect(&TokenKind::Semi)?;
                    Ok(Stmt::Expr { expr, span })
                }
            },
            _ => {
                let expr = self.parse_expr()?;
                let span = expr.span();
                self.expect(&TokenKind::Semi)?;
                Ok(Stmt::Expr { expr, span })
            }
        }
    }

    fn parse_let_stmt(&mut self) -> Result<Stmt, ParseError> {
        let span = self.expect(&TokenKind::Let)?;
        if matches!(self.peek_kind(), TokenKind::LParen) {
            self.advance();
            let mut bindings = Vec::new();
            while !matches!(self.peek_kind(), TokenKind::RParen) {
                let mutable = if matches!(self.peek_kind(), TokenKind::Mut) {
                    self.advance();
                    true
                } else {
                    false
                };
                let (name, _) = self.expect_ident()?;
                bindings.push((name, mutable));
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect(&TokenKind::RParen)?;
            self.expect(&TokenKind::Eq)?;
            let init = self.parse_expr()?;
            self.expect(&TokenKind::Semi)?;
            return Ok(Stmt::LetTuple {
                bindings,
                init,
                span,
            });
        }

        let mutable = if matches!(self.peek_kind(), TokenKind::Mut) {
            self.advance();
            true
        } else {
            false
        };
        let (name, _) = self.expect_ident()?;
        if matches!(self.peek_kind(), TokenKind::Colon) {
            self.advance();
            let _ = self.expect_ident()?;
        }
        self.expect(&TokenKind::Eq)?;
        let init = self.parse_expr()?;
        self.expect(&TokenKind::Semi)?;
        Ok(Stmt::Let {
            name,
            mutable,
            init,
            span,
        })
    }

    fn parse_if_stmt(&mut self) -> Result<Stmt, ParseError> {
        let span = self.expect(&TokenKind::If)?;
        let cond = self.parse_expr()?;
        let then_body = self.parse_block()?;
        let else_body = if matches!(self.peek_kind(), TokenKind::Else) {
            self.advance();
            if matches!(self.peek_kind(), TokenKind::If) {
                vec![self.parse_if_stmt()?]
            } else {
                self.parse_block()?
            }
        } else {
            Vec::new()
        };
        Ok(Stmt::If {
            cond,
            then_body,
            else_body,
            span,
        })
    }

    fn parse_while_stmt(&mut self) -> Result<Stmt, ParseError> {
        let span = self.expect(&TokenKind::While)?;
        let cond = self.parse_expr()?;
        let body = self.parse_block()?;
        Ok(Stmt::While { cond, body, span })
    }

    fn parse_match_stmt(&mut self) -> Result<Stmt, ParseError> {
        let span = self.expect(&TokenKind::Match)?;
        let scrutinee = self.parse_expr()?;
        self.expect(&TokenKind::LBrace)?;

        match scrutinee {
            Expr::InvokeMacro(invoke) => {
                let mut ok_arm: Option<(String, Vec<Stmt>)> = None;
                let mut err_arm: Option<(String, Vec<Stmt>)> = None;

                while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
                    let (pat, pspan) = self.expect_ident()?;
                    self.expect(&TokenKind::LParen)?;
                    let (var, _) = self.expect_ident()?;
                    self.expect(&TokenKind::RParen)?;
                    self.expect(&TokenKind::FatArrow)?;
                    let body = self.parse_match_arm_body()?;
                    if matches!(self.peek_kind(), TokenKind::Comma) {
                        self.advance();
                    }
                    match pat.as_str() {
                        "Ok" => {
                            if ok_arm.is_some() {
                                return Err(ParseError {
                                    span: pspan,
                                    message: "duplicate `Ok` arm in match invoke!".into(),
                                });
                            }
                            ok_arm = Some((var, body));
                        }
                        "Err" => {
                            if err_arm.is_some() {
                                return Err(ParseError {
                                    span: pspan,
                                    message: "duplicate `Err` arm in match invoke!".into(),
                                });
                            }
                            err_arm = Some((var, body));
                        }
                        _ => {
                            return Err(ParseError {
                                span: pspan,
                                message: format!(
                                    "match invoke! expects `Ok(v)` and `Err(status)` arms, found `{pat}`"
                                ),
                            });
                        }
                    }
                }
                self.expect(&TokenKind::RBrace)?;
                let (Some((ok_var, ok_body)), Some((err_var, err_body))) = (ok_arm, err_arm) else {
                    return Err(ParseError {
                        span,
                        message: "match invoke! requires both `Ok(...)` and `Err(...)` arms".into(),
                    });
                };
                Ok(Stmt::MatchInvoke {
                    invoke,
                    ok_var,
                    ok_body,
                    err_var,
                    err_body,
                    span,
                })
            }
            Expr::Call {
                ref name, ref args, ..
            } if matches!(name.as_str(), "scratch_take_opt" | "scratch_get_opt") => {
                if args.len() != 2 {
                    return Err(ParseError {
                        span,
                        message: format!("`{name}` expects 2 arguments (map_id, key)"),
                    });
                }
                let take = name == "scratch_take_opt";
                let map_id = args[0].clone();
                let key = args[1].clone();
                let mut some_arm: Option<(String, Vec<Stmt>)> = None;
                let mut none_arm: Option<Vec<Stmt>> = None;

                while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
                    let (pat, pspan) = self.expect_ident()?;
                    match pat.as_str() {
                        "Some" => {
                            if some_arm.is_some() {
                                return Err(ParseError {
                                    span: pspan,
                                    message: format!("duplicate `Some` arm in match `{name}`"),
                                });
                            }
                            self.expect(&TokenKind::LParen)?;
                            let (var, _) = self.expect_ident()?;
                            self.expect(&TokenKind::RParen)?;
                            self.expect(&TokenKind::FatArrow)?;
                            let body = self.parse_match_arm_body()?;
                            some_arm = Some((var, body));
                        }
                        "None" => {
                            if none_arm.is_some() {
                                return Err(ParseError {
                                    span: pspan,
                                    message: format!("duplicate `None` arm in match `{name}`"),
                                });
                            }
                            self.expect(&TokenKind::FatArrow)?;
                            let body = self.parse_match_arm_body()?;
                            none_arm = Some(body);
                        }
                        _ => {
                            return Err(ParseError {
                                span: pspan,
                                message: format!(
                                    "match `{name}` expects `Some(v)` and `None` arms, found `{pat}`"
                                ),
                            });
                        }
                    }
                    if matches!(self.peek_kind(), TokenKind::Comma) {
                        self.advance();
                    }
                }
                self.expect(&TokenKind::RBrace)?;
                let (Some((some_var, some_body)), Some(none_body)) = (some_arm, none_arm) else {
                    return Err(ParseError {
                        span,
                        message: "match scratch_*_opt requires both `Some(...)` and `None` arms"
                            .into(),
                    });
                };
                Ok(Stmt::MatchScratch {
                    map_id,
                    key,
                    take,
                    some_var,
                    some_body,
                    none_body,
                    span,
                })
            }
            _ => Err(ParseError {
                span,
                message: "`match` is supported on `invoke!(...)`, `scratch_take_opt(...)`, and `scratch_get_opt(...)`".into(),
            }),
        }
    }

    fn parse_match_arm_body(&mut self) -> Result<Vec<Stmt>, ParseError> {
        if matches!(self.peek_kind(), TokenKind::LBrace) {
            self.parse_block()
        } else {
            let expr = self.parse_expr()?;
            let span = expr.span();
            Ok(vec![Stmt::Expr { expr, span }])
        }
    }

    fn parse_return_stmt(&mut self) -> Result<Stmt, ParseError> {
        let span = self.expect(&TokenKind::Return)?;
        let value = if matches!(self.peek_kind(), TokenKind::Semi) {
            None
        } else {
            Some(self.parse_expr()?)
        };
        self.expect(&TokenKind::Semi)?;
        Ok(Stmt::Return { value, span })
    }

    fn parse_await_stmt(&mut self) -> Result<Stmt, ParseError> {
        let span = self.expect(&TokenKind::Await)?;
        let (callee, cspan) = self.expect_ident()?;
        if callee != "yield_state" {
            return Err(ParseError {
                span: cspan,
                message: "statement `await` only supports `await yield_state();` (use `let (pid, tag, w0, w1, w2, w3) = await ipc_recv(SLOT);` for IPC)".to_string(),
            });
        }
        self.expect(&TokenKind::LParen)?;
        self.expect(&TokenKind::RParen)?;
        self.expect(&TokenKind::Semi)?;
        Ok(Stmt::AwaitYield { span })
    }

    // ── Expression precedence hierarchy ──

    fn parse_expr(&mut self) -> Result<Expr, ParseError> {
        let span = self.peek().span;
        self.enter_depth(span)?;
        let res = self.parse_or();
        self.leave_depth();
        res
    }

    fn parse_or(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek_kind(), TokenKind::OrOr) {
            let span = self.advance().span;
            let rhs = self.parse_and()?;
            lhs = Expr::Binary {
                op: BinOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_equality()?;
        while matches!(self.peek_kind(), TokenKind::AndAnd) {
            let span = self.advance().span;
            let rhs = self.parse_equality()?;
            lhs = Expr::Binary {
                op: BinOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_equality(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_comparison()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::EqEq => BinOp::Eq,
                TokenKind::BangEq => BinOp::Ne,
                _ => break,
            };
            let span = self.advance().span;
            let rhs = self.parse_comparison()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_comparison(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_bitor()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::LtEq => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::GtEq => BinOp::Ge,
                _ => break,
            };
            let span = self.advance().span;
            let rhs = self.parse_bitor()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_bitor(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_bitxor()?;
        while matches!(self.peek_kind(), TokenKind::Pipe) {
            let span = self.advance().span;
            let rhs = self.parse_bitxor()?;
            lhs = Expr::Binary {
                op: BinOp::BitOr,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_bitand()?;
        while matches!(self.peek_kind(), TokenKind::Caret) {
            let span = self.advance().span;
            let rhs = self.parse_bitand()?;
            lhs = Expr::Binary {
                op: BinOp::BitXor,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_shift()?;
        while matches!(self.peek_kind(), TokenKind::Amp) {
            let span = self.advance().span;
            let rhs = self.parse_shift()?;
            lhs = Expr::Binary {
                op: BinOp::BitAnd,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_additive()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Shl => BinOp::Shl,
                TokenKind::Shr => BinOp::Shr,
                _ => break,
            };
            let span = self.advance().span;
            let rhs = self.parse_additive()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_additive(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_multiplicative()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            let span = self.advance().span;
            let rhs = self.parse_multiplicative()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::Percent => BinOp::Mod,
                _ => break,
            };
            let span = self.advance().span;
            let rhs = self.parse_unary()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, ParseError> {
        let span = self.peek().span;
        self.enter_depth(span)?;
        let res = self.parse_unary_inner();
        self.leave_depth();
        res
    }

    fn parse_unary_inner(&mut self) -> Result<Expr, ParseError> {
        match self.peek_kind() {
            TokenKind::Minus => {
                let span = self.advance().span;
                if let TokenKind::Int {
                    value,
                    is_hex: false,
                } = *self.peek_kind()
                    && value == (i64::MAX as u64) + 1
                {
                    self.advance();
                    return Ok(Expr::Int(i64::MIN, span));
                }
                let expr = self.parse_unary()?;
                Ok(Expr::Unary {
                    op: UnOp::Neg,
                    expr: Box::new(expr),
                    span,
                })
            }
            TokenKind::Bang => {
                let span = self.advance().span;
                let expr = self.parse_unary()?;
                Ok(Expr::Unary {
                    op: UnOp::Not,
                    expr: Box::new(expr),
                    span,
                })
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, ParseError> {
        let span = self.peek().span;
        self.enter_depth(span)?;
        let res = self.parse_primary_inner();
        self.leave_depth();
        res
    }

    fn parse_primary_inner(&mut self) -> Result<Expr, ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int { value, is_hex } => {
                self.advance();
                if is_hex || value <= i64::MAX as u64 {
                    Ok(Expr::Int(value as i64, tok.span))
                } else {
                    Err(ParseError {
                        span: tok.span,
                        message: format!("decimal integer literal `{value}` overflows i64"),
                    })
                }
            }
            TokenKind::True => {
                self.advance();
                Ok(Expr::Bool(true, tok.span))
            }
            TokenKind::False => {
                self.advance();
                Ok(Expr::Bool(false, tok.span))
            }
            TokenKind::LParen => {
                self.advance();
                let expr = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                Ok(expr)
            }
            TokenKind::Await => {
                self.advance();
                let (callee, cspan) = self.expect_ident()?;
                if callee != "ipc_recv" {
                    return Err(ParseError {
                        span: cspan,
                        message: format!(
                            "expression `await` only supports `await ipc_recv(SLOT)`, found `{callee}`"
                        ),
                    });
                }
                let mut args = self.parse_arg_list()?;
                if args.len() != 1 {
                    return Err(ParseError {
                        span: cspan,
                        message: "`await ipc_recv(SLOT)` expects exactly 1 slot argument".into(),
                    });
                }
                Ok(Expr::AwaitIpcRecv {
                    slot: Box::new(args.remove(0)),
                    span: tok.span,
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                // `EnumName::Variant`
                if matches!(self.peek_kind(), TokenKind::ColonColon) {
                    self.advance();
                    let (variant, _) = self.expect_ident()?;
                    return Ok(Expr::PathConst {
                        enum_name: name,
                        variant,
                        span: tok.span,
                    });
                }
                // `invoke!(SLOT, selector, arg0, ...)`
                if name == "invoke" && matches!(self.peek_kind(), TokenKind::Bang) {
                    self.advance();
                    return Ok(Expr::InvokeMacro(self.parse_invoke_macro(tok.span)?));
                }
                // `base.field` or `base.method(args...)`
                if matches!(self.peek_kind(), TokenKind::Dot) {
                    self.advance();
                    let (member, _) = self.expect_ident()?;
                    if matches!(self.peek_kind(), TokenKind::LParen) {
                        let args = self.parse_arg_list()?;
                        return Ok(Expr::MethodCall {
                            base: name,
                            method: member,
                            args,
                            span: tok.span,
                        });
                    }
                    return Ok(Expr::FieldAccess {
                        base: name,
                        field: member,
                        span: tok.span,
                    });
                }
                // `func(args...)`
                if matches!(self.peek_kind(), TokenKind::LParen) {
                    let args = self.parse_arg_list()?;
                    return Ok(Expr::Call {
                        name,
                        args,
                        span: tok.span,
                    });
                }
                Ok(Expr::Var(name, tok.span))
            }
            _ => Err(ParseError {
                span: tok.span,
                message: format!("unexpected token `{:?}` in expression", tok.kind),
            }),
        }
    }

    fn parse_invoke_macro(&mut self, span: Span) -> Result<InvokeExpr, ParseError> {
        let mut raw_args = self.parse_arg_list()?;
        if raw_args.len() < 2 {
            return Err(ParseError {
                span,
                message: "invoke! requires at least (SLOT, selector)".into(),
            });
        }
        let slot = Box::new(raw_args.remove(0));
        let selector = Box::new(raw_args.remove(0));
        Ok(InvokeExpr {
            slot,
            selector,
            args: raw_args,
            span,
        })
    }

    fn parse_arg_list(&mut self) -> Result<Vec<Expr>, ParseError> {
        self.expect(&TokenKind::LParen)?;
        let mut args = Vec::new();
        while !matches!(self.peek_kind(), TokenKind::RParen) {
            args.push(self.parse_expr()?);
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RParen)?;
        Ok(args)
    }
}
