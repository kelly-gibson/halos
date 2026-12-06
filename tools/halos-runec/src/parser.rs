//! Recursive-descent parser for the HALOS v0.5.0 `.rn` language subset.

use crate::ast::{BinOp, ConstDecl, DecisionExpr, Expr, FnDecl, Module, StateDecl, Stmt, UnOp};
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
        let mut functions = Vec::new();

        while !matches!(self.peek_kind(), TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::Const => consts.push(self.parse_const_decl()?),
                TokenKind::State => states.push(self.parse_state_decl()?),
                TokenKind::Hash | TokenKind::Async | TokenKind::Fn => {
                    functions.push(self.parse_fn_decl()?)
                }
                _ => {
                    let tok = self.peek();
                    return Err(ParseError {
                        span: tok.span,
                        message: format!(
                            "unexpected token `{:?}` at top level (expected `const`, `state`, `fn`, or `#[sentinelproc]`)",
                            tok.kind
                        ),
                    });
                }
            }
        }

        Ok(Module {
            consts,
            states,
            functions,
        })
    }

    fn parse_const_decl(&mut self) -> Result<ConstDecl, ParseError> {
        let span = self.expect(&TokenKind::Const)?;
        let (name, _) = self.expect_ident()?;
        if matches!(self.peek_kind(), TokenKind::Colon) {
            self.advance();
            let _ = self.expect_ident()?; // e.g. `i64`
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

    fn parse_fn_decl(&mut self) -> Result<FnDecl, ParseError> {
        let start_span = self.peek().span;
        let mut is_sentinelproc = false;

        while matches!(self.peek_kind(), TokenKind::Hash) {
            self.advance();
            self.expect(&TokenKind::LBracket)?;
            let (attr, attr_span) = self.expect_ident()?;
            self.expect(&TokenKind::RBracket)?;
            if attr == "sentinelproc" {
                is_sentinelproc = true;
            } else {
                return Err(ParseError {
                    span: attr_span,
                    message: format!("unsupported attribute `#[{attr}]`"),
                });
            }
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
            // Optional parameter type annotation `: i64`.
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

        // Optional return type annotation `-> i64` / `-> Decision`.
        if matches!(self.peek_kind(), TokenKind::Arrow) {
            self.advance();
            let _ = self.expect_ident()?;
        }

        let body = self.parse_block()?;
        Ok(FnDecl {
            is_sentinelproc,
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
            TokenKind::Return => self.parse_return_stmt(),
            TokenKind::Await => self.parse_await_stmt(),
            TokenKind::Ident(_) => {
                // Check for `x = expr;`, `x += expr;`, `x -= expr;`.
                match self.peek_nth_kind(1) {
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
                }
            }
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
                message: format!("only `await yield_state();` is supported, found `{callee}`"),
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
        let mut lhs = self.parse_additive()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::LtEq => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::GtEq => BinOp::Ge,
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
            TokenKind::Ident(name) => {
                self.advance();
                // `Decision::Variant(...)`
                if name == "Decision" && matches!(self.peek_kind(), TokenKind::ColonColon) {
                    self.advance();
                    return self.parse_decision_expr(tok.span);
                }
                // `invoke!(slot, selector, arg0, ...)`
                if name == "invoke" && matches!(self.peek_kind(), TokenKind::Bang) {
                    self.advance();
                    return self.parse_invoke_macro(tok.span);
                }
                // `ev.field`
                if matches!(self.peek_kind(), TokenKind::Dot) {
                    self.advance();
                    let (field, _) = self.expect_ident()?;
                    return Ok(Expr::FieldAccess {
                        base: name,
                        field,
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

    fn parse_decision_expr(&mut self, span: Span) -> Result<Expr, ParseError> {
        let (variant, vspan) = self.expect_ident()?;
        let decision = match variant.as_str() {
            "Ignore" => {
                if matches!(self.peek_kind(), TokenKind::LParen) {
                    self.advance();
                    self.expect(&TokenKind::RParen)?;
                }
                DecisionExpr::Ignore
            }
            "Restart" => {
                let mut args = self.parse_arg_list()?;
                if args.len() != 2 {
                    return Err(ParseError {
                        span: vspan,
                        message: "Decision::Restart expects 2 arguments (pid, reason)".into(),
                    });
                }
                let reason = Box::new(args.pop().unwrap());
                let pid = Box::new(args.pop().unwrap());
                DecisionExpr::Restart { pid, reason }
            }
            "RestartGroup" => {
                let mut args = self.parse_arg_list()?;
                if args.len() != 2 {
                    return Err(ParseError {
                        span: vspan,
                        message: "Decision::RestartGroup expects 2 arguments (group_id, reason)"
                            .into(),
                    });
                }
                let reason = Box::new(args.pop().unwrap());
                let group_id = Box::new(args.pop().unwrap());
                DecisionExpr::RestartGroup { group_id, reason }
            }
            "Teardown" => {
                let mut args = self.parse_arg_list()?;
                if args.len() != 2 {
                    return Err(ParseError {
                        span: vspan,
                        message: "Decision::Teardown expects 2 arguments (pid, reason)".into(),
                    });
                }
                let reason = Box::new(args.pop().unwrap());
                let pid = Box::new(args.pop().unwrap());
                DecisionExpr::Teardown { pid, reason }
            }
            "Escalate" => {
                let mut args = self.parse_arg_list()?;
                if args.len() != 2 {
                    return Err(ParseError {
                        span: vspan,
                        message: "Decision::Escalate expects 2 arguments (group_id, reason)".into(),
                    });
                }
                let reason = Box::new(args.pop().unwrap());
                let group_id = Box::new(args.pop().unwrap());
                DecisionExpr::Escalate { group_id, reason }
            }
            _ => {
                return Err(ParseError {
                    span: vspan,
                    message: format!("unknown Decision variant `Decision::{variant}`"),
                });
            }
        };
        Ok(Expr::Decision { decision, span })
    }

    fn parse_invoke_macro(&mut self, span: Span) -> Result<Expr, ParseError> {
        let mut raw_args = self.parse_arg_list()?;
        if raw_args.len() < 2 {
            return Err(ParseError {
                span,
                message: "invoke! requires at least (slot, selector)".into(),
            });
        }
        let slot = Box::new(raw_args.remove(0));
        let selector = Box::new(raw_args.remove(0));
        Ok(Expr::InvokeMacro {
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
