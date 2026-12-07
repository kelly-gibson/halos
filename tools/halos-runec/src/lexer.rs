//! Lexer for the HALOS v0.6.0 `.rn` language surface (`SENTINELPROC-CONTRACT §3`).

/// Source location span for diagnostics.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

/// Token kind produced by [`tokenize`].
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum TokenKind {
    // Keywords
    Pub,
    Const,
    State,
    Cspace,
    Slot,
    Fn,
    Async,
    Await,
    Let,
    Mut,
    If,
    Else,
    While,
    Match,
    Return,
    True,
    False,

    // Identifiers & integer literals
    Ident(String),
    Int { value: u64, is_hex: bool },

    // Punctuation & delimiters
    Hash,       // #
    LParen,     // (
    RParen,     // )
    LBrace,     // {
    RBrace,     // }
    LBracket,   // [
    RBracket,   // ]
    Comma,      // ,
    Semi,       // ;
    Colon,      // :
    ColonColon, // ::
    Dot,        // .
    Arrow,      // ->
    FatArrow,   // =>

    // Operators
    Plus,    // +
    Minus,   // -
    Star,    // *
    Slash,   // /
    Percent, // %
    Bang,    // !
    Amp,     // &
    Pipe,    // |
    Caret,   // ^
    Shl,     // <<
    Shr,     // >>
    Eq,      // =
    PlusEq,  // +=
    MinusEq, // -=
    EqEq,    // ==
    BangEq,  // !=
    Lt,      // <
    LtEq,    // <=
    Gt,      // >
    GtEq,    // >=
    AndAnd,  // &&
    OrOr,    // ||

    Eof,
}

/// Token paired with its source [`Span`].
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// Lexer failure with source coordinates.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct LexError {
    pub span: Span,
    pub message: String,
}

/// Tokenize a `.rn` source string into a flat token stream ending with [`TokenKind::Eof`].
pub fn tokenize(src: &str) -> Result<Vec<Token>, LexError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            i += 1;
            continue;
        }

        // Skip `//` line comments.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            col += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        // Skip `/* ... */` block comments.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start_span = Span { line, col };
            i += 2;
            col += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    col += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            if !closed {
                return Err(LexError {
                    span: start_span,
                    message: "unterminated block comment".into(),
                });
            }
            continue;
        }

        let span = Span { line, col };

        // Two-character operators.
        if i + 1 < bytes.len() {
            let two = [b, bytes[i + 1]];
            let tok = match &two {
                b"::" => Some(TokenKind::ColonColon),
                b"->" => Some(TokenKind::Arrow),
                b"=>" => Some(TokenKind::FatArrow),
                b"+=" => Some(TokenKind::PlusEq),
                b"-=" => Some(TokenKind::MinusEq),
                b"==" => Some(TokenKind::EqEq),
                b"!=" => Some(TokenKind::BangEq),
                b"<=" => Some(TokenKind::LtEq),
                b">=" => Some(TokenKind::GtEq),
                b"&&" => Some(TokenKind::AndAnd),
                b"||" => Some(TokenKind::OrOr),
                b"<<" => Some(TokenKind::Shl),
                b">>" => Some(TokenKind::Shr),
                _ => None,
            };
            if let Some(kind) = tok {
                tokens.push(Token { kind, span });
                i += 2;
                col += 2;
                continue;
            }
        }

        // Single-character tokens.
        let single = match b {
            b'#' => Some(TokenKind::Hash),
            b'(' => Some(TokenKind::LParen),
            b')' => Some(TokenKind::RParen),
            b'{' => Some(TokenKind::LBrace),
            b'}' => Some(TokenKind::RBrace),
            b'[' => Some(TokenKind::LBracket),
            b']' => Some(TokenKind::RBracket),
            b',' => Some(TokenKind::Comma),
            b';' => Some(TokenKind::Semi),
            b':' => Some(TokenKind::Colon),
            b'.' => Some(TokenKind::Dot),
            b'+' => Some(TokenKind::Plus),
            b'-' => Some(TokenKind::Minus),
            b'*' => Some(TokenKind::Star),
            b'/' => Some(TokenKind::Slash),
            b'%' => Some(TokenKind::Percent),
            b'!' => Some(TokenKind::Bang),
            b'&' => Some(TokenKind::Amp),
            b'|' => Some(TokenKind::Pipe),
            b'^' => Some(TokenKind::Caret),
            b'=' => Some(TokenKind::Eq),
            b'<' => Some(TokenKind::Lt),
            b'>' => Some(TokenKind::Gt),
            _ => None,
        };
        if let Some(kind) = single {
            tokens.push(Token { kind, span });
            i += 1;
            col += 1;
            continue;
        }

        // Integer literals (decimal or `0x` hex, optional `_` separators).
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                col += 2;
                let hex_start = i;
                while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
                let raw: String = src[hex_start..i].chars().filter(|&c| c != '_').collect();
                if raw.is_empty() {
                    return Err(LexError {
                        span,
                        message: "empty hexadecimal integer literal".into(),
                    });
                }
                let trimmed = raw.trim_start_matches('0');
                if trimmed.len() > 16 {
                    return Err(LexError {
                        span,
                        message: format!("hexadecimal literal `0x{raw}` exceeds 64 bits"),
                    });
                }
                let value = u64::from_str_radix(&raw, 16).map_err(|_| LexError {
                    span,
                    message: format!("invalid hexadecimal literal `0x{raw}`"),
                })?;
                tokens.push(Token {
                    kind: TokenKind::Int {
                        value,
                        is_hex: true,
                    },
                    span,
                });
            } else {
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
                let raw: String = src[start..i].chars().filter(|&c| c != '_').collect();
                let value = raw.parse::<u64>().map_err(|_| LexError {
                    span,
                    message: format!("invalid decimal literal `{raw}`"),
                })?;
                tokens.push(Token {
                    kind: TokenKind::Int {
                        value,
                        is_hex: false,
                    },
                    span,
                });
            }
            continue;
        }

        // Identifiers and keywords.
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let ident = &src[start..i];
            let kind = match ident {
                "pub" => TokenKind::Pub,
                "const" => TokenKind::Const,
                "state" => TokenKind::State,
                "cspace" => TokenKind::Cspace,
                "slot" => TokenKind::Slot,
                "fn" => TokenKind::Fn,
                "async" => TokenKind::Async,
                "await" => TokenKind::Await,
                "let" => TokenKind::Let,
                "mut" => TokenKind::Mut,
                "if" => TokenKind::If,
                "else" => TokenKind::Else,
                "while" => TokenKind::While,
                "match" => TokenKind::Match,
                "return" => TokenKind::Return,
                "true" => TokenKind::True,
                "false" => TokenKind::False,
                _ => TokenKind::Ident(ident.to_string()),
            };
            tokens.push(Token { kind, span });
            continue;
        }

        return Err(LexError {
            span,
            message: format!("unexpected character `{}`", b as char),
        });
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span { line, col },
    });
    Ok(tokens)
}
