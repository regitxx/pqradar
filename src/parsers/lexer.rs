use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceLang {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Go,
    Java,
    C,
    Cpp,
    Solidity,
    CSharp,
    Swift,
    Kotlin,
}

impl SourceLang {
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Some(Self::Rust),
            "py" | "pyi" => Some(Self::Python),
            "js" | "mjs" | "cjs" | "jsx" => Some(Self::JavaScript),
            "ts" | "mts" | "cts" | "tsx" => Some(Self::TypeScript),
            "go" => Some(Self::Go),
            "java" => Some(Self::Java),
            "c" | "h" => Some(Self::C),
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(Self::Cpp),
            "sol" => Some(Self::Solidity),
            "cs" => Some(Self::CSharp),
            "swift" => Some(Self::Swift),
            "kt" | "kts" => Some(Self::Kotlin),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Go => "go",
            Self::Java => "java",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Solidity => "solidity",
            Self::CSharp => "csharp",
            Self::Swift => "swift",
            Self::Kotlin => "kotlin",
        }
    }

    pub fn uses_hash_comments(self) -> bool {
        matches!(self, Self::Python)
    }

    pub fn supports_nested_block_comments(self) -> bool {
        matches!(self, Self::Rust | Self::Swift | Self::Kotlin)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident,
    StringLit,
    NumberLit,
    Symbol, // operators & punctuation: ( ) { } [ ] . :: , ; : = -> etc.
    Newline,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub text: String,
    pub line: usize,
    pub col: usize,
}

/// Extracted import statement with optional alias mapping (`local_name -> full_module_or_symbol`).
#[derive(Debug, Clone)]
pub struct ImportRecord {
    pub module_path: String,
    pub imported_symbol: Option<String>,
    pub local_alias: Option<String>,
    pub line: usize,
    pub col: usize,
}

/// Extracted function/method/constructor call expression from the token stream.
#[derive(Debug, Clone)]
pub struct CallExpr {
    /// Full dotted or `::`-separated callee path (e.g. `rsa.generate_private_key`, `KeyPairGenerator.getInstance`).
    pub callee: String,
    /// Callee path with import aliases resolved to canonical module/symbol names.
    pub resolved_callee: String,
    /// Raw top-level argument slices (each trimmed string of tokens, excluding comments).
    pub args: Vec<String>,
    /// String literals appearing directly inside the call arguments (unquoted).
    pub string_args: Vec<String>,
    /// Integer literals appearing directly inside the call arguments (useful for key sizes like 2048, 4096, 128).
    pub int_args: Vec<u32>,
    pub line: usize,
    pub col: usize,
    pub in_test_scope: bool,
}

/// Extracted non-comment identifier/path usage (for constants, types, struct fields, e.g. `EVP_PKEY_RSA`, `ecrecover`).
#[derive(Debug, Clone)]
pub struct PathRef {
    pub path: String,
    pub resolved_path: String,
    pub line: usize,
    pub col: usize,
    pub in_test_scope: bool,
}

/// Parsed structural summary of a source file (zero comments, alias-resolved).
#[derive(Debug, Clone)]
pub struct ParsedSource {
    pub lang: SourceLang,
    pub tokens: Vec<Token>,
    pub imports: Vec<ImportRecord>,
    pub alias_map: HashMap<String, String>,
    pub calls: Vec<CallExpr>,
    pub paths: Vec<PathRef>,
}

/// Tokenize source code accurately by language, stripping all comments while preserving exact 1-based line/col spans.
pub fn tokenize(src: &str, lang: SourceLang) -> Vec<Token> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut tokens = Vec::with_capacity(len / 5);

    while i < len {
        let b = bytes[i];

        // Newlines
        if b == b'\n' {
            tokens.push(Token {
                kind: TokenKind::Newline,
                text: "\n".to_string(),
                line,
                col,
            });
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if b == b'\r' {
            i += 1;
            continue;
        }

        // Horizontal whitespace
        if b == b' ' || b == b'\t' {
            i += 1;
            col += 1;
            continue;
        }

        // Python # comments
        if lang.uses_hash_comments() && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        // C-family // line comments
        if !lang.uses_hash_comments() && b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        // C-family /* ... */ block comments
        if !lang.uses_hash_comments() && b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            col += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                    i += 1;
                } else if lang.supports_nested_block_comments()
                    && bytes[i] == b'/'
                    && i + 1 < len
                    && bytes[i + 1] == b'*'
                {
                    depth += 1;
                    i += 2;
                    col += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                    col += 2;
                } else {
                    i += 1;
                    col += 1;
                }
            }
            continue;
        }

        // Rust raw strings r#"..."# or r"..."
        if lang == SourceLang::Rust && b == b'r' {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let start_line = line;
                let start_col = col;
                let content_start = j + 1;
                col += (j - i) + 1;
                i = content_start;
                let mut content = String::new();
                while i < len {
                    if bytes[i] == b'"' {
                        let mut k = i + 1;
                        let mut matched = 0usize;
                        while matched < hashes && k < len && bytes[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            col += 1 + hashes;
                            i = k;
                            break;
                        }
                    }
                    if bytes[i] == b'\n' {
                        content.push('\n');
                        line += 1;
                        col = 1;
                        i += 1;
                    } else {
                        let ch = src[i..].chars().next().unwrap_or(' ');
                        content.push(ch);
                        i += ch.len_utf8();
                        col += 1;
                    }
                }
                tokens.push(Token {
                    kind: TokenKind::StringLit,
                    text: content,
                    line: start_line,
                    col: start_col,
                });
                continue;
            }
        }

        // Python triple-quoted strings """...""" or '''...'''
        if lang == SourceLang::Python
            && (b == b'"' || b == b'\'')
            && i + 2 < len
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let quote = b;
            let start_line = line;
            let start_col = col;
            i += 3;
            col += 3;
            let mut content = String::new();
            while i < len {
                if bytes[i] == quote && i + 2 < len && bytes[i + 1] == quote && bytes[i + 2] == quote {
                    i += 3;
                    col += 3;
                    break;
                }
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    col += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    content.push('\n');
                    line += 1;
                    col = 1;
                    i += 1;
                } else {
                    let ch = src[i..].chars().next().unwrap_or(' ');
                    content.push(ch);
                    i += ch.len_utf8();
                    col += 1;
                }
            }
            tokens.push(Token {
                kind: TokenKind::StringLit,
                text: content,
                line: start_line,
                col: start_col,
            });
            continue;
        }

        // Standard quoted strings: "...", '...', and JS/TS/Go backticks `...`
        let is_single_char_quote = if lang == SourceLang::Rust {
            // In Rust, `'` can be a lifetime (`'a`, `'static`) rather than a string literal!
            // Only treat `'x'` or `'\n'` as a char literal; otherwise emit `'` as Symbol.
            b == b'\'' && is_rust_char_literal(bytes, i)
        } else {
            b == b'\''
        };

        if b == b'"'
            || is_single_char_quote
            || (b == b'`'
                && matches!(
                    lang,
                    SourceLang::JavaScript | SourceLang::TypeScript | SourceLang::Go
                ))
        {
            let quote = b;
            let start_line = line;
            let start_col = col;
            i += 1;
            col += 1;
            let mut content = String::new();
            while i < len {
                let c = bytes[i];
                if c == b'\\' && quote != b'`' && i + 1 < len {
                    let next = bytes[i + 1] as char;
                    content.push(next);
                    i += 2;
                    col += 2;
                    continue;
                }
                if c == quote {
                    i += 1;
                    col += 1;
                    break;
                }
                if c == b'\n' {
                    if quote == b'`' {
                        content.push('\n');
                        line += 1;
                        col = 1;
                        i += 1;
                        continue;
                    } else {
                        break;
                    }
                }
                let ch = src[i..].chars().next().unwrap_or(' ');
                content.push(ch);
                i += ch.len_utf8();
                col += 1;
            }
            tokens.push(Token {
                kind: TokenKind::StringLit,
                text: content,
                line: start_line,
                col: start_col,
            });
            continue;
        }

        // Identifiers
        if is_ident_start(b) {
            let start = i;
            let start_col = col;
            i += 1;
            col += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
                col += 1;
            }
            // Handle Python string prefix like r"...", f"...", b"..."
            if lang == SourceLang::Python
                && i < len
                && (bytes[i] == b'"' || bytes[i] == b'\'')
                && matches!(
                    &src[start..i],
                    "r" | "R" | "f" | "F" | "b" | "B" | "u" | "U" | "rf" | "fr" | "rb" | "br"
                )
            {
                // Skip prefix identifier; next iteration consumes string literal
                continue;
            }
            tokens.push(Token {
                kind: TokenKind::Ident,
                text: src[start..i].to_string(),
                line,
                col: start_col,
            });
            continue;
        }

        // Numbers (including 0x hex and underscores like 2_048)
        if b.is_ascii_digit() {
            let start = i;
            let start_col = col;
            i += 1;
            col += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
                col += 1;
            }
            tokens.push(Token {
                kind: TokenKind::NumberLit,
                text: src[start..i].to_string(),
                line,
                col: start_col,
            });
            continue;
        }

        // Multi-char symbols (::, ->, =>)
        let start_col = col;
        if b == b':' && i + 1 < len && bytes[i + 1] == b':' {
            tokens.push(Token {
                kind: TokenKind::Symbol,
                text: "::".to_string(),
                line,
                col: start_col,
            });
            i += 2;
            col += 2;
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'>' {
            tokens.push(Token {
                kind: TokenKind::Symbol,
                text: "->".to_string(),
                line,
                col: start_col,
            });
            i += 2;
            col += 2;
            continue;
        }

        // Single-char symbol
        let ch = src[i..].chars().next().unwrap_or(' ');
        tokens.push(Token {
            kind: TokenKind::Symbol,
            text: ch.to_string(),
            line,
            col: start_col,
        });
        i += ch.len_utf8();
        col += 1;
    }

    tokens
}

fn is_rust_char_literal(bytes: &[u8], i: usize) -> bool {
    if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
        return true;
    }
    if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
        return true;
    }
    false
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Parse source code into a structured, comment-free AST representation with alias-resolved calls & paths.
pub fn parse_source(src: &str, lang: SourceLang) -> ParsedSource {
    let tokens = tokenize(src, lang);
    let mut imports = Vec::new();
    let mut alias_map = HashMap::new();

    extract_imports(&tokens, lang, &mut imports, &mut alias_map);

    let (calls, paths) = extract_calls_and_paths(&tokens, lang, &alias_map);

    ParsedSource {
        lang,
        tokens,
        imports,
        alias_map,
        calls,
        paths,
    }
}

fn non_nl(tokens: &[Token]) -> Vec<&Token> {
    tokens
        .iter()
        .filter(|t| t.kind != TokenKind::Newline)
        .collect()
}

/// Extract language-specific imports and alias mappings (`local -> canonical`).
fn extract_imports(
    tokens: &[Token],
    lang: SourceLang,
    imports: &mut Vec<ImportRecord>,
    alias_map: &mut HashMap<String, String>,
) {
    match lang {
        SourceLang::Python => extract_python_imports(tokens, imports, alias_map),
        SourceLang::JavaScript | SourceLang::TypeScript => {
            extract_js_ts_imports(tokens, imports, alias_map)
        }
        SourceLang::Go => extract_go_imports(tokens, imports, alias_map),
        SourceLang::Rust => extract_rust_imports(tokens, imports, alias_map),
        SourceLang::Java | SourceLang::Kotlin | SourceLang::CSharp => {
            extract_jvm_cs_imports(tokens, imports, alias_map)
        }
        SourceLang::C | SourceLang::Cpp => extract_c_includes(tokens, imports),
        SourceLang::Solidity | SourceLang::Swift => {
            extract_sol_swift_imports(tokens, imports, alias_map)
        }
    }
}

fn extract_python_imports(
    tokens: &[Token],
    imports: &mut Vec<ImportRecord>,
    alias_map: &mut HashMap<String, String>,
) {
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].kind == TokenKind::Ident && tokens[i].text == "from" {
            let line = tokens[i].line;
            let col = tokens[i].col;
            i += 1;
            let mut module = String::new();
            while i < tokens.len()
                && !(tokens[i].kind == TokenKind::Ident && tokens[i].text == "import")
                && tokens[i].kind != TokenKind::Newline
            {
                module.push_str(&tokens[i].text);
                i += 1;
            }
            if i < tokens.len() && tokens[i].text == "import" {
                i += 1;
                let mut paren_depth = 0usize;
                while i < tokens.len() {
                    if tokens[i].kind == TokenKind::Newline && paren_depth == 0 {
                        break;
                    }
                    if tokens[i].text == "(" {
                        paren_depth += 1;
                        i += 1;
                        continue;
                    }
                    if tokens[i].text == ")" {
                        paren_depth = paren_depth.saturating_sub(1);
                        i += 1;
                        continue;
                    }
                    if tokens[i].kind == TokenKind::Ident {
                        let sym = tokens[i].text.clone();
                        let mut alias = None;
                        if i + 2 < tokens.len()
                            && tokens[i + 1].kind == TokenKind::Ident
                            && tokens[i + 1].text == "as"
                            && tokens[i + 2].kind == TokenKind::Ident
                        {
                            alias = Some(tokens[i + 2].text.clone());
                            i += 2;
                        }
                        let canonical = if module.is_empty() {
                            sym.clone()
                        } else {
                            format!("{module}.{sym}")
                        };
                        let local = alias.clone().unwrap_or_else(|| sym.clone());
                        alias_map.insert(local, canonical);
                        imports.push(ImportRecord {
                            module_path: module.clone(),
                            imported_symbol: Some(sym),
                            local_alias: alias,
                            line,
                            col,
                        });
                    }
                    i += 1;
                }
            }
        } else if tokens[i].kind == TokenKind::Ident && tokens[i].text == "import" {
            let line = tokens[i].line;
            let col = tokens[i].col;
            i += 1;
            while i < tokens.len() && tokens[i].kind != TokenKind::Newline {
                if tokens[i].kind == TokenKind::Ident {
                    let mut module = tokens[i].text.clone();
                    i += 1;
                    while i + 1 < tokens.len()
                        && tokens[i].text == "."
                        && tokens[i + 1].kind == TokenKind::Ident
                    {
                        module.push('.');
                        module.push_str(&tokens[i + 1].text);
                        i += 2;
                    }
                    let mut alias = None;
                    if i + 1 < tokens.len()
                        && tokens[i].kind == TokenKind::Ident
                        && tokens[i].text == "as"
                        && tokens[i + 1].kind == TokenKind::Ident
                    {
                        alias = Some(tokens[i + 1].text.clone());
                        i += 2;
                    }
                    if let Some(ref a) = alias {
                        alias_map.insert(a.clone(), module.clone());
                    }
                    imports.push(ImportRecord {
                        module_path: module,
                        imported_symbol: None,
                        local_alias: alias,
                        line,
                        col,
                    });
                    continue;
                }
                i += 1;
            }
        } else {
            i += 1;
        }
    }
}

fn extract_js_ts_imports(
    tokens: &[Token],
    imports: &mut Vec<ImportRecord>,
    alias_map: &mut HashMap<String, String>,
) {
    let flat = non_nl(tokens);
    let mut i = 0;
    while i < flat.len() {
        // ES import ... from 'mod'
        if flat[i].kind == TokenKind::Ident && flat[i].text == "import" {
            let line = flat[i].line;
            let col = flat[i].col;
            let start = i + 1;
            let mut j = start;
            while j < flat.len() && flat[j].text != ";" && flat[j].text != "from" {
                j += 1;
            }
            if j + 1 < flat.len()
                && flat[j].text == "from"
                && flat[j + 1].kind == TokenKind::StringLit
            {
                let module = flat[j + 1].text.clone();
                // Parse specifiers between start..j
                let mut k = start;
                let mut found_spec = false;
                while k < j {
                    if flat[k].text == "*" && k + 2 < j && flat[k + 1].text == "as" {
                        let local = flat[k + 2].text.clone();
                        alias_map.insert(local.clone(), module.clone());
                        imports.push(ImportRecord {
                            module_path: module.clone(),
                            imported_symbol: Some("*".to_string()),
                            local_alias: Some(local),
                            line,
                            col,
                        });
                        found_spec = true;
                        k += 3;
                        continue;
                    }
                    if flat[k].kind == TokenKind::Ident
                        && !matches!(flat[k].text.as_str(), "type" | "as")
                    {
                        let sym = flat[k].text.clone();
                        let mut alias = None;
                        if k + 2 < j && flat[k + 1].text == "as" && flat[k + 2].kind == TokenKind::Ident {
                            alias = Some(flat[k + 2].text.clone());
                            k += 2;
                        }
                        let local = alias.clone().unwrap_or_else(|| sym.clone());
                        alias_map.insert(local, format!("{module}.{sym}"));
                        imports.push(ImportRecord {
                            module_path: module.clone(),
                            imported_symbol: Some(sym),
                            local_alias: alias,
                            line,
                            col,
                        });
                        found_spec = true;
                    }
                    k += 1;
                }
                if !found_spec {
                    imports.push(ImportRecord {
                        module_path: module,
                        imported_symbol: None,
                        local_alias: None,
                        line,
                        col,
                    });
                }
                i = j + 2;
                continue;
            }
        }
        // CommonJS: const x = require('mod') or const { a, b } = require('mod')
        if flat[i].kind == TokenKind::Ident
            && flat[i].text == "require"
            && i + 3 < flat.len()
            && flat[i + 1].text == "("
            && flat[i + 2].kind == TokenKind::StringLit
            && flat[i + 3].text == ")"
        {
            let module = flat[i + 2].text.clone();
            let line = flat[i].line;
            let col = flat[i].col;
            if i >= 2 && flat[i - 1].text == "=" && flat[i - 2].kind == TokenKind::Ident {
                let local = flat[i - 2].text.clone();
                alias_map.insert(local.clone(), module.clone());
                imports.push(ImportRecord {
                    module_path: module,
                    imported_symbol: None,
                    local_alias: Some(local),
                    line,
                    col,
                });
            } else {
                imports.push(ImportRecord {
                    module_path: module,
                    imported_symbol: None,
                    local_alias: None,
                    line,
                    col,
                });
            }
            i += 4;
            continue;
        }
        i += 1;
    }
}

fn extract_go_imports(
    tokens: &[Token],
    imports: &mut Vec<ImportRecord>,
    alias_map: &mut HashMap<String, String>,
) {
    let flat = non_nl(tokens);
    let mut i = 0;
    while i < flat.len() {
        if flat[i].kind == TokenKind::Ident && flat[i].text == "import" {
            let line = flat[i].line;
            let col = flat[i].col;
            if i + 1 < flat.len() && flat[i + 1].text == "(" {
                i += 2;
                while i < flat.len() && flat[i].text != ")" {
                    if flat[i].kind == TokenKind::Ident
                        && i + 1 < flat.len()
                        && flat[i + 1].kind == TokenKind::StringLit
                    {
                        let alias = flat[i].text.clone();
                        let module = flat[i + 1].text.clone();
                        alias_map.insert(alias.clone(), module.clone());
                        imports.push(ImportRecord {
                            module_path: module,
                            imported_symbol: None,
                            local_alias: Some(alias),
                            line: flat[i].line,
                            col: flat[i].col,
                        });
                        i += 2;
                        continue;
                    } else if flat[i].kind == TokenKind::StringLit {
                        let module = flat[i].text.clone();
                        let pkg = module.rsplit('/').next().unwrap_or(&module).to_string();
                        alias_map.insert(pkg, module.clone());
                        imports.push(ImportRecord {
                            module_path: module,
                            imported_symbol: None,
                            local_alias: None,
                            line: flat[i].line,
                            col: flat[i].col,
                        });
                    }
                    i += 1;
                }
            } else if i + 2 < flat.len()
                && flat[i + 1].kind == TokenKind::Ident
                && flat[i + 2].kind == TokenKind::StringLit
            {
                let alias = flat[i + 1].text.clone();
                let module = flat[i + 2].text.clone();
                alias_map.insert(alias.clone(), module.clone());
                imports.push(ImportRecord {
                    module_path: module,
                    imported_symbol: None,
                    local_alias: Some(alias),
                    line,
                    col,
                });
                i += 3;
                continue;
            } else if i + 1 < flat.len() && flat[i + 1].kind == TokenKind::StringLit {
                let module = flat[i + 1].text.clone();
                let pkg = module.rsplit('/').next().unwrap_or(&module).to_string();
                alias_map.insert(pkg, module.clone());
                imports.push(ImportRecord {
                    module_path: module,
                    imported_symbol: None,
                    local_alias: None,
                    line,
                    col,
                });
                i += 2;
                continue;
            }
        }
        i += 1;
    }
}

fn extract_rust_imports(
    tokens: &[Token],
    imports: &mut Vec<ImportRecord>,
    alias_map: &mut HashMap<String, String>,
) {
    let flat = non_nl(tokens);
    let mut i = 0;
    while i < flat.len() {
        if flat[i].kind == TokenKind::Ident && flat[i].text == "use" {
            let line = flat[i].line;
            let col = flat[i].col;
            i += 1;
            let mut prefix = String::new();
            while i < flat.len() && flat[i].text != ";" && flat[i].text != "{" {
                if flat[i].text == "as" && i + 1 < flat.len() && flat[i + 1].kind == TokenKind::Ident {
                    let alias = flat[i + 1].text.clone();
                    alias_map.insert(alias.clone(), prefix.clone());
                    imports.push(ImportRecord {
                        module_path: prefix.clone(),
                        imported_symbol: prefix.rsplit("::").next().map(|s| s.to_string()),
                        local_alias: Some(alias),
                        line,
                        col,
                    });
                    i += 2;
                    break;
                }
                prefix.push_str(&flat[i].text);
                i += 1;
            }
            if i < flat.len() && flat[i].text == "{" {
                let base = prefix.trim_end_matches("::").to_string();
                i += 1;
                while i < flat.len() && flat[i].text != "}" && flat[i].text != ";" {
                    if flat[i].kind == TokenKind::Ident {
                        let sym = flat[i].text.clone();
                        let mut alias = None;
                        if i + 2 < flat.len()
                            && flat[i + 1].text == "as"
                            && flat[i + 2].kind == TokenKind::Ident
                        {
                            alias = Some(flat[i + 2].text.clone());
                            i += 2;
                        }
                        let full = format!("{base}::{sym}");
                        let local = alias.clone().unwrap_or_else(|| sym.clone());
                        alias_map.insert(local, full.clone());
                        imports.push(ImportRecord {
                            module_path: base.clone(),
                            imported_symbol: Some(sym),
                            local_alias: alias,
                            line,
                            col,
                        });
                    }
                    i += 1;
                }
            } else if !prefix.is_empty() {
                if let Some(last) = prefix.rsplit("::").next() {
                    alias_map.insert(last.to_string(), prefix.clone());
                }
                imports.push(ImportRecord {
                    module_path: prefix,
                    imported_symbol: None,
                    local_alias: None,
                    line,
                    col,
                });
            }
        }
        i += 1;
    }
}

fn extract_jvm_cs_imports(
    tokens: &[Token],
    imports: &mut Vec<ImportRecord>,
    alias_map: &mut HashMap<String, String>,
) {
    let flat = non_nl(tokens);
    let mut i = 0;
    while i < flat.len() {
        if flat[i].kind == TokenKind::Ident && (flat[i].text == "import" || flat[i].text == "using")
        {
            let line = flat[i].line;
            let col = flat[i].col;
            i += 1;
            if i < flat.len() && flat[i].text == "static" {
                i += 1;
            }
            let mut path = String::new();
            while i < flat.len() && flat[i].text != ";" && flat[i].line == line {
                path.push_str(&flat[i].text);
                i += 1;
            }
            if !path.is_empty() {
                if let Some(last) = path.rsplit('.').next() {
                    alias_map.insert(last.to_string(), path.clone());
                }
                imports.push(ImportRecord {
                    module_path: path,
                    imported_symbol: None,
                    local_alias: None,
                    line,
                    col,
                });
            }
        }
        i += 1;
    }
}

fn extract_c_includes(tokens: &[Token], imports: &mut Vec<ImportRecord>) {
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].text == "#"
            && i + 1 < tokens.len()
            && tokens[i + 1].kind == TokenKind::Ident
            && tokens[i + 1].text == "include"
        {
            let line = tokens[i].line;
            let col = tokens[i].col;
            i += 2;
            let mut header = String::new();
            if i < tokens.len() && tokens[i].kind == TokenKind::StringLit {
                header = tokens[i].text.clone();
            } else if i < tokens.len() && tokens[i].text == "<" {
                i += 1;
                while i < tokens.len() && tokens[i].text != ">" && tokens[i].kind != TokenKind::Newline
                {
                    header.push_str(&tokens[i].text);
                    i += 1;
                }
            }
            if !header.is_empty() {
                imports.push(ImportRecord {
                    module_path: header,
                    imported_symbol: None,
                    local_alias: None,
                    line,
                    col,
                });
            }
        }
        i += 1;
    }
}

fn extract_sol_swift_imports(
    tokens: &[Token],
    imports: &mut Vec<ImportRecord>,
    alias_map: &mut HashMap<String, String>,
) {
    let flat = non_nl(tokens);
    let mut i = 0;
    while i < flat.len() {
        if flat[i].kind == TokenKind::Ident && flat[i].text == "import" {
            let line = flat[i].line;
            let col = flat[i].col;
            if i + 1 < flat.len() && flat[i + 1].kind == TokenKind::StringLit {
                imports.push(ImportRecord {
                    module_path: flat[i + 1].text.clone(),
                    imported_symbol: None,
                    local_alias: None,
                    line,
                    col,
                });
            } else if i + 1 < flat.len() && flat[i + 1].kind == TokenKind::Ident {
                let sym = flat[i + 1].text.clone();
                alias_map.insert(sym.clone(), sym.clone());
                imports.push(ImportRecord {
                    module_path: sym,
                    imported_symbol: None,
                    local_alias: None,
                    line,
                    col,
                });
            }
        }
        i += 1;
    }
}

fn resolve_path_with_aliases(path: &str, alias_map: &HashMap<String, String>) -> String {
    if let Some(exact) = alias_map.get(path) {
        return exact.clone();
    }
    if let Some((head, tail)) = path.split_once('.') {
        if let Some(mapped) = alias_map.get(head) {
            return format!("{mapped}.{tail}");
        }
    }
    if let Some((head, tail)) = path.split_once("::") {
        if let Some(mapped) = alias_map.get(head) {
            return format!("{mapped}::{tail}");
        }
    }
    path.to_string()
}

/// Extract balanced call expressions `callee(args...)` and qualified path references, tracking Rust `#[cfg(test)]` blocks.
fn extract_calls_and_paths(
    tokens: &[Token],
    lang: SourceLang,
    alias_map: &HashMap<String, String>,
) -> (Vec<CallExpr>, Vec<PathRef>) {
    let flat = non_nl(tokens);
    let mut calls = Vec::new();
    let mut paths = Vec::new();

    let mut brace_depth = 0usize;
    let mut test_scope_depth: Option<usize> = None;
    let mut pending_test_attr = false;

    let mut i = 0;
    while i < flat.len() {
        // Detect Rust `#[cfg(test)]` or `#[test]`
        if lang == SourceLang::Rust
            && flat[i].text == "#"
            && i + 3 < flat.len()
            && flat[i + 1].text == "["
        {
            if flat[i + 2].text == "test"
                || (flat[i + 2].text == "cfg"
                    && i + 5 < flat.len()
                    && flat[i + 4].text == "test")
            {
                pending_test_attr = true;
            }
        }
        // Detect Java/C# `@Test` / `[Fact]` / `[Test]`
        if matches!(lang, SourceLang::Java | SourceLang::Kotlin)
            && flat[i].text == "@"
            && i + 1 < flat.len()
            && flat[i + 1].text == "Test"
        {
            pending_test_attr = true;
        }

        if flat[i].text == "{" {
            brace_depth += 1;
            if pending_test_attr && test_scope_depth.is_none() {
                test_scope_depth = Some(brace_depth);
                pending_test_attr = false;
            }
            i += 1;
            continue;
        }
        if flat[i].text == "}" {
            if let Some(td) = test_scope_depth {
                if brace_depth <= td {
                    test_scope_depth = None;
                }
            }
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }

        // Parse qualified path chain: ident ( ('.' | '::' | '->') ident )*
        if flat[i].kind == TokenKind::Ident {
            // Skip import/use declarations themselves (already captured in `imports`)
            if matches!(flat[i].text.as_str(), "import" | "from" | "use" | "package") {
                i += 1;
                continue;
            }

            let start_line = flat[i].line;
            let start_col = flat[i].col;
            let mut chain = flat[i].text.clone();
            let mut j = i + 1;
            while j + 1 < flat.len()
                && (flat[j].text == "." || flat[j].text == "::" || flat[j].text == "->")
                && flat[j + 1].kind == TokenKind::Ident
            {
                chain.push_str(&flat[j].text);
                chain.push_str(&flat[j + 1].text);
                j += 2;
            }

            let in_test_scope = test_scope_depth.is_some();
            let resolved = resolve_path_with_aliases(&chain, alias_map);

            // Check if followed by `(` => CallExpr!
            // Also handle Rust turbofish `::<...>` before `(`
            let mut call_open = j;
            if lang == SourceLang::Rust
                && call_open + 1 < flat.len()
                && flat[call_open].text == "::"
                && flat[call_open + 1].text == "<"
            {
                let mut angle = 1usize;
                call_open += 2;
                while call_open < flat.len() && angle > 0 {
                    if flat[call_open].text == "<" {
                        angle += 1;
                    } else if flat[call_open].text == ">" {
                        angle -= 1;
                    }
                    call_open += 1;
                }
            }

            if call_open < flat.len() && flat[call_open].text == "(" {
                let mut depth = 1usize;
                let mut k = call_open + 1;
                let mut args = Vec::new();
                let mut cur_arg = String::new();
                let mut string_args = Vec::new();
                let mut int_args = Vec::new();

                while k < flat.len() && depth > 0 {
                    let tok = flat[k];
                    if tok.text == "(" || tok.text == "[" || tok.text == "{" {
                        depth += 1;
                        cur_arg.push_str(&tok.text);
                    } else if tok.text == ")" || tok.text == "]" || tok.text == "}" {
                        depth -= 1;
                        if depth == 0 {
                            if !cur_arg.trim().is_empty() {
                                args.push(cur_arg.trim().to_string());
                            }
                            break;
                        }
                        cur_arg.push_str(&tok.text);
                    } else if tok.text == "," && depth == 1 {
                        if !cur_arg.trim().is_empty() {
                            args.push(cur_arg.trim().to_string());
                        }
                        cur_arg.clear();
                    } else {
                        if tok.kind == TokenKind::StringLit {
                            string_args.push(tok.text.clone());
                            cur_arg.push('"');
                            cur_arg.push_str(&tok.text);
                            cur_arg.push('"');
                        } else if tok.kind == TokenKind::NumberLit {
                            let cleaned = tok.text.replace('_', "");
                            if let Ok(n) = cleaned.parse::<u32>() {
                                int_args.push(n);
                            }
                            cur_arg.push_str(&tok.text);
                        } else {
                            if !cur_arg.is_empty()
                                && !cur_arg.ends_with('.')
                                && !cur_arg.ends_with(':')
                                && tok.text != "."
                                && tok.text != "::"
                            {
                                cur_arg.push(' ');
                            }
                            cur_arg.push_str(&tok.text);
                        }
                    }
                    k += 1;
                }

                calls.push(CallExpr {
                    callee: chain.clone(),
                    resolved_callee: resolved.clone(),
                    args,
                    string_args,
                    int_args,
                    line: start_line,
                    col: start_col,
                    in_test_scope,
                });

                paths.push(PathRef {
                    path: chain,
                    resolved_path: resolved,
                    line: start_line,
                    col: start_col,
                    in_test_scope,
                });

                // Advance past callee name (not past args, so nested calls inside args are ALSO extracted!)
                i = j;
                continue;
            }

            paths.push(PathRef {
                path: chain,
                resolved_path: resolved,
                line: start_line,
                col: start_col,
                in_test_scope,
            });
            i = j;
            continue;
        }

        i += 1;
    }

    (calls, paths)
}
