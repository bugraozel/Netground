/**
 * Lightweight, XSS-safe DOM syntax tokenizer and unified diff parser.
 * Never outputs HTML strings; renders strictly via `Text` nodes and `<span>` elements.
 */

const MAX_HIGHLIGHT_LINE_LEN = 4096;

const EXT_TO_LANG = Object.freeze({
  rs: "rust",
  js: "js",
  mjs: "js",
  cjs: "js",
  jsx: "js",
  ts: "js",
  tsx: "js",
  json: "json",
  toml: "toml",
  yml: "yaml",
  yaml: "yaml",
  css: "css",
  html: "markup",
  htm: "markup",
  xml: "markup",
  svg: "markup",
  md: "markdown",
  sh: "shell",
  bash: "shell",
  ps1: "shell",
  py: "python",
  go: "go",
});

const KEYWORDS = Object.freeze({
  rust: new Set([
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else",
    "enum", "extern", "fn", "for", "if", "impl", "in", "let", "loop", "match",
    "mod", "move", "mut", "pub", "ref", "return", "Self", "self", "static",
    "struct", "super", "trait", "type", "unsafe", "use", "where", "while",
  ]),
  js: new Set([
    "async", "await", "break", "case", "catch", "class", "const", "continue",
    "default", "delete", "do", "else", "export", "extends", "finally", "for",
    "from", "function", "if", "import", "in", "instanceof", "let", "new", "of",
    "return", "static", "super", "switch", "this", "throw", "try", "typeof",
    "var", "void", "while", "yield",
  ]),
  python: new Set([
    "and", "as", "assert", "async", "await", "break", "class", "continue", "def",
    "del", "elif", "else", "except", "finally", "for", "from", "global", "if",
    "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise",
    "return", "try", "while", "with", "yield",
  ]),
  go: new Set([
    "break", "case", "chan", "const", "continue", "default", "defer", "else",
    "fallthrough", "for", "func", "go", "goto", "if", "import", "interface",
    "map", "package", "range", "return", "select", "struct", "switch", "type",
    "var",
  ]),
  shell: new Set([
    "if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while",
    "case", "esac", "function", "return", "export", "local", "param", "foreach",
  ]),
});

const BOOLS = new Set(["true", "false", "null", "None", "Some", "Ok", "Err", "True", "False", "nil", "undefined"]);

const HASH_COMMENT_LANGS = new Set(["python", "toml", "yaml", "shell"]);
const SLASH_COMMENT_LANGS = new Set(["rust", "js", "go", "css"]);

/**
 * Determine syntax highlighting language from a repository-relative file path.
 * @param {string | null | undefined} filePath
 * @returns {string}
 */
export function detectLanguage(filePath) {
  if (!filePath || typeof filePath !== "string") {
    return "plain";
  }
  const base = filePath.split("/").pop() ?? filePath;
  if (base.toLowerCase() === "cargo.lock") {
    return "toml";
  }
  const dot = base.lastIndexOf(".");
  if (dot <= 0 || dot === base.length - 1) {
    return "plain";
  }
  const ext = base.slice(dot + 1).toLowerCase();
  return EXT_TO_LANG[ext] ?? "plain";
}

function isIdentStart(ch) {
  return (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_" || ch === "$";
}

function isIdentPart(ch) {
  return isIdentStart(ch) || (ch >= "0" && ch <= "9");
}

function isDigit(ch) {
  return ch >= "0" && ch <= "9";
}

function isUpper(ch) {
  return ch >= "A" && ch <= "Z";
}

function pushToken(tokens, type, text) {
  if (!text) {
    return;
  }
  const prev = tokens[tokens.length - 1];
  if (prev && prev.type === type) {
    prev.text += text;
  } else {
    tokens.push({ type, text });
  }
}

/**
 * Tokenize a single line of source text into `{ type, text }` segments.
 * Pure, linear-time, and bounded to protect UI responsiveness on huge lines.
 *
 * @param {string} line
 * @param {string} [lang]
 * @returns {Array<{ type: string, text: string }>}
 */
export function tokenizeLine(line, lang = "plain") {
  const source = typeof line === "string" ? line : String(line ?? "");
  if (!source) {
    return [];
  }
  if (lang === "plain" || source.length > MAX_HIGHLIGHT_LINE_LEN) {
    return [{ type: "plain", text: source }];
  }

  if (lang === "markdown") {
    if (/^\s{0,3}#{1,6}\s/.test(source)) {
      return [{ type: "meta", text: source }];
    }
    if (/^\s*```/.test(source)) {
      return [{ type: "com", text: source }];
    }
    return [{ type: "plain", text: source }];
  }

  const kwSet = KEYWORDS[lang] ?? null;
  const tokens = [];
  let i = 0;

  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1] ?? "";

    // Comments
    if (SLASH_COMMENT_LANGS.has(lang) && ch === "/" && next === "/") {
      pushToken(tokens, "com", source.slice(i));
      break;
    }
    if (SLASH_COMMENT_LANGS.has(lang) && ch === "/" && next === "*") {
      const end = source.indexOf("*/", i + 2);
      const stop = end === -1 ? source.length : end + 2;
      pushToken(tokens, "com", source.slice(i, stop));
      i = stop;
      continue;
    }
    if (HASH_COMMENT_LANGS.has(lang) && ch === "#") {
      pushToken(tokens, "com", source.slice(i));
      break;
    }
    if (lang === "markup" && source.startsWith("<!--", i)) {
      const end = source.indexOf("-->", i + 4);
      const stop = end === -1 ? source.length : end + 3;
      pushToken(tokens, "com", source.slice(i, stop));
      i = stop;
      continue;
    }

    // Rust attributes / TOML section headers
    if (lang === "rust" && ch === "#" && (next === "[" || next === "!")) {
      const end = source.indexOf("]", i + 1);
      const stop = end === -1 ? source.length : end + 1;
      pushToken(tokens, "attr", source.slice(i, stop));
      i = stop;
      continue;
    }
    if (lang === "toml" && i === 0 && ch === "[") {
      const end = source.lastIndexOf("]");
      if (end > 0) {
        pushToken(tokens, "meta", source.slice(0, end + 1));
        i = end + 1;
        continue;
      }
    }

    // Rust char literals and lifetimes (avoid swallowing the rest of the line on `&'a`)
    if (lang === "rust" && ch === "'") {
      if (next === "\\") {
        const closeIdx = source.indexOf("'", i + 3);
        if (closeIdx !== -1 && closeIdx - i <= 10) {
          pushToken(tokens, "str", source.slice(i, closeIdx + 1));
          i = closeIdx + 1;
          continue;
        }
      } else if (source[i + 2] === "'") {
        pushToken(tokens, "str", source.slice(i, i + 3));
        i += 3;
        continue;
      } else if (isIdentStart(next)) {
        let j = i + 1;
        while (j < source.length && isIdentPart(source[j])) {
          j += 1;
        }
        pushToken(tokens, "type", source.slice(i, j));
        i = j;
        continue;
      }
      pushToken(tokens, "punct", ch);
      i += 1;
      continue;
    }

    // Strings
    if (ch === '"' || ch === "'" || (lang === "js" && ch === "`")) {
      const quote = ch;
      let j = i + 1;
      while (j < source.length) {
        if (source[j] === "\\") {
          j += 2;
          continue;
        }
        if (source[j] === quote) {
          j += 1;
          break;
        }
        j += 1;
      }
      const strText = source.slice(i, j);
      if (lang === "json") {
        let k = j;
        while (k < source.length && (source[k] === " " || source[k] === "\t")) {
          k += 1;
        }
        pushToken(tokens, source[k] === ":" ? "attr" : "str", strText);
      } else {
        pushToken(tokens, "str", strText);
      }
      i = j;
      continue;
    }

    // Numbers
    if (isDigit(ch)) {
      let j = i + 1;
      while (j < source.length && /[0-9a-fA-FxXoObB._]/.test(source[j])) {
        j += 1;
      }
      pushToken(tokens, "num", source.slice(i, j));
      i = j;
      continue;
    }

    // CSS custom properties & hex colors
    if (lang === "css" && ch === "#" && /[0-9a-fA-F]/.test(next)) {
      let j = i + 1;
      while (j < source.length && /[0-9a-fA-F]/.test(source[j])) {
        j += 1;
      }
      pushToken(tokens, "num", source.slice(i, j));
      i = j;
      continue;
    }

    // Identifiers, keywords, types, functions
    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < source.length && (isIdentPart(source[j]) || (lang === "css" && source[j] === "-"))) {
        j += 1;
      }
      const word = source.slice(i, j);
      const after = source[j] ?? "";

      if (kwSet && kwSet.has(word)) {
        pushToken(tokens, "kw", word);
      } else if (BOOLS.has(word)) {
        pushToken(tokens, "bool", word);
      } else if (after === "(") {
        pushToken(tokens, "fn", word);
      } else if (lang === "rust" && after === "!") {
        pushToken(tokens, "meta", word);
      } else if (isUpper(word[0]) && word.length > 1 && lang !== "css" && lang !== "markup") {
        pushToken(tokens, "type", word);
      } else if ((lang === "toml" || lang === "yaml") && after === ":") {
        pushToken(tokens, "attr", word);
      } else {
        pushToken(tokens, "plain", word);
      }
      i = j;
      continue;
    }

    // Markup tag delimiters
    if (lang === "markup" && (ch === "<" || ch === ">" || ch === "/")) {
      pushToken(tokens, "punct", ch);
      i += 1;
      continue;
    }

    // Punctuation
    if (/[{}()[\];:,.=+\-*/<>!&|?~^]/.test(ch)) {
      pushToken(tokens, "punct", ch);
      i += 1;
      continue;
    }

    pushToken(tokens, "plain", ch);
    i += 1;
  }

  return tokens;
}

/**
 * Render a single syntax-highlighted source line into a `DocumentFragment` using `textContent`.
 * @param {string} line
 * @param {string} [lang]
 * @returns {DocumentFragment}
 */
export function renderHighlightedLine(line, lang = "plain") {
  const fragment = document.createDocumentFragment();
  const tokens = tokenizeLine(line, lang);
  for (const tok of tokens) {
    if (tok.type === "plain") {
      fragment.appendChild(document.createTextNode(tok.text));
    } else {
      const span = document.createElement("span");
      span.className = `tok-${tok.type}`;
      span.textContent = tok.text;
      fragment.appendChild(span);
    }
  }
  return fragment;
}

/**
 * Render multi-line code into a `DocumentFragment` separated by newlines.
 * @param {string} source
 * @param {string | null | undefined} filePath
 * @returns {DocumentFragment}
 */
export function renderCodeText(source, filePath = null) {
  const lang = detectLanguage(filePath);
  const fragment = document.createDocumentFragment();
  const lines = String(source ?? "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    fragment.appendChild(renderHighlightedLine(lines[i], lang));
    if (i < lines.length - 1) {
      fragment.appendChild(document.createTextNode("\n"));
    }
  }
  return fragment;
}

/**
 * Parse unified diff text into structured typed rows for safe DOM rendering.
 * @param {string} diffText
 * @returns {Array<{ type: "meta" | "hunk" | "add" | "del" | "ctx", oldNum: number | null, newNum: number | null, text: string }>}
 */
export function parseUnifiedDiff(diffText) {
  const raw = String(diffText ?? "");
  if (!raw.trim()) {
    return [];
  }
  const lines = raw.split(/\r?\n/);
  const rows = [];
  let oldLine = null;
  let newLine = null;

  for (const line of lines) {
    if (
      line.startsWith("diff --git ") ||
      line.startsWith("index ") ||
      line.startsWith("--- ") ||
      line.startsWith("+++ ") ||
      line.startsWith("new file mode") ||
      line.startsWith("deleted file mode")
    ) {
      rows.push({ type: "meta", oldNum: null, newNum: null, text: line });
      continue;
    }

    if (line.startsWith("@@")) {
      const match = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
      oldLine = match ? Number(match[1]) : null;
      newLine = match ? Number(match[2]) : null;
      rows.push({ type: "hunk", oldNum: null, newNum: null, text: line });
      continue;
    }

    if (line.startsWith("+")) {
      rows.push({ type: "add", oldNum: null, newNum: newLine, text: line });
      if (newLine !== null) {
        newLine += 1;
      }
      continue;
    }

    if (line.startsWith("-")) {
      rows.push({ type: "del", oldNum: oldLine, newNum: null, text: line });
      if (oldLine !== null) {
        oldLine += 1;
      }
      continue;
    }

    rows.push({ type: "ctx", oldNum: oldLine, newNum: newLine, text: line });
    if (oldLine !== null) {
      oldLine += 1;
    }
    if (newLine !== null) {
      newLine += 1;
    }
  }

  return rows;
}
