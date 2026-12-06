"""Validated detection with optional transient capture for explicit CLI reveal."""
import base64
from bisect import bisect_right
import hashlib
import json
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit
from expose.core.entropy import entropy

SEVERITIES = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
CONFIDENCE_LEVELS = ("LOW", "MEDIUM", "HIGH")
REMEDIATION = "Rotate or revoke the credential, remove it from source, and load its replacement from an environment variable or secret manager."
CODE_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".rb", ".php", ".go", ".rs", ".java", ".kt", ".kts", ".c", ".h", ".cc", ".cpp", ".cs", ".swift", ".scala", ".lua"}
HASH_COMMENT_EXTS = {".py", ".rb", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml"}
SLASH_COMMENT_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".rs", ".java", ".kt", ".kts", ".c", ".h", ".cc", ".cpp", ".cs", ".swift", ".scala", ".php"}
DASH_COMMENT_EXTS = {".lua", ".sql"}
NON_PROD_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixture", "fixtures", "mock", "mocks", "example", "examples", "doc", "docs", "sample", "samples"}
NON_PROD_SUFFIXES = (".md", ".rst", ".txt")
_NEWLINE_RE = re.compile(r"\n")
GUIDANCE = {
    "GitHub PAT": "Revoke this GitHub token and issue a replacement with minimal permissions. Load it from GITHUB_TOKEN or a CI secret instead of source.",
    "GitHub fine-grained PAT": "Revoke this GitHub token and issue a replacement scoped to the required repositories. Store it as a CI secret or GITHUB_TOKEN environment variable.",
    "AWS Access Key": "Rotate the AWS access key and its paired secret. Prefer workload roles; otherwise inject AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY through a secret store.",
    "OpenAI API Key": "Rotate the exposed OpenAI key. Load the replacement from OPENAI_API_KEY in the server environment or deployment secret store.",
    "Anthropic API Key": "Rotate the exposed Anthropic key. Load the replacement from ANTHROPIC_API_KEY in the server environment or deployment secret store.",
    "OpenRouter API Key": "Rotate the exposed OpenRouter key. Inject the replacement through a server environment variable or deployment secret store.",
    "Private Key": "Replace the exposed key pair and revoke associated credentials or certificates where applicable. Store private key material outside source in a protected key store.",
    "JWT": "Determine whether this JWT grants access. Revoke the session or token where supported, and remove it from source. Review signing-key rotation only if the signing key was exposed.",
}

def guidance(rule):
    if rule.get("remediation"):
        return rule["remediation"]
    if rule.get("credential_uri"):
        return "Rotate the password embedded in this connection URI. Move the connection string into an environment variable or deployment secret store and review access logs."
    return GUIDANCE.get(rule["name"], REMEDIATION)

def validate_rule(rule):
    if not isinstance(rule, dict) or not all(isinstance(rule.get(k), str) and rule[k] for k in ("name", "pattern", "severity")):
        raise ValueError("Each rule needs a name, pattern, and severity.")
    if rule["severity"].upper() not in SEVERITIES:
        raise ValueError("Invalid severity in rule " + rule["name"])
    for key in ("id", "remediation"):
        if key in rule and (not isinstance(rule[key], str) or not rule[key].strip()):
            raise ValueError(key + " must be a nonempty string in rule " + rule["name"])
    for key in ("generic", "credential_uri", "assignment", "allow_weak"):
        if key in rule and not isinstance(rule[key], bool):
            raise ValueError(key + " must be true or false in rule " + rule["name"])
    try:
        pattern = re.compile(rule["pattern"])
    except re.error as exc:
        raise ValueError("Invalid regex in rule " + rule["name"]) from exc
    group = rule.get("secret_group", "secret" if "secret" in pattern.groupindex else 0)
    if isinstance(group, bool) or not isinstance(group, (int, str)) or (isinstance(group, int) and not 0 <= group <= pattern.groups) or (isinstance(group, str) and group not in pattern.groupindex):
        raise ValueError("Invalid secret_group in rule " + rule["name"])
    threshold = rule.get("min_entropy", 0)
    if isinstance(threshold, bool) or not isinstance(threshold, (float, int)) or not 0 <= threshold <= 8:
        raise ValueError("min_entropy must be between 0 and 8 in rule " + rule["name"])
    minimum = rule.get("min_length", 0)
    if isinstance(minimum, bool) or not isinstance(minimum, int) or minimum < 0:
        raise ValueError("min_length must be a nonnegative integer in rule " + rule["name"])
    if "keywords" in rule and (not isinstance(rule["keywords"], list) or not all(isinstance(k, str) and k for k in rule["keywords"])):
        raise ValueError("keywords must be a list of nonempty strings in rule " + rule["name"])
    return pattern, group

def _split_top_level_alternations(pattern_str):
    branches, current = [], []
    depth, in_class, escaped = 0, False, False
    for ch in pattern_str:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\":
            current.append(ch)
            escaped = True
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        elif not in_class:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif ch == "|" and depth == 0:
                branches.append("".join(current))
                current = []
                continue
        current.append(ch)
    branches.append("".join(current))
    return branches

def _extract_branch_literal(branch):
    buf, best = [], ""
    i, n = 0, len(branch)
    while i < n:
        ch = branch[i]
        if ch == "\\":
            if i + 1 >= n:
                break
            nxt = branch[i + 1]
            if nxt == "b":
                i += 2
                continue
            if nxt in "-_.:/@$":
                lit, step = nxt, 2
            else:
                if len("".join(buf)) > len(best):
                    best = "".join(buf)
                buf = []
                i += 2
                continue
        elif ch in "^$.*+?()[]{}|":
            if len("".join(buf)) > len(best):
                best = "".join(buf)
            buf = []
            if ch in "([":
                break
            i += 1
            continue
        else:
            lit, step = ch, 1
        after = i + step
        if after < n and (branch[after] in "?*" or branch[after:after + 2] == "{0"):
            if len("".join(buf)) > len(best):
                best = "".join(buf)
            buf = []
            i = after + 1
            continue
        buf.append(lit)
        i = after
    if len("".join(buf)) > len(best):
        best = "".join(buf)
    return best if len(best) >= 3 else None

def _rule_prefilter(rule, pattern):
    if rule.get("keywords"):
        return tuple(k.lower() for k in rule["keywords"]), True
    if rule.get("credential_uri"):
        return ("://",), False
    ignore_case = bool(pattern.flags & re.IGNORECASE)
    hints = [_extract_branch_literal(b) for b in _split_top_level_alternations(rule["pattern"])]
    if hints and all(hints):
        return tuple(h.lower() if ignore_case else h for h in hints), ignore_case
    return None

def _is_valid_jwt(token):
    parts = token.split(".")
    if len(parts) != 3 or not parts[0]:
        return False
    padded = parts[0] + "=" * (-len(parts[0]) % 4)
    try:
        header = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(header, dict) and ("alg" in header or "typ" in header)

def is_non_prod_path(source_path):
    if not source_path:
        return False
    normalized = str(source_path).replace("\\", "/").lower()
    pure = PurePosixPath(normalized)
    if any(part in NON_PROD_DIRS for part in pure.parts[:-1]):
        return True
    name = pure.name
    if name.startswith("test_") or any(marker in name for marker in (".test.", ".spec.", "_test.", "_spec.")):
        return True
    return pure.suffix in NON_PROD_SUFFIXES

def is_in_comment(line_text, col_offset, ext):
    if ext not in HASH_COMMENT_EXTS and ext not in SLASH_COMMENT_EXTS and ext not in DASH_COMMENT_EXTS:
        return False
    quote, escaped = None, False
    i = 0
    while i < col_offset:
        ch = line_text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if quote:
            if ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ext in HASH_COMMENT_EXTS and ch == "#":
            return True
        elif ext in SLASH_COMMENT_EXTS and line_text[i:i + 2] in ("//", "/*"):
            return True
        elif ext in DASH_COMMENT_EXTS and line_text[i:i + 2] == "--":
            return True
        i += 1
    return False

def compute_confidence(rule, value, score, in_comment=False, non_prod=False):
    if not rule.get("generic") and not rule.get("assignment") and not rule.get("credential_uri"):
        level = 2
    elif (score >= 3.5 and len(value) >= 16) or (rule.get("credential_uri") and score >= 3.0):
        level = 2
    elif len(value) < 8 or score < 2.5:
        level = 0
    else:
        level = 1
    level = max(0, level - int(bool(in_comment)) - int(bool(non_prod)))
    return CONFIDENCE_LEVELS[level]

def is_placeholder(value, allow_weak=False):
    value = value.strip("\"' ")
    lower = value.lower()
    if allow_weak and (lower in {"password", "changeme"} or (len(value) >= 8 and len(set(value)) <= 2)):
        return False
    return (lower in {"password", "changeme", "your_api_key", "your-secret-here", "example", "redacted", "<redacted>", "current-password", "new-password", "one-time-code"}
            or lower.startswith(("your_", "your-", "example_", "example-", "replace_me", "placeholder", "${", "{{", "<your"))
            or (len(value) >= 8 and len(set(value)) <= 2))

def _is_ternary_colon(text, match_start):
    line_start = text.rfind("\n", 0, match_start) + 1
    quote, escaped = None, False
    depth = 0
    ternary_depths = []
    i = line_start
    while i < match_start:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if quote:
            if ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}"):
            while ternary_depths and ternary_depths[-1] >= depth:
                ternary_depths.pop()
            if depth > 0:
                depth -= 1
        elif ch == "?":
            prev_ch = text[i - 1] if i > line_start else ""
            next_ch = text[i + 1] if i + 1 < match_start else ""
            if prev_ch != "?" and next_ch not in ("?", "."):
                ternary_depths.append(depth)
        elif ch == ":" and ternary_depths and ternary_depths[-1] == depth:
            ternary_depths.pop()
        i += 1
    return bool(ternary_depths and ternary_depths[-1] == depth)

def _redact_line(line_text, line_start, line_end, candidates):
    spans = []
    for _, match, _, _ in candidates:
        if match.end() <= line_start or match.start() >= line_end:
            continue
        s = max(0, match.start() - line_start)
        e = min(len(line_text), match.end() - line_start)
        if spans and s <= spans[-1][1]:
            spans[-1] = (spans[-1][0], max(spans[-1][1], e))
        else:
            spans.append((s, e))
    redacted = line_text
    for s, e in reversed(spans):
        redacted = redacted[:s] + "[REDACTED]" + redacted[e:]
    return redacted[:240]

class Detector:
    def __init__(self, rules):
        self.rules = [(r, *validate_rule(r)) for r in rules["rules"]]
        self._prefilters = [_rule_prefilter(r, pattern) for r, pattern, _ in self.rules]

    def find_secrets(self, line, on_secret=None, source_path=None):
        ext = PurePosixPath(str(source_path or "").replace("\\", "/")).suffix.lower()
        code_file = ext in CODE_EXTENSIONS
        non_prod = is_non_prod_path(source_path)
        line_lower = None
        candidates = []
        for (rule, pattern, group), prefilter in zip(self.rules, self._prefilters):
            if prefilter is not None:
                tokens, icase = prefilter
                haystack = line
                if icase:
                    if line_lower is None:
                        line_lower = line.lower()
                    haystack = line_lower
                if not any(tok in haystack for tok in tokens):
                    continue
            for match in pattern.finditer(line):
                value = match.group(group)
                quoted = bool(value and value[:1] in {"'", '"', '`'} and value[-1:] == value[:1])
                if rule.get("assignment") and code_file:
                    sep = line[match.start():match.start(group)].rstrip()
                    if sep.endswith(":") and _is_ternary_colon(line, match.start()):
                        continue
                if rule.get("assignment") and code_file and not quoted and value and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
                    # In source code, a bare name/property/access expression is not a literal credential.
                    # Configuration files retain unquoted literal support (e.g. PASSWORD=abc.def).
                    continue
                if rule.get("assignment") and quoted:
                    value = value[1:-1]
                if rule.get("assignment") and quoted and match.group(group).startswith('`') and "${" in value:
                    continue
                if rule.get("assignment") and quoted and re.match(r'''^\s*['"]\s*\+''', value):
                    continue
                if rule.get("assignment") and not quoted and value and ("(" in value or value.endswith((".append", ".get", ".read", ".pop"))):
                    continue
                if rule.get("assignment") and value and (value.lstrip().startswith(("$", "{{", "<", "+")) or (not quoted and (value.lower() in {"none", "null", "true", "false", "undefined"} or value.lstrip().startswith(("os.", "process.", "getenv(", "env(", "config.", "settings."))))):
                    continue
                if not value or len(value) < rule.get("min_length", 0) or is_placeholder(value, rule.get("allow_weak", False)):
                    continue
                if rule["name"] == "HTTP Authorization":
                    parts = value.split(None, 1)
                    if len(parts) == 2 and is_placeholder(parts[1], False):
                        continue
                if rule.get("assignment") and code_file and rule["name"] == "Password":
                    if value.startswith(("/", "#")) or (" " in value and len(value.split()) >= 3):
                        continue
                if rule.get("id") == "jwt" or rule["name"] == "JWT":
                    if not _is_valid_jwt(value):
                        continue
                if rule.get("credential_uri"):
                    try:
                        parsed = urlsplit(value)
                        if not parsed.username or not parsed.password or is_placeholder(parsed.password, allow_weak=True):
                            continue
                    except ValueError:
                        continue
                score = entropy(value)
                if score < rule.get("min_entropy", 0):
                    continue
                candidates.append((rule, match, value, score))
        if not candidates:
            return []
        candidates.sort(key=lambda c: (c[0].get("generic", False), -SEVERITIES[c[0]["severity"].upper()], c[1].start()))
        selected = []
        for item in candidates:
            if not any(item[1].start() < other[1].end() and item[1].end() > other[1].start() for other in selected):
                selected.append(item)
        line_starts = [0] + [m.end() for m in _NEWLINE_RE.finditer(line)]
        ordered_candidates = sorted(candidates, key=lambda c: c[1].start())
        ordered = sorted(selected, key=lambda c: c[1].start())
        findings = []
        text_len = len(line)
        for rule, match, value, score in ordered:
            line_offset = bisect_right(line_starts, match.start()) - 1
            l_start = line_starts[line_offset]
            l_end = line_starts[line_offset + 1] if line_offset + 1 < len(line_starts) else text_len
            raw_line = line[l_start:l_end].rstrip("\r\n")
            in_comment = is_in_comment(raw_line, match.start() - l_start, ext)
            findings.append({
                "rule": rule["name"],
                "severity": rule["severity"].upper(),
                "confidence": compute_confidence(rule, value, score, in_comment=in_comment, non_prod=non_prod),
                "rule_id": rule.get("id", rule["name"]),
                "match": "[REDACTED]",
                "secret_hash": hashlib.sha256(value.encode("utf-8")).hexdigest(),
                "entropy": round(score, 2),
                "start": match.start(),
                "end": match.end(),
                "line_offset": line_offset,
                "context": _redact_line(raw_line, l_start, l_end, ordered_candidates),
                "remediation": guidance(rule),
            })
        if on_secret is not None:
            for _, _, value, _ in ordered:
                on_secret(value)
        return findings
