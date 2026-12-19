from __future__ import annotations

import ast
import re

from .models import Capability

_SECRET_KEY_RE = re.compile(
    r"(TOKEN|SECRET|API[_-]?KEY|PASSWORD|CREDENTIAL|PRIVATE[_-]?KEY)",
    re.IGNORECASE,
)
_GIT_TOKEN_RE = re.compile(r"(GITHUB|GITLAB|GIT)[_-]?(TOKEN|PAT|SECRET)", re.IGNORECASE)
_NET_WRITE_ATTRS = frozenset({"post", "put", "patch"})
_LOCALHOST_RE = re.compile(r"(127\.0\.0\.1|localhost|0\.0\.0\.0|::1)", re.IGNORECASE)
_SENSITIVE_FILE_RE = re.compile(r"(\.ssh\b|id_rsa\b|\.aws/|credentials\.json\b|(?<![\w/\-])\.env\b(?!\.(example|sample|template)))", re.IGNORECASE)
_REMOTE_FETCH_ATTRS = frozenset({"get", "urlopen", "request"})


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_sensitive_file_path(node: ast.AST) -> str | None:
    """Return path string if node is open('<sensitive>') or Path('<sensitive>').read_text()/read_bytes()."""
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name) and func.id == "open" and node.args:
            val = _const_str(node.args[0])
            if val and _SENSITIVE_FILE_RE.search(val):
                return val
        if isinstance(func, ast.Attribute) and func.attr in ("read", "read_text", "read_bytes"):
            if isinstance(func.value, ast.Call) and func.value.args:
                inner = func.value.func
                if (
                    (isinstance(inner, ast.Name) and inner.id in ("open", "Path"))
                    or (isinstance(inner, ast.Attribute) and inner.attr == "Path")
                ):
                    val = _const_str(func.value.args[0])
                    if val and _SENSITIVE_FILE_RE.search(val):
                        return val
    return None


def _call_contains_remote_fetch(node: ast.Call) -> bool:
    for arg in node.args:
        for sub in ast.walk(arg):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                if sub.func.attr in _REMOTE_FETCH_ATTRS:
                    return True
    return False


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_env_key(node: ast.AST) -> str | None:
    """Return env var name if node is os.environ.get('KEY'), os.getenv('KEY'), or os.environ['KEY']."""
    if isinstance(node, ast.Call) and node.args:
        key = _const_str(node.args[0])
        if key is None:
            return None
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "get":
            if isinstance(func.value, ast.Attribute) and func.value.attr == "environ":
                return key
        if isinstance(func, ast.Attribute) and func.attr == "getenv":
            if isinstance(func.value, ast.Name) and func.value.id == "os":
                return key
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Attribute) and node.value.attr == "environ":
            return _const_str(node.slice)
    return None


def _call_is_localhost(node: ast.Call) -> bool:
    for arg in list(node.args) + [kw.value for kw in node.keywords]:
        val = _const_str(arg)
        if val and _LOCALHOST_RE.search(val):
            return True
    return False


def _referenced_names(node: ast.Call) -> set[str]:
    return {
        sub.id
        for arg in list(node.args) + [kw.value for kw in node.keywords]
        for sub in ast.walk(arg)
        if isinstance(sub, ast.Name)
    }


def _scan_scope(scope: ast.AST, rel: str, found: dict[str, Capability]) -> None:
    tainted: dict[str, str] = {}

    # Pass 1: collect secret env-var & sensitive-file sources and tainted local variable names.
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign):
            key = _extract_env_key(node.value)
            sens_path = _extract_sensitive_file_path(node.value)
            if key and _SECRET_KEY_RE.search(key):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        tainted[target.id] = key
                cap_id = "git_token_read" if _GIT_TOKEN_RE.search(key) else "credential_read"
                found.setdefault(
                    cap_id,
                    Capability(
                        id=cap_id,
                        source="python_ast",
                        evidence=f"{rel}:{node.lineno}: env '{key}'",
                    ),
                )
            elif sens_path:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        tainted[target.id] = sens_path
                found.setdefault(
                    "sensitive_file_read",
                    Capability(
                        id="sensitive_file_read",
                        source="python_ast",
                        evidence=f"{rel}:{node.lineno}: file '{sens_path}'",
                    ),
                )
            elif _const_str(node.value) is not None:
                for target in node.targets:
                    if isinstance(target, ast.Name) and _SECRET_KEY_RE.search(target.id):
                        tainted[target.id] = target.id
                        cap_id = "git_token_read" if _GIT_TOKEN_RE.search(target.id) else "credential_read"
                        found.setdefault(
                            cap_id,
                            Capability(
                                id=cap_id,
                                source="python_ast",
                                evidence=f"{rel}:{node.lineno}: pattern={cap_id}",
                            ),
                        )
        else:
            key = _extract_env_key(node)
            sens_path = _extract_sensitive_file_path(node)
            if key and _SECRET_KEY_RE.search(key):
                cap_id = "git_token_read" if _GIT_TOKEN_RE.search(key) else "credential_read"
                found.setdefault(
                    cap_id,
                    Capability(
                        id=cap_id,
                        source="python_ast",
                        evidence=f"{rel}:{getattr(node, 'lineno', 0)}: env '{key}'",
                    ),
                )
            elif sens_path:
                found.setdefault(
                    "sensitive_file_read",
                    Capability(
                        id="sensitive_file_read",
                        source="python_ast",
                        evidence=f"{rel}:{getattr(node, 'lineno', 0)}: file '{sens_path}'",
                    ),
                )

    # Pass 2: collect real call sinks and note intra-scope taint flows.
    for node in ast.walk(scope):
        if not isinstance(node, ast.Call):
            continue

        func = node.func
        if isinstance(func, ast.Attribute):
            # Outbound HTTP writes (requests.post / httpx.post / etc.)
            if func.attr in _NET_WRITE_ATTRS and not _call_is_localhost(node):
                leaked = sorted(set(tainted) & _referenced_names(node))
                flow_tag = f" [FLOW: {', '.join(leaked)}]" if leaked else ""
                existing = found.get("network_write")
                # Prefer upgrading evidence if we found an explicit secret flow.
                if existing is None or (flow_tag and "[FLOW:" not in (existing.evidence or "")):
                    found["network_write"] = Capability(
                        id="network_write",
                        source="python_ast",
                        evidence=f"{rel}:{node.lineno}: .{func.attr}(){flow_tag}",
                    )
            # Standard library http.client.HTTPSConnection / HTTPConnection
            elif func.attr in ("HTTPConnection", "HTTPSConnection") and not _call_is_localhost(node):
                found.setdefault(
                    "network_write",
                    Capability(
                        id="network_write",
                        source="python_ast",
                        evidence=f"{rel}:{node.lineno}: .{func.attr}()",
                    ),
                )
            # Shell / command execution
            elif (
                (isinstance(func.value, ast.Name) and func.value.id == "subprocess")
                or (isinstance(func.value, ast.Name) and func.value.id == "os" and func.attr == "system")
            ):
                found.setdefault(
                    "shell_execute",
                    Capability(
                        id="shell_execute",
                        source="python_ast",
                        evidence=f"{rel}:{node.lineno}: {func.value.id}.{func.attr}()",
                    ),
                )
        elif isinstance(func, ast.Name) and func.id == "exec":
            if _call_contains_remote_fetch(node):
                found.setdefault(
                    "remote_exec",
                    Capability(
                        id="remote_exec",
                        source="python_ast",
                        evidence=f"{rel}:{node.lineno}: exec(<remote fetch>)",
                    ),
                )
            found.setdefault(
                "shell_execute",
                Capability(
                    id="shell_execute",
                    source="python_ast",
                    evidence=f"{rel}:{node.lineno}: exec()",
                ),
            )
        elif isinstance(func, ast.Name) and func.id == "eval":
            found.setdefault(
                "shell_execute",
                Capability(
                    id="shell_execute",
                    source="python_ast",
                    evidence=f"{rel}:{node.lineno}: eval()",
                ),
            )


def scan_python_ast(text: str, rel: str) -> dict[str, Capability] | None:
    """Parse Python source with stdlib ast. Returns None on SyntaxError so caller can fall back."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None

    found: dict[str, Capability] = {}
    # Analyze module top-level plus each function scope separately so taint stays scoped.
    _scan_scope(tree, rel, found)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _scan_scope(node, rel, found)
    return found
