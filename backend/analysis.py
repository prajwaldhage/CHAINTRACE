"""Static evidence for reviewed advisory mappings. Never import or execute submitted files."""

import ast
import re
from collections import deque
from pathlib import PurePosixPath

from packaging.specifiers import SpecifierSet

from .evidence import digest

# Package, affected versions, and published affected operation. OSV must also
# independently match the exact coordinate and one of these advisory aliases.
# https://github.com/advisories/GHSA-h5c8-rqwp-cp95
# https://github.com/advisories/GHSA-h75v-3vvj-5mfj
# https://github.com/advisories/GHSA-8q59-q68h-6hv4
MAPPINGS = (
    ("jinja2", "<3.1.3", "jinja2.filters.do_xmlattr", {"CVE-2024-22195", "GHSA-h5c8-rqwp-cp95"}),
    ("jinja2", "<3.1.4", "jinja2.filters.do_xmlattr", {"CVE-2024-34064", "GHSA-h75v-3vvj-5mfj"}),
    ("pyyaml", "<5.4", "yaml.FullLoader", {"CVE-2020-14343", "GHSA-8q59-q68h-6hv4"}),
)


def qualified(expr, bindings):
    if isinstance(expr, ast.Name):
        return bindings.get(expr.id, "")
    if isinstance(expr, ast.Attribute):
        base = qualified(expr.value, bindings)
        return base + "." + expr.attr if base else ""
    return ""


def argument(call, index, name):
    if len(call.args) > index:
        return call.args[index]
    return next((kw.value for kw in call.keywords if kw.arg == name), None)


def operation(call, bindings):
    """Match a supported invocation, never an import, comment or arbitrary string."""
    target = qualified(call.func, bindings)
    if target == "yaml.full_load" or (
        target == "yaml.load" and qualified(argument(call, 1, "Loader"), bindings) == "yaml.FullLoader"
    ):
        stream = argument(call, 0, "stream")
        if stream is not None:
            return "yaml.FullLoader", stream
    # Only a literal, immediately compiled and rendered template is supported.
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "render":
        return
    template = call.func.value
    if not isinstance(template, ast.Call) or not isinstance(template.func, ast.Attribute):
        return
    env = template.func.value
    if template.func.attr != "from_string" or not isinstance(env, ast.Call):
        return
    if qualified(env.func, bindings) != "jinja2.Environment" or env.args:
        return
    if any(kw.arg != "autoescape" for kw in env.keywords):
        return
    source = argument(template, 0, "source")
    if not isinstance(source, ast.Constant) or not isinstance(source.value, str):
        return
    if "{%" in source.value or "{#" in source.value:
        return
    for name in re.findall(r"\{\{\s*(\w+)\s*\|\s*xmlattr\s*\}\}", source.value):
        value = next((kw.value for kw in call.keywords if kw.arg == name), None)
        if value is not None:
            return "jinja2.filters.do_xmlattr", value


class FlowTrace:
    """Track simple positional/keyword forwarding without assuming public input is untrusted."""

    @staticmethod
    def origin(node, values):
        if isinstance(node, ast.Name):
            return values.get(node.id, "unresolved input")
        if isinstance(node, ast.Constant):
            return "literal input"
        return "unresolved input"

    @classmethod
    def forward(cls, call, params, values):
        return {name: cls.origin(argument(call, i, name), values)
                for i, name in enumerate(params)}


class ReachEngine:
    """Bounded, straight-line Python subset, with public root-module API boundaries."""

    def __init__(self):
        self.functions = {}
        self.modules = set()
        self.skipped = 0
        self.parsed = 0
        self.unsupported = 0
        self.limitations = []

    def record_limit(self, path, line, scope, construct):
        self.unsupported += 1
        # Count every occurrence, but bound stored diagnostics and never copy source text.
        if len(self.limitations) < 100:
            self.limitations.append(dict(file=path, line=line, scope=scope[:256], construct=construct))

    def add(self, path, source):
        parts = list(PurePosixPath(path).with_suffix("").parts)
        if not parts or not all(x.isidentifier() for x in parts):
            self.skipped += 1
            return
        if parts[-1] == "__init__":
            parts.pop()
        module = ".".join(parts)
        try:
            tree = ast.parse(source)
        except (ValueError, SyntaxError, RecursionError, OverflowError):
            self.skipped += 1
            return
        self.parsed += 1
        self.modules.add(parts[0] if parts else "")
        bindings = {}
        defs = []
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for a in stmt.names:
                    name = a.name.split(".")[0]
                    bindings[a.asname or name] = a.name if a.asname else name
            elif isinstance(stmt, ast.ImportFrom) and stmt.module and not stmt.level:
                for a in stmt.names:
                    bindings[a.asname or a.name] = stmt.module + "." + a.name
            elif isinstance(stmt, ast.FunctionDef) and not stmt.decorator_list:
                bindings[stmt.name] = module + "." + stmt.name
                defs.append(stmt)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                        bindings.pop(node.id, None)
            elif not isinstance(stmt, ast.Expr):
                self.record_limit(path, stmt.lineno, module, type(stmt).__name__)
        for fn in defs:
            key = module + "." + fn.name
            params = [a.arg for a in fn.args.posonlyargs + fn.args.args]
            local = {k: v for k, v in bindings.items() if k not in params}
            if bindings.get(fn.name) != key or fn.args.vararg or fn.args.kwarg or fn.args.kwonlyargs:
                self.record_limit(path, fn.lineno, key, "UnsupportedSignatureOrBinding")
                continue
            calls = []
            for stmt in fn.body:
                if not isinstance(stmt, (ast.Return, ast.Expr)):
                    self.record_limit(path, stmt.lineno, key, type(stmt).__name__)
                    break
                if isinstance(stmt.value, ast.Call):
                    calls.append(stmt.value)
                if isinstance(stmt, ast.Return):
                    break
            boundary = len(parts) <= 1 and not fn.name.startswith("_") and not module.startswith("_")
            self.functions[key] = (path, fn.lineno, params, local, calls, boundary)

    def trace(self):
        work = deque()
        for key, (_, _, params, _, _, boundary) in self.functions.items():
            if boundary:
                work.append((key, [], dict.fromkeys(params, "public function argument")))
        visited = set()
        paths = []
        while work:
            key, trail, values = work.popleft()
            if key in visited:
                continue
            visited.add(key)
            path, line, _, bindings, calls, _ = self.functions[key]
            trail = trail + [f"{key} ({path}:{line})"]
            if len(trail) > 32:
                self.record_limit(path, line, key, "TraversalLimit")
                continue
            for call in calls:
                callee = qualified(call.func, bindings)
                if callee in self.functions:
                    params = self.functions[callee][2]
                    work.append((callee, trail, FlowTrace.forward(call, params, values)))
                    continue
                match = operation(call, bindings)
                if not match or match[0].split(".")[0] in self.modules:
                    self.record_limit(path, call.lineno, key, "UnsupportedCall")
                    continue
                symbol, arg = match
                paths.append(dict(symbol=symbol, flow=FlowTrace.origin(arg, values),
                                  path=trail + [f"{symbol} ({path}:{call.lineno})"]))
        return paths


def analyze(python):
    files = python["files"]
    if not isinstance(files, dict) or len(files) > 250:
        raise ValueError("Invalid Python source bundle")
    engine = ReachEngine()
    size = 0
    for path, text in sorted(files.items()):
        if (not path.endswith(".py") or len(path) > 512 or not isinstance(text, str)
                or PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts):
            raise ValueError("Invalid Python source entry")
        length = len(text.encode())
        size += length
        if length > 256000 or size > 2000000:
            raise ValueError("Python source budget exceeded")
        engine.add(path, text)
    paths = engine.trace()
    return dict(version=1, digest=digest(files), parsed=engine.parsed,
                skipped=engine.skipped + int(python.get("skipped", 0)),
                unsupported=engine.unsupported, limitations=engine.limitations, paths=paths)


def risk_court(rows, analysis, components):
    """Only a mapped call path can promote a package-only finding."""
    for row in rows:
        ids = {row["id"], *row.get("aliases", [])}
        symbol = next((symbol for package, versions, symbol, aliases in MAPPINGS
                       if row["name"] == package and ids & aliases
                       and SpecifierSet(versions).contains(row["version"])), None)
        row.update(symbol=symbol, reachability="not_checked", dataFlow="not_checked")
        if row.get("reasonCode") == "ADVISORY_NOT_ENRICHED":
            code = "ADVISORY_NOT_ENRICHED"
            reason = "OSV lookup was interrupted. Alias and advisory coverage may be incomplete."
        elif not analysis or not (analysis["parsed"] or analysis["skipped"]):
            code = "SOURCE_CODE_NOT_FOUND"
            reason = "No Python source evidence. Upload a ZIP containing source beside the manifest."
        elif not analysis["parsed"]:
            code = "CALL_GRAPH_INCOMPLETE"
            reason = "All Python files were skipped or failed to parse."
        elif not symbol:
            code = "VULNERABLE_SYMBOL_UNKNOWN"
            reason = "No reviewed affected-operation mapping for this advisory."
        elif sum(c["name"] == row["name"] for c in components) != 1:
            code = "AMBIGUOUS_VERSION"
            reason = "Ambiguous installed version for the mapped operation."
        else:
            hit = next((p for p in analysis["paths"] if p["symbol"] == symbol), None)
            if hit:
                row.update(status="reachable", path=hit["path"].copy(),
                           reachability="static_path", dataFlow=hit["flow"],
                           reasonCode="STATIC_PATH_FOUND", analysisStatus="supported",
                           rationale=f"Static path from a public module function with {hit['flow']}. "
                                     "Runtime invocation and untrusted input are unproven.")
                continue
            row["reachability"] = "inconclusive"
            code = "CALL_GRAPH_INCOMPLETE"
            reason = "No supported path to the mapped operation. Analysis is not exhaustive."
        row.update(reasonCode=code, rationale=reason, analysisStatus="incomplete")
