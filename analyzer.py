from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

SKIP_DIRS = {".git", ".venv", "venv", "env", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache"}

SECRET_NAME_RE = re.compile(
    r"(password|passwd|pwd|secret|api_?key|apikey|token|private_?key|access_?key|auth_?key)", re.IGNORECASE
)
SECRET_VALUE_RE = re.compile(
    r"^(sk-[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abp]-[A-Za-z0-9\-]{10,})$"
)
PLACEHOLDER_VALUES = {"", "none", "null", "changeme", "xxx", "your_token_here", "your-api-key"}

SQL_WRITE_RE = re.compile(
    r"^\s*(DELETE\s+FROM\s+[\w\".`\[\]]+|UPDATE\s+[\w\".`\[\]]+\s+SET\s)", re.IGNORECASE
)
SQL_DROP_RE = re.compile(r"^\s*(DROP\s+(TABLE|DATABASE|SCHEMA)\s+[\w\".`\[\]]+|TRUNCATE\s+TABLE\s+[\w\".`\[\]]+)", re.IGNORECASE)
SQL_START_RE = re.compile(
    r"^\s*(SELECT\s.+\sFROM\s|INSERT\s+INTO\s|UPDATE\s+[\w\".`\[\]]+\s+SET\s|DELETE\s+FROM\s|REPLACE\s+INTO\s)",
    re.IGNORECASE | re.DOTALL,
)
BROAD_EXCEPTIONS = {"Exception", "BaseException"}
TEST_FILE_SKIP_RULES = {
    "SLOP001",
    "SLOP002",
    "SLOP003",
    "SLOP004",
    "SLOP006",
    "SLOP007",
    "SLOP008",
    "SLOP009",
    "SLOP013",
    "SLOP014",
    "SLOP015",
}
SQL_SELECT_RE = re.compile(r"^\s*SELECT\s.+\sFROM\s", re.IGNORECASE | re.DOTALL)
SQL_MODIFY_RE = re.compile(r"^\s*(INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|REPLACE\s+INTO)\b", re.IGNORECASE)
SAFE_SQL_IDENT_RE = re.compile(r"(table|column|schema|placeholder|ident|quote|qn|escape)", re.IGNORECASE)
SECRET_NAME_EXCLUDE_RE = re.compile(r"(url|uri|endpoint|header|type|field|name|path|file|expire|length|size|count|param)", re.IGNORECASE)
WHERE_RE = re.compile(r"\bWHERE\b", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


RULES = {
    "SLOP000": "Файл не разбирается как Python",
    "SLOP001": "Голый except или проглоченное исключение",
    "SLOP002": "Хардкод секрета",
    "SLOP003": "Сравнение с None через == / !=",
    "SLOP004": "Деструктивный SQL без WHERE",
    "SLOP005": "Изменяемое значение аргумента по умолчанию",
    "SLOP006": "Файл открыт без with",
    "SLOP007": "SQL собирается из строк (SQL-инъекция)",
    "SLOP008": "eval/exec",
    "SLOP009": "Недостижимый код",
    "SLOP010": "assert на кортеже (всегда истина)",
    "SLOP011": "Запуск команды через shell=True / os.system",
    "SLOP012": "commit() в try без rollback() в обработчике",
    "SLOP013": "commit() внутри цикла",
    "SLOP014": "SELECT-запрос внутри цикла (N+1)",
    "SLOP015": "Запись в БД через своё соединение без commit()",
}


def _is_test_path(filename: str) -> bool:
    parts = [p.lower() for p in Path(filename).parts]
    name = parts[-1] if parts else ""
    return (
        any(p in {"tests", "test", "testing", "docs_src", "examples", "example"} for p in parts[:-1])
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
    )


def _is_placeholder_join(expr: ast.AST) -> bool:
    if not (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "join" and expr.args):
        return False
    arg = expr.args[0]

    def is_mark(n: ast.AST) -> bool:
        return isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value in {"?", "%s"}

    if isinstance(arg, (ast.GeneratorExp, ast.ListComp)):
        return is_mark(arg.elt)
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mult):
        return any(isinstance(side, (ast.List, ast.Tuple)) and side.elts and is_mark(side.elts[0]) for side in (arg.left, arg.right))
    return False


def _is_safe_sql_part(expr: ast.AST, safe_names: frozenset | set = frozenset()) -> bool:
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, (ast.Tuple, ast.List)):
        return all(_is_safe_sql_part(e, safe_names) for e in expr.elts)
    if _is_placeholder_join(expr):
        return True
    if isinstance(expr, ast.Call):
        func = expr.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
        return bool(SAFE_SQL_IDENT_RE.search(name))
    if isinstance(expr, ast.Name):
        return expr.id in safe_names or bool(SAFE_SQL_IDENT_RE.search(expr.id))
    if isinstance(expr, ast.Attribute):
        return bool(SAFE_SQL_IDENT_RE.search(expr.attr))
    return False

def _sql_text(expr: ast.AST | None) -> str:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "\0" for v in expr.values)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return _sql_text(expr.left)
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
    ):
        return _sql_text(expr.func.value)
    return ""


def _attr_calls(nodes: list, attr: str) -> list[ast.Call]:
    return [
        n
        for stmt in nodes
        for n in ast.walk(stmt)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == attr
    ]


def _looks_like_secret_value(value: str) -> bool:
    v = value.strip()
    if v.lower() in PLACEHOLDER_VALUES or len(v) < 8 or any(ch.isspace() for ch in v):
        return False
    if re.fullmatch(r"[a-z_.\-]+", v) or any(ch in v for ch in "()[]\\|^$"):
        return False
    if v.startswith(("http://", "https://", "/", "./", "$", "%(", "{{", "<")) or v.lower().startswith(("os.environ", "env:")):
        return False
    return True


class _Visitor(ast.NodeVisitor):
    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.findings: list[Finding] = []
        self._with_calls: set[int] = set()
        self.is_test_file = _is_test_path(filename)
        self._loop_depth = 0
        self._safe_names: set[str] = set()

    def _add(self, rule: str, severity: str, node: ast.AST, message: str) -> None:
        self.findings.append(Finding(rule, severity, self.filename, getattr(node, "lineno", 1), message))

    def generic_visit(self, node: ast.AST) -> None:
        for field in ("body", "orelse", "finalbody"):
            stmts = getattr(node, field, None)
            if isinstance(stmts, list):
                self._check_unreachable(stmts)
        super().generic_visit(node)

    def _check_unreachable(self, stmts: list) -> None:
        for i, stmt in enumerate(stmts[:-1]):
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                nxt = stmts[i + 1]
                if isinstance(nxt, ast.Expr) and isinstance(nxt.value, (ast.Yield, ast.YieldFrom)):
                    break
                self._add("SLOP009", "medium", nxt, "Код после return/raise/break/continue никогда не выполнится.")
                break

    def _check_defaults(self, node: ast.AST) -> None:
        args = node.args
        defaults = list(args.defaults) + [d for d in args.kw_defaults if d is not None]
        for d in defaults:
            mutable = isinstance(d, (ast.List, ast.Dict, ast.Set))
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id in {"list", "dict", "set"}:
                mutable = True
            if mutable:
                self._add(
                    "SLOP005",
                    "medium",
                    d,
                    "Изменяемое значение по умолчанию общее для всех вызовов функции. Используйте None и создавайте внутри.",
                )

    def _check_unmanaged_writes(self, node: ast.AST) -> None:
        body = node.body
        if not _attr_calls(body, "connect"):
            return
        writes = [
            c
            for c in _attr_calls(body, "execute") + _attr_calls(body, "executemany")
            if c.args and SQL_MODIFY_RE.match(_sql_text(c.args[0]))
        ]
        if not writes or _attr_calls(body, "commit") or _attr_calls(body, "executescript"):
            return
        if any(isinstance(n, (ast.With, ast.AsyncWith)) for stmt in body for n in ast.walk(stmt)):
            return
        if any(
            (isinstance(n, ast.Attribute) and n.attr in {"autocommit", "isolation_level"})
            or (isinstance(n, ast.keyword) and n.arg in {"autocommit", "isolation_level"})
            for stmt in body
            for n in ast.walk(stmt)
        ):
            return
        self._add(
            "SLOP015",
            "high",
            writes[0],
            "Запись в БД через соединение, открытое в этой функции, но commit() нигде не вызывается: изменения будут потеряны.",
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_defaults(node)
        self._check_unmanaged_writes(node)
        saved, self._loop_depth = self._loop_depth, 0
        self.generic_visit(node)
        self._loop_depth = saved

    def _visit_loop(self, node: ast.AST, head: list) -> None:
        for h in head:
            self.visit(h)
        for field in ("body", "orelse"):
            self._check_unreachable(getattr(node, field))
        self._loop_depth += 1
        for stmt in node.body:
            self.visit(stmt)
        self._loop_depth -= 1
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_For(self, node: ast.For) -> None:
        self._visit_loop(node, [node.target, node.iter])

    visit_AsyncFor = visit_For

    def visit_While(self, node: ast.While) -> None:
        self._visit_loop(node, [node.test])

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._check_defaults(node)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        reraises = any(
            isinstance(n, ast.Raise)
            or (
                isinstance(n, ast.Call)
                and (
                    (isinstance(n.func, ast.Attribute) and n.func.attr == "safe_reraise")
                    or (isinstance(n.func, ast.Name) and n.func.id == "safe_reraise")
                )
            )
            for stmt in node.body
            for n in ast.walk(stmt)
        )
        if node.type is None and not reraises:
            self._add("SLOP001", "high", node, "Голый except ловит всё, включая KeyboardInterrupt и SystemExit.")
        broad = node.type is None or any(
            isinstance(t, ast.Name) and t.id in BROAD_EXCEPTIONS
            for t in (node.type.elts if isinstance(node.type, ast.Tuple) else [node.type])
        )
        swallowed = broad and all(
            isinstance(s, (ast.Pass, ast.Continue))
            or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis)
            for s in node.body
        )
        if swallowed:
            self._add("SLOP001", "high", node, "Исключение проглочено без логирования и обработки: ошибка пройдёт молча.")
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        def calls(nodes: list, attr: str) -> bool:
            return any(
                isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == attr
                for stmt in nodes
                for n in ast.walk(stmt)
            )

        def is_broad(h: ast.ExceptHandler) -> bool:
            types = h.type.elts if isinstance(h.type, ast.Tuple) else [h.type]
            return h.type is None or any(isinstance(t, ast.Name) and t.id in BROAD_EXCEPTIONS for t in types)

        if any(is_broad(h) for h in node.handlers) and calls(node.body, "commit"):
            handler_stmts = [s for h in node.handlers for s in h.body] + list(node.finalbody)
            if not calls(handler_stmts, "rollback"):
                self._add(
                    "SLOP012",
                    "high",
                    node,
                    "commit() внутри try, но в except нет rollback(): при ошибке транзакция останется в неконсистентном состоянии.",
                )
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        if isinstance(node.value, ast.Call):
            self._with_calls.add(id(node.value))
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                self._with_calls.add(id(item.context_expr))
        self.generic_visit(node)

    visit_AsyncWith = visit_With

    def visit_Compare(self, node: ast.Compare) -> None:
        operands = [node.left, *node.comparators]
        for i, op in enumerate(node.ops):
            if isinstance(op, (ast.Eq, ast.NotEq)):
                pair = (operands[i], operands[i + 1])
                other = pair[1] if isinstance(pair[0], ast.Constant) else pair[0]
                if any(isinstance(p, ast.Constant) and p.value is None for p in pair) and isinstance(other, ast.Name):
                    self._add("SLOP003", "low", node, "Сравнение с None нужно делать через `is None` / `is not None`.")
                    break
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        if isinstance(node.test, ast.Tuple) and node.test.elts:
            self._add("SLOP010", "high", node, "assert (условие, сообщение) — непустой кортеж, проверка всегда проходит.")
        self.generic_visit(node)

    def _check_secret_target(self, target: ast.AST, value: ast.AST | None, node: ast.AST) -> None:
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return
        name = None
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr
        elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and isinstance(
            target.slice.value, str
        ):
            name = target.slice.value
        if (
            name
            and not self.is_test_file
            and SECRET_NAME_RE.search(name)
            and not SECRET_NAME_EXCLUDE_RE.search(name)
            and _looks_like_secret_value(value.value)
        ):
            self._add(
                "SLOP002",
                "critical",
                node,
                f"Секрет «{name}» зашит в код. Храните в переменных окружения или менеджере секретов.",
            )

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_placeholder_join(node.value):
            self._safe_names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        for t in node.targets:
            self._check_secret_target(t, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._check_secret_target(node.target, node.value, node)
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                self._check_secret_target(ast.Name(id=k.value), v, k)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in {"eval", "exec"}:
                self._add("SLOP008", "high", node, f"{func.id}() выполняет произвольный код: риск удалённого выполнения.")
            if func.id == "open" and id(node) not in self._with_calls:
                self._add("SLOP006", "medium", node, "open() без with: файл может остаться незакрытым при ошибке.")
        if isinstance(func, ast.Attribute) and self._loop_depth > 0:
            if func.attr == "commit" and not node.args and not node.keywords:
                self._add(
                    "SLOP013",
                    "medium",
                    node,
                    "commit() на каждой итерации цикла: медленно и нет атомарности. Делайте один commit после цикла или пакетами.",
                )
            if func.attr == "execute" and node.args and SQL_SELECT_RE.match(_sql_text(node.args[0])):
                self._add(
                    "SLOP014",
                    "medium",
                    node,
                    "SELECT-запрос внутри цикла (N+1): один запрос на каждую итерацию. Загрузите данные одним запросом (JOIN / IN).",
                )
        if isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Name) and func.value.id == "os" and func.attr in {"system", "popen"}:
                self._add("SLOP011", "high", node, f"os.{func.attr}() запускает команду через shell: риск инъекции.")
            if isinstance(func.value, ast.Name) and func.value.id == "subprocess":
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self._add("SLOP011", "high", node, "subprocess с shell=True: риск инъекции команд.")
            if (
                func.attr == "format"
                and isinstance(func.value, ast.Constant)
                and isinstance(func.value.value, str)
                and SQL_START_RE.match(func.value.value)
                and not all(_is_safe_sql_part(a, self._safe_names) for a in [*node.args, *(k.value for k in node.keywords)])
            ):
                self._add("SLOP007", "critical", node, "SQL собран через .format(): используйте параметризованные запросы.")
        for kw in node.keywords:
            if kw.arg:
                self._check_secret_target(ast.Name(id=kw.arg), kw.value, kw.value)
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, (ast.Add, ast.Mod)):
            left = node.left
            while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
                left = left.left
            if isinstance(left, ast.Constant) and isinstance(left.value, str) and SQL_START_RE.match(left.value):
                if not _is_safe_sql_part(node.right, self._safe_names):
                    self._add(
                        "SLOP007",
                        "critical",
                        node,
                        "SQL собран конкатенацией/форматированием строк: используйте параметризованные запросы.",
                    )
        self.generic_visit(node)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        text = "".join(v.value if isinstance(v, ast.Constant) else "\0" for v in node.values)
        all_safe = all(_is_safe_sql_part(v.value, self._safe_names) for v in node.values if isinstance(v, ast.FormattedValue))
        if SQL_START_RE.match(text) and "\0" in text and not all_safe:
            self._add("SLOP007", "critical", node, "SQL собран через f-строку: используйте параметризованные запросы.")
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                self.visit(v)

    def visit_Constant(self, node: ast.Constant) -> None:
        value = node.value
        if not isinstance(value, str):
            return
        if SECRET_VALUE_RE.match(value.strip()):
            self._add("SLOP002", "critical", node, "Строка похожа на реальный ключ/токен. Уберите из кода и отзовите ключ.")
        if SQL_WRITE_RE.match(value) and not WHERE_RE.search(value):
            self._add(
                "SLOP004",
                "critical",
                node,
                "DELETE/UPDATE без WHERE затронет все строки таблицы.",
            )
        elif SQL_DROP_RE.match(value):
            self._add("SLOP004", "critical", node, "DROP/TRUNCATE в коде приложения уничтожит данные.")


def _noslop_lines(source: str) -> set[int]:
    return {i for i, line in enumerate(source.splitlines(), 1) if "noslop" in line}


def analyze_source(source: str, filename: str = "<string>") -> list[Finding]:
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as e:
        return [Finding("SLOP000", "critical", filename, e.lineno or 1, f"Синтаксическая ошибка: {e.msg}")]
    visitor = _Visitor(filename)
    visitor.visit(tree)
    ignored = _noslop_lines(source)
    lines = source.splitlines()
    noqa_b006 = {
        i for i, line in enumerate(lines, 1) if "noqa" in line and re.search(r"noqa(:\s*[A-Za-z0-9, ]*B006|\s*$)", line)
    }
    seen: set[tuple] = set()
    result: list[Finding] = []
    for f in sorted(visitor.findings, key=lambda f: (f.line, f.rule)):
        if visitor.is_test_file and f.rule in TEST_FILE_SKIP_RULES:
            continue
        key = (f.rule, f.line, f.message)
        if f.line in ignored or key in seen or (f.rule == "SLOP005" and f.line in noqa_b006):
            continue
        seen.add(key)
        result.append(f)
    return result


def analyze_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    return analyze_source(p.read_text(encoding="utf-8-sig", errors="replace"), str(p))


def iter_python_files(paths: list[str]):
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            yield p
        elif p.is_dir():
            for f in sorted(p.rglob("*.py")):
                if not SKIP_DIRS.intersection(f.parts):
                    yield f


def analyze_paths(paths: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for f in iter_python_files(paths):
        findings.extend(analyze_file(f))
    return findings


def format_text(findings: list[Finding]) -> str:
    if not findings:
        return "Проблем не найдено."
    lines = []
    for f in sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line)):
        lines.append(f"[{f.severity.upper():8}] {f.file}:{f.line}  {f.rule}  {f.message}")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    summary = ", ".join(f"{s}: {n}" for s, n in sorted(counts.items(), key=lambda x: -SEVERITY_ORDER[x[0]]) if n)
    lines.append("")
    lines.append(f"Итого: {len(findings)} ({summary})")
    return "\n".join(lines)


def format_json(findings: list[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=2)


GITHUB_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "notice"}


def _gh_escape(value: str, prop: bool = False) -> str:
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        value = value.replace(":", "%3A").replace(",", "%2C")
    return value


def format_github(findings: list[Finding]) -> str:
    lines = []
    for f in sorted(findings, key=lambda f: (f.file, f.line, f.rule)):
        level = GITHUB_LEVELS[f.severity]
        title = _gh_escape(f"Anti-Slop {f.rule} ({f.severity})", prop=True)
        file = _gh_escape(Path(f.file).as_posix(), prop=True)
        lines.append(f"::{level} file={file},line={f.line},title={title}::{_gh_escape(f.message)}")
    return "\n".join(lines)


def format_markdown(findings: list[Finding]) -> str:
    if not findings:
        return "## Anti-Slop\n\nПроблем не найдено.\n"
    rows = ["## Anti-Slop", "", f"Найдено проблем: **{len(findings)}**", "", "| Серьёзность | Файл | Строка | Правило | Описание |", "|---|---|---|---|---|"]
    for f in sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line)):
        msg = f.message.replace("|", "\\|")
        rows.append(f"| {f.severity} | `{Path(f.file).as_posix()}` | {f.line} | {f.rule} | {msg} |")
    return "\n".join(rows) + "\n"


def should_block(findings: list[Finding], fail_on: str = "high") -> bool:
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)


CONFIG_NAME = ".antislop.json"
CONFIG_KEYS = {"ignore", "fail_on", "exclude", "per_path_ignore", "warn_only"}


def find_config(start: Path | None = None) -> Path | None:
    cur = (start or Path.cwd()).resolve()
    for d in [cur, *cur.parents]:
        candidate = d / CONFIG_NAME
        if candidate.is_file():
            return candidate
    return None


def load_config(path: str | Path | None = None) -> dict:
    p = Path(path) if path else find_config()
    if p is None:
        return {}
    try:
        cfg = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ValueError(f"Не удалось прочитать {p}: {e}") from e
    if not isinstance(cfg, dict):
        raise ValueError(f"{p}: ожидается JSON-объект")
    unknown = set(cfg) - CONFIG_KEYS
    if unknown:
        raise ValueError(f"{p}: неизвестные ключи: {', '.join(sorted(unknown))}")
    if "fail_on" in cfg and cfg["fail_on"] not in SEVERITY_ORDER:
        raise ValueError(f"{p}: fail_on должен быть одним из {', '.join(SEVERITY_ORDER)}")
    for key in ("ignore", "exclude"):
        if key in cfg and not (isinstance(cfg[key], list) and all(isinstance(x, str) for x in cfg[key])):
            raise ValueError(f"{p}: {key} должен быть списком строк")
    if "per_path_ignore" in cfg:
        ppi = cfg["per_path_ignore"]
        if not (isinstance(ppi, dict) and all(isinstance(v, list) for v in ppi.values())):
            raise ValueError(f"{p}: per_path_ignore должен быть объектом вида {{\"glob\": [\"SLOP001\"]}}")
    return cfg


def _path_matches(path: str, pattern: str) -> bool:
    posix = Path(path).as_posix()
    pat = pattern.replace("\\", "/")
    return fnmatch.fnmatch(posix, pat) or fnmatch.fnmatch(posix, "*/" + pat) or fnmatch.fnmatch(Path(posix).name, pat)


def apply_config(findings: list[Finding], cfg: dict, extra_ignore: set[str] | None = None) -> list[Finding]:
    ignore = {r.upper() for r in cfg.get("ignore", [])} | (extra_ignore or set())
    exclude = cfg.get("exclude", [])
    per_path = {k: {r.upper() for r in v} for k, v in cfg.get("per_path_ignore", {}).items()}
    result = []
    for f in findings:
        if f.rule in ignore or any(_path_matches(f.file, pat) for pat in exclude):
            continue
        if any(f.rule in rules and _path_matches(f.file, pat) for pat, rules in per_path.items()):
            continue
        result.append(f)
    return result


def parse_unified_diff(text: str) -> dict[str, set[int]]:
    changed: dict[str, set[int]] = {}
    current: str | None = None
    new_line = 0
    for line in text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].split("\t")[0].strip()
            if target == "/dev/null":
                current = None
            else:
                current = target[2:] if target.startswith("b/") else target
                changed.setdefault(current, set())
        elif line.startswith("@@") and current is not None:
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            new_line = int(m.group(1)) if m else 0
        elif current is not None and new_line:
            if line.startswith("+") and not line.startswith("+++"):
                changed[current].add(new_line)
                new_line += 1
            elif line.startswith("-"):
                continue
            elif line.startswith("\\"):
                continue
            else:
                new_line += 1
    return changed


def analyze_diff(diff_text: str, root: str | Path = ".") -> list[Finding]:
    changed = parse_unified_diff(diff_text)
    root_path = Path(root)
    findings: list[Finding] = []
    for rel, lines in sorted(changed.items()):
        if not rel.endswith(".py") or not lines:
            continue
        path = root_path / rel
        if not path.is_file():
            continue
        for f in analyze_file(path):
            if f.rule == "SLOP000" or f.line in lines:
                findings.append(Finding(f.rule, f.severity, rel, f.line, f.message))
    return findings


def git_diff(base: str, root: str | Path = ".") -> str:
    proc = subprocess.run(
        ["git", "diff", "-U0", "--no-color", base],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git diff завершился с ошибкой")
    return proc.stdout


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Анти-Слоп: поиск типичных ошибок ИИ-кода")
    parser.add_argument("paths", nargs="*", help="файлы или каталоги (не нужны с --diff / --base)")
    parser.add_argument("--json", action="store_true", help="вывод в JSON (то же, что --format json)")
    parser.add_argument("--format", choices=["text", "json", "github"], default="text", help="формат вывода; github — аннотации для GitHub Actions")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None, help="порог для кода возврата 1 (по умолчанию high)")
    parser.add_argument("--ignore", default="", help="правила через запятую, которые отключить (whitelist), например SLOP003,SLOP006")
    parser.add_argument("--config", default=None, help=f"путь к конфигу (по умолчанию ищется {CONFIG_NAME} вверх от текущей папки)")
    parser.add_argument("--warn-only", action="store_true", help="только предупреждать, всегда код возврата 0")
    parser.add_argument("--diff", default=None, help="unified diff из файла или '-' (stdin): проверять только добавленные строки")
    parser.add_argument("--base", default=None, help="git-ревизия для diff, например origin/main...HEAD: проверять только изменённые строки")
    parser.add_argument("--root", default=".", help="корень репозитория для режима diff")
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except ValueError as e:
        print(f"Ошибка конфигурации: {e}", file=sys.stderr)
        return 2

    if args.diff is not None or args.base is not None:
        try:
            if args.base is not None:
                diff_text = git_diff(args.base, args.root)
            elif args.diff == "-":
                diff_text = sys.stdin.read()
            else:
                diff_text = Path(args.diff).read_text(encoding="utf-8", errors="replace")
        except (OSError, RuntimeError) as e:
            print(f"Ошибка получения diff: {e}", file=sys.stderr)
            return 2
        findings = analyze_diff(diff_text, args.root)
    elif args.paths:
        findings = analyze_paths(args.paths)
    else:
        parser.error("нужны пути к файлам или --diff / --base")

    extra = {r.strip().upper() for r in args.ignore.split(",") if r.strip()}
    findings = apply_config(findings, cfg, extra)
    fmt = "json" if args.json else args.format
    if fmt == "json":
        print(format_json(findings))
    elif fmt == "github":
        out = format_github(findings)
        if out:
            print(out)
        print(format_text(findings))
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(format_markdown(findings))
    else:
        print(format_text(findings))
    fail_on = args.fail_on or cfg.get("fail_on", "high")
    if args.warn_only or cfg.get("warn_only", False):
        return 0
    return 1 if should_block(findings, fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())