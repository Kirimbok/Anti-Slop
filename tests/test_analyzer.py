import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import analyzer  # noqa: E402


def rules(source: str) -> set[str]:
    return {f.rule for f in analyzer.analyze_source(source)}


class RuleTests(unittest.TestCase):
    def test_syntax_error(self):
        self.assertEqual(rules("def ("), {"SLOP000"})

    def test_bare_except(self):
        self.assertIn("SLOP001", rules("try:\n    x = 1\nexcept:\n    print(1)\n"))

    def test_swallowed_exception(self):
        self.assertIn("SLOP001", rules("try:\n    x = 1\nexcept Exception:\n    pass\n"))

    def test_specific_swallowed_exception_ok(self):
        self.assertNotIn("SLOP001", rules("try:\n    import x\nexcept ImportError:\n    pass\n"))

    def test_handled_exception_ok(self):
        self.assertNotIn("SLOP001", rules("try:\n    x = 1\nexcept ValueError:\n    raise\n"))

    def test_hardcoded_secret(self):
        self.assertIn("SLOP002", rules('api_key = "abcd1234efgh"\n'))
        self.assertIn("SLOP002", rules('connect(password="hunter2hunter2")\n'))
        self.assertIn("SLOP002", rules('x = "AKIAABCDEFGHIJKLMNOP"\n'))

    def test_secret_false_positives_ok(self):
        self.assertNotIn("SLOP002", rules('client.get("/x", headers={"X-Token": "invalid"})\n'))
        self.assertNotIn("SLOP002", rules('f(tokenUrl="/api/oauth/token")\n'))
        self.assertNotIn("SLOP002", rules('password = "secret"\n'))

    def test_secret_identifier_like_ok(self):
        self.assertNotIn("SLOP002", rules("_DEFAULT_TOKEN = \"_sa_default\"\n"))
        self.assertNotIn("SLOP002", rules("PREFIX_TOKEN = \"django-insecure-\"\n"))
        self.assertIn("SLOP002", rules("password = \"Hunter2-Hunter2\"\n"))

    def test_secret_in_test_file_ok(self):
        src = 'password = "hunter2hunter2"\n'
        self.assertEqual(analyzer.analyze_source(src, "tests/test_auth.py"), [])
        self.assertTrue(analyzer.analyze_source(src, "app/auth.py"))

    def test_sql_noise_skipped_in_test_files(self):
        src = "def t(c):\n    c.execute(\"DROP TABLE x\")\n    c.execute(\"DELETE FROM x\")\n"
        self.assertEqual(analyzer.analyze_source(src, "tests/test_db.py"), [])
        self.assertTrue(analyzer.analyze_source(src, "app/db.py"))

    def test_secret_from_env_ok(self):
        self.assertNotIn("SLOP002", rules('import os\npassword = os.environ["PW"]\n'))

    def test_eq_none_orm_ok(self):
        self.assertNotIn("SLOP003", rules("q = User.name == None\n"))
        self.assertNotIn("SLOP003", rules("q = self.col != None\n"))

    def test_bare_except_reraise_ok(self):
        self.assertNotIn("SLOP001", rules("try:\n    x = 1\nexcept:\n    cleanup()\n    raise\n"))
        self.assertNotIn("SLOP001", rules("try:\n    x = 1\nexcept:\n    with util.safe_reraise():\n        cleanup()\n"))

    def test_eq_none(self):
        self.assertIn("SLOP003", rules("x = 1\nif x == None:\n    pass\n"))
        self.assertNotIn("SLOP003", rules("x = 1\nif x is None:\n    pass\n"))

    def test_delete_without_where(self):
        self.assertIn("SLOP004", rules('q = "DELETE FROM users"\n'))
        self.assertIn("SLOP004", rules('q = "UPDATE t SET a = 1"\n'))
        self.assertIn("SLOP004", rules('q = "DROP TABLE users"\n'))

    def test_prose_is_not_sql(self):
        self.assertNotIn("SLOP004", rules('x = {"summary": "Update Item"}\n'))
        self.assertNotIn("SLOP004", rules('c = "update-outdated"\n'))
        self.assertNotIn("SLOP007", rules('def f(n):\n    return "Select the item " + n\n'))

    def test_delete_with_where_ok(self):
        self.assertNotIn("SLOP004", rules('q = "DELETE FROM users WHERE id = ?"\n'))

    def test_mutable_default(self):
        self.assertIn("SLOP005", rules("def f(a=[]):\n    return a\n"))
        self.assertIn("SLOP005", rules("def f(a=dict()):\n    return a\n"))
        self.assertNotIn("SLOP005", rules("def f(a=None):\n    return a\n"))

    def test_open_returned_ok(self):
        self.assertNotIn("SLOP006", rules("def f(p):\n    return open(p)\n"))

    def test_open_without_with(self):
        self.assertIn("SLOP006", rules("f = open('a')\n"))
        self.assertNotIn("SLOP006", rules("with open('a') as f:\n    pass\n"))

    def test_sql_injection_fstring(self):
        self.assertIn("SLOP007", rules('def f(c, n):\n    c.execute(f"SELECT * FROM t WHERE n = {n}")\n'))

    def test_sql_injection_concat(self):
        self.assertIn("SLOP007", rules('def f(c, n):\n    c.execute("SELECT * FROM t WHERE n = " + n)\n'))

    def test_sql_injection_format(self):
        self.assertIn("SLOP007", rules('def f(c, n):\n    c.execute("SELECT * FROM t WHERE n = {}".format(n))\n'))

    def test_sql_identifiers_ok(self):
        self.assertNotIn("SLOP007", rules("def f(c, table):\n    c.execute(\"DELETE FROM %s WHERE id = 1\" % table)\n"))
        self.assertNotIn("SLOP007", rules("def f(c, ops, t):\n    c.execute(\"SELECT * FROM %s LIMIT 1\" % ops.quote_name(t))\n"))
        self.assertNotIn("SLOP007", rules("def f(c, table_name):\n    c.execute(f\"SELECT * FROM {table_name}\")\n"))
        self.assertIn("SLOP007", rules("def f(c, table, n):\n    c.execute(\"SELECT * FROM %s WHERE n = %s\" % (table, n))\n"))

    def test_placeholder_join_ok(self):
        src1 = "def f(c, ids):\n    marks = \",\".join(\"?\" for _ in ids)\n    c.execute(f\"SELECT * FROM t WHERE id IN ({marks})\", ids)\n"
        src2 = "def f(c, ids):\n    marks = \",\".join([\"%s\"] * len(ids))\n    c.execute(\"SELECT * FROM t WHERE id IN (%s)\" % marks, ids)\n"
        src3 = "def f(c, ids):\n    marks = \",\".join(ids)\n    c.execute(f\"SELECT * FROM t WHERE id IN ({marks})\")\n"
        self.assertNotIn("SLOP007", rules(src1))
        self.assertNotIn("SLOP007", rules(src2))
        self.assertIn("SLOP007", rules(src3))

    def test_parametrized_sql_ok(self):
        self.assertNotIn("SLOP007", rules('def f(c, n):\n    c.execute("SELECT * FROM t WHERE n = ?", (n,))\n'))

    def test_eval(self):
        self.assertIn("SLOP008", rules("eval('1')\n"))

    def test_unreachable(self):
        self.assertIn("SLOP009", rules("def f():\n    return 1\n    print(2)\n"))

    def test_yield_after_raise_idiom_ok(self):
        self.assertNotIn("SLOP009", rules("def f():\n    raise ValueError\n    yield\n"))

    def test_noqa_b006(self):
        self.assertNotIn("SLOP005", rules("def f(a=[]):  # noqa: B006\n    return a\n"))

    def test_assert_tuple(self):
        self.assertIn("SLOP010", rules("assert (1 == 1, 'msg')\n"))
        self.assertNotIn("SLOP010", rules("assert 1 == 1, 'msg'\n"))

    def test_shell(self):
        self.assertIn("SLOP011", rules("import os\nos.system('ls')\n"))
        self.assertIn("SLOP011", rules("import subprocess\nsubprocess.run('ls', shell=True)\n"))
        self.assertNotIn("SLOP011", rules("import subprocess\nsubprocess.run(['ls'])\n"))

    def test_commit_without_rollback(self):
        src = "def f(c):\n    try:\n        c.commit()\n    except Exception:\n        raise\n"
        self.assertIn("SLOP012", rules(src))

    def test_commit_specific_handler_ok(self):
        src = "def f(c):\n    try:\n        c.commit()\n    except KeyError:\n        raise\n"
        self.assertNotIn("SLOP012", rules(src))

    def test_commit_with_rollback_ok(self):
        src = "def f(c):\n    try:\n        c.commit()\n    except Exception:\n        c.rollback()\n        raise\n"
        self.assertNotIn("SLOP012", rules(src))

    def test_noslop_comment(self):
        self.assertEqual(rules("x = 1\nif x == None:  # noslop\n    pass\n"), set())


class SampleTests(unittest.TestCase):
    def test_bad_sample_catches_everything(self):
        found = {f.rule for f in analyzer.analyze_file(ROOT / "samples" / "bad_db.py")}
        expected = {f"SLOP{i:03d}" for i in range(1, 13)}
        self.assertEqual(expected - found, set())

    def test_good_sample_is_clean(self):
        self.assertEqual(analyzer.analyze_file(ROOT / "samples" / "good_db.py"), [])


class ReportTests(unittest.TestCase):
    def test_should_block(self):
        findings = analyzer.analyze_source('q = "DELETE FROM users"\n')
        self.assertTrue(analyzer.should_block(findings, "high"))
        low = analyzer.analyze_source("x = 1\nif x == None:\n    pass\n")
        self.assertFalse(analyzer.should_block(low, "high"))

    def test_text_report(self):
        text = analyzer.format_text(analyzer.analyze_source('q = "DELETE FROM users"\n', "a.py"))
        self.assertIn("a.py:1", text)
        self.assertIn("SLOP004", text)

    def test_cli_ignore(self):
        code = analyzer.main([str(ROOT / "samples" / "bad_db.py"), "--ignore", ",".join(f"SLOP{i:03d}" for i in range(1, 13))])
        self.assertEqual(code, 0)


class EncodingTests(unittest.TestCase):
    def test_bom_file_is_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "a.py"
            p.write_bytes(b"\xef\xbb\xbf" + b"x = 1\n")
            self.assertEqual(analyzer.analyze_file(p), [])


class ConfigTests(unittest.TestCase):
    def _write(self, tmp, name, text):
        p = Path(tmp) / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def test_load_valid_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, ".antislop.json", '{"ignore": ["SLOP003"], "fail_on": "critical"}')
            self.assertEqual(analyzer.load_config(p)["fail_on"], "critical")

    def test_unknown_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, ".antislop.json", '{"ignor": []}')
            with self.assertRaises(ValueError):
                analyzer.load_config(p)

    def test_bad_json_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, ".antislop.json", "{oops")
            with self.assertRaises(ValueError):
                analyzer.load_config(p)

    def test_ignore_and_exclude(self):
        findings = analyzer.analyze_source('q = "DELETE FROM users"\nx = 1\nif x == None:\n    pass\n', "app/db.py")
        self.assertEqual({f.rule for f in analyzer.apply_config(findings, {"ignore": ["slop004"]})}, {"SLOP003"})
        self.assertEqual(analyzer.apply_config(findings, {"exclude": ["app/*"]}), [])
        self.assertEqual(analyzer.apply_config(findings, {"exclude": ["db.py"]}), [])

    def test_per_path_ignore(self):
        findings = analyzer.analyze_source('q = "DELETE FROM users"\n', "migrations/001.py")
        cfg = {"per_path_ignore": {"migrations/*": ["SLOP004"]}}
        self.assertEqual(analyzer.apply_config(findings, cfg), [])
        other = analyzer.analyze_source('q = "DELETE FROM users"\n', "app/db.py")
        self.assertTrue(analyzer.apply_config(other, cfg))

    def test_cli_uses_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = self._write(tmp, "a.py", 'q = "DELETE FROM users"\n')
            cfg = self._write(tmp, ".antislop.json", '{"ignore": ["SLOP004"]}')
            self.assertEqual(analyzer.main([str(src), "--config", str(cfg)]), 0)
            self.assertEqual(analyzer.main([str(src), "--config", str(Path(tmp) / "none.json")]), 2)

    def test_warn_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = self._write(tmp, "a.py", 'q = "DELETE FROM users"\n')
            self.assertEqual(analyzer.main([str(src)]), 1)
            self.assertEqual(analyzer.main([str(src), "--warn-only"]), 0)


DIFF = """diff --git a/app/db.py b/app/db.py
index 111..222 100644
--- a/app/db.py
+++ b/app/db.py
@@ -1,0 +2,2 @@
+x = 1
+q = "DELETE FROM users"
@@ -10 +12 @@
-old
+if x == None:
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-a
+b
diff --git a/gone.py b/gone.py
--- a/gone.py
+++ /dev/null
@@ -1 +0,0 @@
-q = "DELETE FROM users"
"""


class DiffTests(unittest.TestCase):
    def test_parse_diff(self):
        changed = analyzer.parse_unified_diff(DIFF)
        self.assertEqual(changed["app/db.py"], {2, 3, 12})
        self.assertEqual(changed["README.md"], {1})
        self.assertNotIn("gone.py", changed)

    def test_only_changed_lines_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app" / "db.py"
            p.parent.mkdir()
            lines = ['q_old = "DELETE FROM legacy"', "x = 1", 'q = "DELETE FROM users"'] + ["pass"] * 8 + ["if x == None:", "    pass"]
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            findings = analyzer.analyze_diff(DIFF, tmp)
            self.assertEqual({(f.rule, f.line) for f in findings}, {("SLOP004", 3), ("SLOP003", 12)})
            self.assertTrue(all(f.file == "app/db.py" for f in findings))

    def test_cli_diff_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app" / "db.py"
            p.parent.mkdir()
            p.write_text("\n".join(["pass", "x = 1", 'q = "DELETE FROM users"']) + "\n", encoding="utf-8")
            d = Path(tmp) / "pr.diff"
            d.write_text(DIFF, encoding="utf-8")
            self.assertEqual(analyzer.main(["--diff", str(d), "--root", tmp]), 1)
            self.assertEqual(analyzer.main(["--diff", str(d), "--root", tmp, "--ignore", "SLOP004"]), 0)

class CorpusTests(unittest.TestCase):
    def test_corpus_files(self):
        files = sorted((ROOT / "samples" / "ai_corpus").glob("*.py"))
        self.assertGreaterEqual(len(files), 10)
        for path in files:
            header = path.read_text(encoding="utf-8").splitlines()[0]
            self.assertTrue(header.startswith("# expect:"), path.name)
            value = header.split(":", 1)[1].strip()
            expected = set() if value == "none" else {r.strip() for r in value.split(",")}
            found = {f.rule for f in analyzer.analyze_file(path)}
            with self.subTest(file=path.name):
                self.assertEqual(found, expected)


class NewRuleTests(unittest.TestCase):
    def test_commit_in_loop(self):
        self.assertIn("SLOP013", rules("def f(c, rows):\n    for r in rows:\n        c.commit()\n"))
        self.assertIn("SLOP013", rules("def f(c):\n    while True:\n        c.commit()\n"))
        self.assertNotIn("SLOP013", rules("def f(c, rows):\n    for r in rows:\n        pass\n    c.commit()\n"))

    def test_commit_in_nested_function_not_in_loop(self):
        src = "def f(c, rows):\n    for r in rows:\n        def g():\n            c.commit()\n"
        self.assertNotIn("SLOP013", rules(src))

    def test_select_in_loop(self):
        src = "def f(c, ids):\n    for i in ids:\n        c.execute(\"SELECT * FROM t WHERE id = ?\", (i,))\n"
        self.assertIn("SLOP014", rules(src))

    def test_select_in_loop_header_ok(self):
        src = "def f(c):\n    for r in c.execute(\"SELECT * FROM t\"):\n        print(r)\n"
        self.assertNotIn("SLOP014", rules(src))

    def test_insert_in_loop_not_n_plus_one(self):
        src = "def f(c, ids):\n    for i in ids:\n        c.execute(\"INSERT INTO t (id) VALUES (?)\", (i,))\n"
        self.assertNotIn("SLOP014", rules(src))

    def test_write_without_commit(self):
        src = "import sqlite3\n\ndef f():\n    c = sqlite3.connect(\"a.db\")\n    c.execute(\"INSERT INTO t (a) VALUES (1)\")\n"
        self.assertIn("SLOP015", rules(src))

    def test_write_with_commit_or_with_ok(self):
        ok1 = "import sqlite3\n\ndef f():\n    c = sqlite3.connect(\"a.db\")\n    c.execute(\"INSERT INTO t (a) VALUES (1)\")\n    c.commit()\n"
        ok2 = "import sqlite3\n\ndef f():\n    with sqlite3.connect(\"a.db\") as c:\n        c.execute(\"INSERT INTO t (a) VALUES (1)\")\n"
        ok3 = "import sqlite3\n\ndef f():\n    c = sqlite3.connect(\"a.db\", isolation_level=None)\n    c.execute(\"INSERT INTO t (a) VALUES (1)\")\n"
        for src in (ok1, ok2, ok3):
            self.assertNotIn("SLOP015", rules(src))

    def test_write_on_passed_connection_ok(self):
        self.assertNotIn("SLOP015", rules("def f(c):\n    c.execute(\"INSERT INTO t (a) VALUES (1)\")\n"))

    def test_new_rules_skipped_in_tests(self):
        src = "def t(c, rows):\n    for r in rows:\n        c.commit()\n"
        self.assertEqual(analyzer.analyze_source(src, "tests/test_x.py"), [])

class GithubFormatTests(unittest.TestCase):
    def test_annotation_format(self):
        findings = analyzer.analyze_source('q = "DELETE FROM users"\n', "app\\db.py")
        out = analyzer.format_github(findings)
        self.assertTrue(out.startswith("::error file=app/db.py,line=1,title=Anti-Slop SLOP004"))
        self.assertNotIn("\n", out)

    def test_levels(self):
        findings = analyzer.analyze_source("x = 1\nif x == None:\n    pass\n", "a.py")
        self.assertTrue(analyzer.format_github(findings).startswith("::notice "))

    def test_escape(self):
        self.assertEqual(analyzer._gh_escape("a%b\nc"), "a%25b%0Ac")
        self.assertEqual(analyzer._gh_escape("a:b,c", prop=True), "a%3Ab%2Cc")

    def test_markdown_summary(self):
        findings = analyzer.analyze_source('q = "DELETE FROM users"\n', "a.py")
        md = analyzer.format_markdown(findings)
        self.assertIn("| critical | `a.py` | 1 | SLOP004 |", md)
        self.assertIn("Проблем не найдено", analyzer.format_markdown([]))

    def test_cli_github_writes_summary(self):
        import io
        import os
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "a.py"
            src.write_text('q = "DELETE FROM users"\n', encoding="utf-8")
            summary = Path(tmp) / "summary.md"
            os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = analyzer.main([str(src), "--format", "github"])
            finally:
                del os.environ["GITHUB_STEP_SUMMARY"]
            self.assertEqual(code, 1)
            self.assertIn("::error file=", buf.getvalue())
            self.assertIn("SLOP004", summary.read_text(encoding="utf-8"))

if __name__ == "__main__":
    unittest.main()
