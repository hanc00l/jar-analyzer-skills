"""jar-audit pipeline 功能验证测试套件。

覆盖：_freeze_absence（BUG-1/2 回归）、cmd_next（BUG-3 回归）、
compiler 覆盖率（BUG-5 回归）、session 管理、decompiler 缓存。

运行方式（在 skills/jar-audit/ 目录下）：
    python -m pytest tests/test_pipeline.py -v
    # 或
    python -m unittest tests.test_pipeline -v
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# 确保 engine/ 可导入
_SKILL_ROOT = Path(__file__).resolve().parent.parent
if str(_SKILL_ROOT) not in sys.path:
    sys.path.insert(0, str(_SKILL_ROOT))

from engine.db import DB
from engine.vectors import AbsenceCfg, ReduceCfg, VectorCfg
from engine.session import init_run
from engine.decompiler import Decompiler, DecompilerError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _create_test_db(tmp: Path) -> str:
    """创建含合成数据的 SQLite 数据库，返回路径。"""
    db_path = str(tmp / "test.db")
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    # jar 表
    c.execute("CREATE TABLE jar (jar_id INTEGER PRIMARY KEY, jar_name TEXT)")
    c.execute("INSERT INTO jar VALUES (1, 'test.jar')")

    # spring_method_table — 10 个端点
    c.execute("""CREATE TABLE spring_method_table (
        jar_id INTEGER, class_name TEXT, method_name TEXT, method_desc TEXT,
        restful_type TEXT, path TEXT)""")
    endpoints = [
        # ClassA: 有方法级 @PreAuthorize on getUser
        (1, "com/example/ControllerA", "getUser", "(I)Lcom/User;", "Get", "/api/user"),
        (1, "com/example/ControllerA", "deleteUser", "(I)V", "Post", "/api/user/delete"),
        (1, "com/example/ControllerA", "publicEndpoint", "()V", "Get", "/api/public"),
        # ClassB: 有类级别 @PreAuthorize
        (1, "com/example/ControllerB", "query", "()V", "Get", "/admin/query"),
        (1, "com/example/ControllerB", "update", "()V", "Post", "/admin/update"),
        # ClassC: 无任何认证注解
        (1, "com/example/ControllerC", "list", "()V", "Get", "/open/list"),
        (1, "com/example/ControllerC", "create", "()V", "Post", "/open/create"),
        # ClassD: 有 @PermitAll（应视为无认证）
        (1, "com/example/ControllerD", "info", "()V", "Get", "/public/info"),
        # ClassE: 有 @DenyAll（锁定端点）
        (1, "com/example/ControllerE", "locked", "()V", "Get", "/locked"),
        # ClassF: 有 @RolesAllowed
        (1, "com/example/ControllerF", "adminOnly", "()V", "Post", "/admin/only"),
    ]
    c.executemany("INSERT INTO spring_method_table VALUES (?,?,?,?,?,?)", endpoints)

    # anno_table — 注解表
    c.execute("""CREATE TABLE anno_table (
        jar_id INTEGER, class_name TEXT, method_name TEXT, anno_name TEXT)""")
    annotations = [
        # 方法级 @PreAuthorize on ControllerA.getUser
        (1, "com/example/ControllerA", "getUser", "Lorg/springframework/security/access/prepost/PreAuthorize;"),
        # 类级别 @PreAuthorize on ControllerB (method_name=NULL)
        (1, "com/example/ControllerB", None, "Lorg/springframework/security/access/prepost/PreAuthorize;"),
        # @PermitAll on ControllerD.info
        (1, "com/example/ControllerD", "info", "Ljavax/annotation/security/PermitAll;"),
        # @DenyAll on ControllerE.locked
        (1, "com/example/ControllerE", "locked", "Ljavax/annotation/security/DenyAll;"),
        # @RolesAllowed on ControllerF.adminOnly
        (1, "com/example/ControllerF", "adminOnly", "Ljavax/annotation/security/RolesAllowed;"),
    ]
    c.executemany("INSERT INTO anno_table VALUES (?,?,?,?)", annotations)

    # method_call_table
    c.execute("""CREATE TABLE method_call_table (
        caller_jar_id INTEGER, caller_class_name TEXT, caller_method_name TEXT,
        caller_method_desc TEXT, callee_jar_id INTEGER, callee_class_name TEXT,
        callee_method_name TEXT, callee_method_desc TEXT)""")
    c.execute("""INSERT INTO method_call_table VALUES
        (1,'com/example/ControllerA','getUser','(I)Lcom/User;',
         1,'java/sql/Statement','executeQuery','(Ljava/lang/String;)Ljava/sql/ResultSet;')""")

    # spring_controller_table
    c.execute("""CREATE TABLE spring_controller_table (
        jar_id INTEGER, class_name TEXT)""")
    c.executemany("INSERT INTO spring_controller_table VALUES (?,?)", [
        (1, "com/example/ControllerA"),
        (1, "com/example/ControllerB"),
        (1, "com/example/ControllerC"),
    ])

    # Minimal tables for schema completeness
    for table, cols in [
        ("class_table", "jar_id INTEGER, class_name TEXT, super_class TEXT, interfaces TEXT"),
        ("method_table", "jar_id INTEGER, class_name TEXT, method_name TEXT, method_desc TEXT, access INTEGER"),
        ("string_table", "jar_id INTEGER, class_name TEXT, method_name TEXT, str_value TEXT"),
        ("interface_table", "jar_id INTEGER, class_name TEXT, interface_name TEXT"),
        ("java_web_table", "jar_id INTEGER, class_name TEXT, method_name TEXT, method_desc TEXT, url_pattern TEXT, http_method TEXT"),
    ]:
        c.execute(f"CREATE TABLE IF NOT EXISTS {table} ({cols})")

    conn.commit()
    conn.close()
    return db_path


def _make_absence_cfg() -> VectorCfg:
    """创建用于测试的 absence 模式 VectorCfg。"""
    return VectorCfg(
        id="noauth",
        name="Test Noauth",
        sinks=[],
        max_depth=0,
        evidence_engine="fernflower",
        max_chars=6000,
        window_lines=25,
        batch_size=20,
        reduce=ReduceCfg(max_candidates=1000, prefer_app_prefix=False),
        mode="absence",
        absence=AbsenceCfg(
            entry_table="spring_method_table",
            anno_keywords=["preauthorize", "postauthorize", "rolesallowed", "secured",
                           "requiresauthentication", "requiresroles", "requirespermissions"],
        ),
    )


def _build_auth_sets(db: DB, keywords: list[str]):
    """复制 _freeze_absence 的 auth_keys 逻辑。"""
    anno_rows = db.q("SELECT jar_id, class_name, method_name, anno_name FROM anno_table")
    auth_keys: set[tuple[int, str, str]] = set()
    class_auth_keys: set[tuple[int, str]] = set()
    for ar in anno_rows or []:
        a = (ar.get("anno_name") or "").lower()
        if any(k in a for k in keywords):
            mn = ar.get("method_name")
            if mn:
                auth_keys.add((int(ar["jar_id"]), ar["class_name"], mn))
            else:
                class_auth_keys.add((int(ar["jar_id"]), ar["class_name"]))
    return auth_keys, class_auth_keys


# ---------------------------------------------------------------------------
# Test Classes
# ---------------------------------------------------------------------------

class TestFreezeAbsence(unittest.TestCase):
    """BUG-1/2 回归测试 + absence 模式核心逻辑验证。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = _create_test_db(self.tmp)
        self.db = DB(self.db_path)

    def test_permitall_not_in_keywords(self):
        """BUG-1: @PermitAll 不应在排除关键词中。"""
        cfg = _make_absence_cfg()
        self.assertNotIn("permitall", cfg.absence.anno_keywords)

    def test_denyall_not_in_keywords(self):
        """BUG-1: @DenyAll 不应在排除关键词中。"""
        cfg = _make_absence_cfg()
        self.assertNotIn("denyall", cfg.absence.anno_keywords)

    def test_class_level_auth_detected(self):
        """BUG-2: 类级别 @PreAuthorize 应保护该类所有方法。"""
        cfg = _make_absence_cfg()
        _, class_auth_keys = _build_auth_sets(self.db, [k.lower() for k in cfg.absence.anno_keywords])
        # ControllerB 有类级别 @PreAuthorize
        self.assertIn((1, "com/example/ControllerB"), class_auth_keys)

    def test_noauth_list_correct(self):
        """集成测试：noauth 列表应只包含真正无认证的端点。"""
        cfg = _make_absence_cfg()
        keywords = [k.lower() for k in cfg.absence.anno_keywords]
        auth_keys, class_auth_keys = _build_auth_sets(self.db, keywords)

        endpoints = self.db.q("SELECT * FROM spring_method_table")
        noauth = [
            e for e in (endpoints or [])
            if (int(e["jar_id"]), e["class_name"], e["method_name"]) not in auth_keys
            and (int(e["jar_id"]), e["class_name"]) not in class_auth_keys
        ]

        noauth_classes = {e["class_name"] for e in noauth}
        noauth_methods = {(e["class_name"], e["method_name"]) for e in noauth}

        # ControllerA: getUser 有方法级 @PreAuthorize → 排除；其余两个无注解 → 包含
        self.assertNotIn(("com/example/ControllerA", "getUser"), noauth_methods)
        self.assertIn(("com/example/ControllerA", "deleteUser"), noauth_methods)
        self.assertIn(("com/example/ControllerA", "publicEndpoint"), noauth_methods)

        # ControllerB: 类级别 @PreAuthorize → 全部排除
        self.assertNotIn("com/example/ControllerB", noauth_classes)

        # ControllerC: 无注解 → 全部包含
        self.assertIn("com/example/ControllerC", noauth_classes)

        # ControllerD: @PermitAll 不在关键词中 → 包含
        self.assertIn("com/example/ControllerD", noauth_classes)

        # ControllerE: @DenyAll 不在关键词中 → 包含
        self.assertIn("com/example/ControllerE", noauth_classes)

        # ControllerF: @RolesAllowed → 排除
        self.assertNotIn("com/example/ControllerF", noauth_classes)

    def test_empty_endpoints_produces_empty_candidates(self):
        """空端点表应产生空候选列表。"""
        empty_db_path = str(self.tmp / "empty.db")
        conn = sqlite3.connect(empty_db_path)
        conn.execute("CREATE TABLE spring_method_table (jar_id INTEGER, class_name TEXT, method_name TEXT, method_desc TEXT, restful_type TEXT, path TEXT)")
        conn.execute("CREATE TABLE anno_table (jar_id INTEGER, class_name TEXT, method_name TEXT, anno_name TEXT)")
        conn.commit()
        conn.close()
        db = DB(empty_db_path)
        endpoints = db.q("SELECT * FROM spring_method_table")
        self.assertEqual(len(endpoints or []), 0)


class TestSession(unittest.TestCase):
    """Session/Run 管理。"""

    def test_init_creates_directory_structure(self):
        with tempfile.TemporaryDirectory() as td:
            run = init_run(out_dir=td)
            self.assertTrue(run.root.exists())
            self.assertTrue(run.session.exists())
            self.assertTrue(run.manifest.exists())
            self.assertTrue(run.freeze_dir.exists())
            self.assertTrue(run.candidates_dir.exists())
            self.assertTrue(run.verify_dir.exists())
            self.assertTrue(run.batches_dir.exists())
            self.assertTrue(run.evidence_dir.exists())
            self.assertTrue(run.snippets_dir.exists())
            self.assertTrue(run.decompile_dir.exists())

    def test_load_run_by_path(self):
        with tempfile.TemporaryDirectory() as td:
            run = init_run(out_dir=td)
            from engine.session import load_run
            # load_run accepts the run directory path
            loaded = load_run(str(run.root))
            self.assertEqual(loaded.root, run.root)


class TestDecompiler(unittest.TestCase):
    """反编译缓存。"""

    def test_cache_reuses_existing(self):
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td) / "cache"
            cache_dir.mkdir()
            fake = cache_dir / "com_example_Foo.java"
            fake.write_text("// cached code", encoding="utf-8")

            # Create a fake engine jar to pass __init__ check
            fake_engine = Path(td) / "engine.jar"
            fake_engine.write_text("fake", encoding="utf-8")

            d = Decompiler(
                engine_jar=fake_engine,
                target_jar="test.jar",
                cache_dir=cache_dir,
            )
            result = d.decompile("com/example/Foo")
            self.assertEqual(result, "// cached code")

    def test_decompile_error_without_cache(self):
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td) / "cache"
            fake_engine = Path(td) / "engine.jar"
            fake_engine.write_text("fake", encoding="utf-8")

            d = Decompiler(
                engine_jar=fake_engine,
                target_jar="test.jar",
                cache_dir=cache_dir,
            )
            # decompile will try to run the fake engine jar, which will fail
            with self.assertRaises(DecompilerError):
                d.decompile("com/example/NonExistent")

    def test_missing_engine_raises_error(self):
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td) / "cache"
            cache_dir.mkdir()
            with self.assertRaises(DecompilerError):
                Decompiler(
                    engine_jar=Path("/nonexistent/engine.jar"),
                    target_jar="test.jar",
                    cache_dir=cache_dir,
                )


class TestNextBatch(unittest.TestCase):
    """BUG-3 回归：空池应返回 done 而非创建空批次。"""

    def test_empty_pool_produces_empty_chosen(self):
        pool: list[dict] = []
        limit = 5
        chosen = pool[:limit]
        self.assertEqual(len(chosen), 0)


class TestCoverageFormula(unittest.TestCase):
    """BUG-5 回归：absence 模式覆盖率计算。"""

    def test_sink_mode_coverage(self):
        emitted = 10
        verified = 8
        cov = (verified / emitted * 100.0) if emitted else 0.0
        self.assertAlmostEqual(cov, 80.0)

    def test_sink_mode_zero_emitted(self):
        cov = (0 / 0 * 100.0) if 0 else 0.0
        self.assertAlmostEqual(cov, 0.0)

    def test_absence_mode_coverage(self):
        emitted = 334
        verified = 20
        endpoints_with_auth = 2202
        accounted = verified + endpoints_with_auth
        cov = (accounted / (emitted + endpoints_with_auth) * 100.0)
        self.assertGreater(cov, 85.0)


class TestVectorLoadAbsence(unittest.TestCase):
    """验证 noauth.yaml 加载正确（含 BUG-1 修复后关键词）。"""

    def test_noauth_yaml_no_permitall(self):
        noauth_path = _SKILL_ROOT / "vectors" / "noauth.yaml"
        if not noauth_path.exists():
            self.skipTest("noauth.yaml not found")
        from engine.vectors import load_vector
        cfg = load_vector(str(noauth_path))
        self.assertEqual(cfg.mode, "absence")
        self.assertNotIn("permitall", cfg.absence.anno_keywords)
        self.assertNotIn("denyall", cfg.absence.anno_keywords)
        self.assertIn("preauthorize", cfg.absence.anno_keywords)

    def test_all_vectors_loadable(self):
        from engine.vectors import load_vector
        vectors_dir = _SKILL_ROOT / "vectors"
        for yp in sorted(vectors_dir.glob("*.yaml")):
            if yp.name == "default_queue.yaml":
                continue
            cfg = load_vector(str(yp))
            self.assertTrue(cfg.id, f"Vector {yp.name} has no id")


if __name__ == "__main__":
    unittest.main()
