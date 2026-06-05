"""vectors.py 及黑名单机制的单元测试。

运行方式（在 skills/jar-audit/ 目录下）：
    python -m pytest tests/test_vectors.py -v
    # 或
    python -m unittest tests.test_vectors -v
"""
from __future__ import annotations

import sys
import textwrap
import unittest
from pathlib import Path

# 确保 engine/ 可导入
_SKILL_ROOT = Path(__file__).resolve().parent.parent
if str(_SKILL_ROOT) not in sys.path:
    sys.path.insert(0, str(_SKILL_ROOT))

from engine.vectors import (
    DEFAULT_BASE_BLACKLIST,
    ReduceCfg,
    VectorCfg,
    _merge_excludes,
    _parse_blacklist_lines,
    load_base_blacklist,
    load_vector,
)


class TestParseBlacklistLines(unittest.TestCase):
    """测试 _parse_blacklist_lines 的注释、分隔符、通配符处理。"""

    def test_comment_lines_ignored(self):
        text = "# comment\n// comment\n/* comment\ncom/example/"
        result = _parse_blacklist_lines(text)
        self.assertEqual(result, ["com/example/"])

    def test_blank_lines_ignored(self):
        text = "\n\ncom/example/\n  \n"
        result = _parse_blacklist_lines(text)
        self.assertEqual(result, ["com/example/"])

    def test_dot_to_slash(self):
        result = _parse_blacklist_lines("com.example.app.")
        self.assertEqual(result, ["com/example/app/"])

    def test_trailing_star_removed(self):
        result = _parse_blacklist_lines("com/example/**")
        self.assertEqual(result, ["com/example/"])

    def test_semicolon_separated(self):
        result = _parse_blacklist_lines("com/a.;com/b.;com/c/Demo;")
        self.assertEqual(result, ["com/a/", "com/b/", "com/c/Demo"])

    def test_exact_class_name_no_trailing_slash(self):
        result = _parse_blacklist_lines("com/example/MyClass")
        self.assertEqual(result, ["com/example/MyClass"])

    def test_mixed_format(self):
        text = "# header\ncom/a.\ncom/b/**\ncom/c.;com/d/\n"
        result = _parse_blacklist_lines(text)
        self.assertEqual(result, ["com/a/", "com/b/", "com/c/", "com/d/"])

    def test_empty_input(self):
        self.assertEqual(_parse_blacklist_lines(""), [])
        self.assertEqual(_parse_blacklist_lines("  \n  \n"), [])


class TestLoadBaseBlacklist(unittest.TestCase):
    """测试 load_base_blacklist 的文件加载与去重。"""

    def test_default_file_exists(self):
        """默认 blacklist-vector.txt 应存在且非空。"""
        self.assertTrue(DEFAULT_BASE_BLACKLIST.exists(),
                        f"base blacklist not found: {DEFAULT_BASE_BLACKLIST}")
        rules = load_base_blacklist()
        self.assertGreater(len(rules), 100)

    def test_nonexistent_file_returns_empty(self):
        rules = load_base_blacklist(Path("/nonexistent/file.txt"))
        self.assertEqual(rules, [])

    def test_deduplication(self):
        """重复条目应去重且保序。"""
        tmp = _SKILL_ROOT / "tests" / "_test_dedup.txt"
        try:
            tmp.write_text("com/a/\ncom/b/\ncom/a/\ncom/c/\n", encoding="utf-8")
            rules = load_base_blacklist(tmp)
            self.assertEqual(rules, ["com/a/", "com/b/", "com/c/"])
        finally:
            tmp.unlink(missing_ok=True)

    def test_contains_key_entries(self):
        """base 应包含关键条目。"""
        rules = load_base_blacklist()
        for key in ["java/", "javax/", "jakarta/", "org/springframework/",
                     "org/apache/", "io/netty/", "com/google/"]:
            self.assertIn(key, rules, f"base 缺少关键条目: {key}")


class TestMergeExcludes(unittest.TestCase):
    """测试 _merge_excludes 的合并/替换/去重语义。"""

    def test_default_merge_additive(self):
        result = _merge_excludes(["java/", "org/apache/"], ["com/myapp/"], False)
        self.assertEqual(result, ["java/", "org/apache/", "com/myapp/"])

    def test_replace_base_uses_only_extra(self):
        result = _merge_excludes(["java/", "org/apache/"], ["com/myapp/"], True)
        self.assertEqual(result, ["com/myapp/"])

    def test_dedup_preserves_order(self):
        result = _merge_excludes(["java/", "org/apache/"], ["org/apache/", "com/myapp/"], False)
        self.assertEqual(result, ["java/", "org/apache/", "com/myapp/"])

    def test_empty_base_with_extra(self):
        result = _merge_excludes([], ["com/a/"], False)
        self.assertEqual(result, ["com/a/"])

    def test_base_with_empty_extra(self):
        result = _merge_excludes(["com/a/"], [], False)
        self.assertEqual(result, ["com/a/"])

    def test_empty_both(self):
        result = _merge_excludes([], [], False)
        self.assertEqual(result, [])


class TestLoadVector(unittest.TestCase):
    """测试 load_vector 的向量加载与 exclude 合并。"""

    def test_deser_has_replace_base(self):
        """deser 向量应使用 replace_base_exclude=true。"""
        deser_path = _SKILL_ROOT / "vectors" / "deser.yaml"
        v = load_vector(str(deser_path))
        self.assertEqual(v.id, "deser")
        # deser 用 replace_base_exclude=true，不应包含 org/apache/（gadget 保留）
        self.assertNotIn("org/apache/", v.reduce.exclude_class_prefixes)
        # 但应包含 java/（JDK 仍排除）
        self.assertIn("java/", v.reduce.exclude_class_prefixes)
        # 应少于 base 规则数（因为保留了 gadget 库）
        base_count = len(load_base_blacklist())
        self.assertLessEqual(len(v.reduce.exclude_class_prefixes), base_count)

    def test_generic_vector_uses_base(self):
        """非 deser 向量应继承完整 base（144 条规则）。"""
        rce_path = _SKILL_ROOT / "vectors" / "rce.yaml"
        v = load_vector(str(rce_path))
        self.assertEqual(v.id, "rce")
        # 应包含 base 中的关键条目
        for key in ["java/", "jakarta/", "org/apache/", "io/netty/"]:
            self.assertIn(key, v.reduce.exclude_class_prefixes,
                          f"rce 缺少 base 条目: {key}")

    def test_all_vectors_loadable(self):
        """全部 17 个向量 YAML 应能无错加载。"""
        vectors_dir = _SKILL_ROOT / "vectors"
        count = 0
        for yp in sorted(vectors_dir.glob("*.yaml")):
            if yp.name == "default_queue.yaml":
                continue
            v = load_vector(str(yp))
            self.assertIsInstance(v, VectorCfg)
            self.assertTrue(v.id)
            self.assertGreater(len(v.reduce.exclude_class_prefixes), 50)
            count += 1
        self.assertEqual(count, 21, "应有 21 个向量 YAML（含 crypto/info-leak/config-audit）")

    def test_sinks_preserved(self):
        """sinks 列表应正确解析。"""
        deser_path = _SKILL_ROOT / "vectors" / "deser.yaml"
        v = load_vector(str(deser_path))
        self.assertGreaterEqual(len(v.sinks), 9)
        classes = [s.class_name for s in v.sinks]
        self.assertIn("java/io/ObjectInputStream", classes)
        self.assertIn("com/alibaba/fastjson/JSON", classes)

    def test_prefer_app_prefix_default(self):
        """所有向量的 prefer_app_prefix 应为 True（noauth 例外：需要全量端点）。"""
        vectors_dir = _SKILL_ROOT / "vectors"
        for yp in sorted(vectors_dir.glob("*.yaml")):
            if yp.name == "default_queue.yaml":
                continue
            v = load_vector(str(yp))
            if v.mode == "absence":
                continue  # absence 模式需要全量端点，prefer_app_prefix 为 False
            self.assertTrue(v.reduce.prefer_app_prefix,
                            f"{v.id} prefer_app_prefix 应为 True")


class TestEngineBlacklistSafety(unittest.TestCase):
    """引擎级黑名单安全约束测试。"""

    def test_engine_blacklist_no_sink_packages(self):
        """引擎级黑名单不应包含任何含 sink 的包。"""
        engine_bl = _SKILL_ROOT / "assets" / "blacklist-engine.txt"
        if not engine_bl.exists():
            self.skipTest("blacklist-engine.txt not found")
        rules = load_base_blacklist(engine_bl)
        # 以下包含有安全 sink，绝不应出现在引擎级
        forbidden = [
            "java/", "javax/", "jakarta/",
            "org/apache/",             # commons-collections gadget
            "com/alibaba/fastjson/",   # Fastjson sink
            "com/fasterxml/",          # Jackson sink
            "com/thoughtworks/xstream/",  # XStream sink
            "org/yaml/snakeyaml/",     # SnakeYAML sink
            "com/caucho/",             # Hessian sink
            "org/freemarker/",         # SSTI sink
            "org/apache/velocity/",    # SSTI sink
            "groovy/",                 # GroovyShell.evaluate() is RCE sink
            "org/codehaus/groovy/",    # Groovy runtime (RCE sink)
            "ognl/",                   # Ognl.getValue() is expression injection sink
        ]
        for pkg in forbidden:
            self.assertNotIn(pkg, rules,
                             f"引擎级黑名单不应包含 sink 包: {pkg}")

    def test_engine_blacklist_safe_entries(self):
        """引擎级黑名单应包含安全排除项。"""
        engine_bl = _SKILL_ROOT / "assets" / "blacklist-engine.txt"
        if not engine_bl.exists():
            self.skipTest("blacklist-engine.txt not found")
        rules = load_base_blacklist(engine_bl)
        required = [
            "org/slf4j/",       # 日志
            "org/junit/",       # 测试
            "org/javassist/",   # 字节码
            "io/micrometer/",   # 监控
            "kotlin/",          # Kotlin 运行时
            "reactor/",         # Project Reactor (groupId ≠ package)
            "okio/",            # Okio (OkHttp 伴生库)
            "org/sqlite/",      # SQLite JDBC 驱动
        ]
        for pkg in required:
            self.assertIn(pkg, rules,
                          f"引擎级黑名单缺少安全排除项: {pkg}")


if __name__ == "__main__":
    unittest.main()
