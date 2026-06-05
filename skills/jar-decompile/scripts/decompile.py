#!/usr/bin/env python3
"""JAR/WAR 反编译 + 黑名单过滤 + 嵌套 JAR 递归处理 + 反编译器自动降级。

用法:
    python scripts/decompile.py --jar <target.jar> [--output <dir>] [--blacklist <path>]
                                [--decompiler auto|cfr|fernflower] [--java-home <path>]
                                [--keep-all]

流程:
    1. 单次扫描 JAR → 统计 class 数 + 发现嵌套 JAR + 文件名预过滤
    2. 反编译外层 JAR → 隔离临时目录
    3. 反编译嵌套业务 JAR（合并为单个临时 JAR）→ 隔离临时目录
    4. 合并反编译输出到最终目录
    5. 加载黑名单 → 删除匹配的第三方包输出目录
    6. 复制有价值的资源文件（.yml/.xml/.properties 等）
    7. 输出统计摘要
"""
from __future__ import annotations

import argparse
import concurrent.futures
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

# ── 常量 ──────────────────────────────────────────────────────

_SCRIPT_DIR = Path(__file__).resolve().parent
_SKILL_ROOT = _SCRIPT_DIR.parent
_CFR_JAR = _SKILL_ROOT / "bin" / "cfr-0.152.jar"
_FERN_JAR = _SKILL_ROOT / "bin" / "fernflower.jar"
_DEFAULT_BLACKLIST = (
    _SKILL_ROOT / ".." / "jar-audit" / "assets" / "blacklist-vector.txt"
).resolve()
_JAR_FILENAME_BLACKLIST = _SKILL_ROOT / "assets" / "jar-filename-blacklist.txt"

# 审计有价值的资源文件扩展名
_RESOURCE_EXTENSIONS = {
    ".yml", ".yaml", ".xml", ".properties", ".json",
    ".toml", ".conf", ".cfg", ".ini", ".tld",
}

# Spring Boot / WAR 嵌套 JAR 路径前缀
_NESTED_JAR_PREFIXES = ("BOOT-INF/lib/", "WEB-INF/lib/")
_NESTED_CLASSES_PREFIXES = ("BOOT-INF/classes/", "WEB-INF/classes/")

# 逐 JAR 并行反编译配置
_SINGLE_JAR_TIMEOUT = 180                          # 单 JAR 超时（秒）
_MAX_WORKERS = max(1, (os.cpu_count() or 2) - 1)   # 并行线程数
_move_lock = threading.Lock()                      # _move_decompiled 写锁


# ── 数据类 ────────────────────────────────────────────────────


@dataclass(frozen=True)
class JarScan:
    """JAR 单次扫描结果（不可变）。"""
    outer_classes: int              # 外层 .class 文件数量
    nested_entries: tuple[str, ...] # 需要反编译的嵌套 JAR 条目路径（tuple 保证不可变）
    skipped_jars: int               # 文件名黑名单跳过的嵌套 JAR 数量
    total_nested: int               # 嵌套 JAR 总数
    skipped_classes: int            # 被跳过的嵌套 JAR 中的 .class 总数


@dataclass(frozen=True)
class Stats:
    """反编译统计数据（不可变）。"""
    total_classes: int
    decompiled_java: int       # 反编译器产出的 .java 文件总数
    business_classes: int      # 黑名单过滤后剩余的业务 .java 文件数
    filtered_classes: int      # 被黑名单过滤掉的第三方类对应的 .java 文件数
    merged_inner: int          # 内部类合并（.class > .java 的差额）
    decompile_errors: int      # 真正反编译失败的类数
    nested_jars: int           # 处理的嵌套 JAR 数量
    resources_copied: int
    output_dir: str


@dataclass(frozen=True)
class DecompileResult:
    """单次反编译结果（不可变）。"""
    success: bool
    java_files: tuple[Path, ...] = ()
    class_count: int = 0       # 输入的 .class 文件数
    errors: tuple[tuple[str, str], ...] = ()
    raw_output: str = ""


# ── 黑名单解析 ────────────────────────────────────────────────


def load_blacklist(blacklist_path: Path) -> tuple[set[str], set[str]]:
    """加载黑名单文件，返回 (包前缀集合, 精确类名集合)。

    格式与 jar-audit 一致：
      - # // /* 开头为注释
      - 尾部 / 表示包前缀匹配（startsWith）
      - 无尾部 / 表示精确类名匹配（equals）
    """
    prefixes: set[str] = set()
    exacts: set[str] = set()

    if not blacklist_path.exists():
        print(f"[警告] 黑名单文件不存在: {blacklist_path}，跳过过滤")
        return prefixes, exacts

    with open(blacklist_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("//") or line.startswith("/*"):
                continue
            # 剥离行内注释（# 后面有空格或其他内容）
            if "#" in line:
                line = line.split("#")[0].strip()
            line = line.rstrip("*")
            if line.endswith("/"):
                prefixes.add(line)
            else:
                exacts.add(line)

    return prefixes, exacts


def _matches_blacklist(rel_path: str, prefixes: set[str], exacts: set[str]) -> bool:
    """检查相对路径是否匹配黑名单。"""
    stem = rel_path.rsplit(".", 1)[0] if "." in rel_path else rel_path

    for prefix in prefixes:
        if stem.startswith(prefix) or rel_path.startswith(prefix):
            return True

    return stem in exacts or rel_path in exacts


def load_jar_filename_blacklist(path: Path) -> list[str]:
    """加载 JAR 文件名前缀黑名单。返回小写前缀列表。"""
    prefixes: list[str] = []
    if not path.exists():
        return prefixes
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("//") or line.startswith("/*"):
                continue
            # 剥离行内注释（与 load_blacklist 保持一致）
            if "#" in line:
                line = line.split("#")[0].strip()
            prefixes.append(line.lower())
    return prefixes


def _jar_matches_filename_blacklist(jar_filename: str, prefixes: list[str]) -> bool:
    """检查 JAR 文件名是否匹配文件名黑名单前缀。"""
    lower = jar_filename.lower()
    return any(lower.startswith(pfx) for pfx in prefixes)


# ── JAR 统一扫描 ─────────────────────────────────────────────


def scan_jar(
    jar_path: Path,
    jar_name_blacklist: list[str],
) -> JarScan:
    """单次遍历 JAR：统计 class 数 + 发现嵌套 JAR + 文件名预过滤。

    替代原先的 _count_all_classes() + discover_nested_jars() + _count_nested_jars()
    三次独立 ZIP 遍历，合并为一次。
    """
    outer_classes = 0
    nested_entries: list[str] = []
    skipped_jars = 0
    total_nested = 0
    skipped_classes = 0

    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            for entry in zf.namelist():
                # 统计外层 .class（含 BOOT-INF/classes/ 等）
                if entry.endswith(".class") and not entry.endswith("module-info.class"):
                    outer_classes += 1
                    continue

                # 发现嵌套 JAR
                is_nested = any(
                    entry.startswith(pfx) and entry.endswith(".jar")
                    for pfx in _NESTED_JAR_PREFIXES
                )
                if not is_nested:
                    continue

                total_nested += 1
                filename = entry.split("/")[-1]

                # 文件名前缀快速过滤
                if _jar_matches_filename_blacklist(filename, jar_name_blacklist):
                    skipped_jars += 1
                    # 统计被跳过的 class 数
                    try:
                        with zipfile.ZipFile(io.BytesIO(zf.read(entry)), "r") as nzf:
                            skipped_classes += sum(
                                1 for e in nzf.namelist()
                                if e.endswith(".class") and not e.endswith("module-info.class")
                            )
                    except (zipfile.BadZipFile, KeyError):
                        pass
                    continue

                nested_entries.append(entry)
    except zipfile.BadZipFile:
        raise ValueError(f"无法读取 JAR 文件（格式损坏）: {jar_path}") from None

    return JarScan(
        outer_classes=outer_classes,
        nested_entries=tuple(nested_entries),
        skipped_jars=skipped_jars,
        total_nested=total_nested,
        skipped_classes=skipped_classes,
    )


# ── JDK 版本检测 ──────────────────────────────────────────────


def detect_java_version(java_bin: str) -> int:
    """检测 Java 主版本号。"""
    try:
        result = subprocess.run(
            [java_bin, "-version"],
            capture_output=True, text=True, timeout=15,
        )
        output = result.stderr or result.stdout
        match = re.search(r'"(\d+)(?:\.(\d+))?', output)
        if match:
            major = int(match.group(1))
            minor = int(match.group(2) or "0")
            if major == 1 and minor > 0:
                return minor
            return major
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return 0


def resolve_java_bin(java_home: str | None) -> str:
    """解析 java 可执行文件路径。"""
    if java_home:
        return str(Path(java_home) / "bin" / "java")
    return "java"


# ── 反编译器 ──────────────────────────────────────────────────


def select_decompiler(
    java_version: int,
    force: str | None,
) -> tuple[str, Path]:
    """根据 Java 版本和用户指定选择反编译器。返回 (名称, JAR路径)。

    默认 CFR（产出更完整、速度更快、代码可读性更高）。
    可通过 --decompiler fernflower 显式选择 fernflower（需 JDK 21+）。
    """
    if force == "cfr":
        return "cfr", _CFR_JAR
    if force == "fernflower":
        return "fernflower", _FERN_JAR
    # 默认 CFR
    return "cfr", _CFR_JAR


def _count_classes_in_jar(jar_path: Path) -> int:
    """统计 JAR 文件中的 .class 文件数量。"""
    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            return sum(
                1 for e in zf.namelist()
                if e.endswith(".class") and not e.endswith("module-info.class")
            )
    except (zipfile.BadZipFile, OSError):
        return 0


def _run_decompile(
    dec_jar: Path,
    target: Path,
    output_dir: Path,
    java_bin: str,
    timeout: int = 600,
) -> DecompileResult:
    """执行反编译命令（CFR 或 fernflower），返回结果。

    timeout 参数控制子进程超时（秒），外层大 JAR 默认 600s，
    单嵌套 JAR 用 180s。
    """
    class_count = _count_classes_in_jar(target)
    output_dir.mkdir(parents=True, exist_ok=True)

    if dec_jar == _FERN_JAR:
        cmd = [java_bin, "-jar", str(dec_jar), str(target), str(output_dir)]
    else:
        cmd = [
            java_bin, "-jar", str(dec_jar), str(target),
            "--outputdir", str(output_dir), "--clobber", "true",
        ]

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return DecompileResult(success=False, class_count=class_count)

    # fernflower 输出为 JAR 格式（与输入 JAR 同名），需提取 .java 文件
    if dec_jar == _FERN_JAR:
        fern_jar = output_dir / target.name
        if fern_jar.exists():
            try:
                with zipfile.ZipFile(fern_jar, "r") as zf:
                    for entry in zf.namelist():
                        if entry.endswith(".java"):
                            zf.extract(entry, str(output_dir))
                fern_jar.unlink()
            except (zipfile.BadZipFile, OSError):
                pass

    java_files = tuple(output_dir.rglob("*.java"))
    error_items: list[tuple[str, str]] = []
    if result.stderr:
        for line in result.stderr.splitlines():
            # CFR 输出中 "Processing XxxError" 是处理 Error 类名
            # 真正的错误通常以 "WARN" 或 "Could not" 开头
            if line.startswith("WARN") or "Could not" in line or "cannot" in line:
                error_items.append((line[:100], line))
    if result.returncode != 0 and not java_files:
        error_items.append(("exit_code", f"exit={result.returncode}"))

    return DecompileResult(
        success=len(java_files) > 0,
        java_files=java_files,
        class_count=class_count,
        errors=tuple(error_items),
        raw_output=result.stdout[-1000:] if len(result.stdout) > 1000 else result.stdout,
    )


def decompile_jar(
    jar_path: Path,
    output_dir: Path,
    dec_jar: Path,
    java_bin: str,
    dec_name: str,
    is_auto: bool,
) -> DecompileResult:
    """反编译单个 JAR 文件，支持 auto 模式下 fernflower → CFR 降级。"""
    if is_auto and dec_name == "fernflower":
        print("[信息] 尝试 fernflower 反编译...")
        result = _run_decompile(_FERN_JAR, jar_path, output_dir, java_bin)
        if result.success and result.java_files:
            return result
        print("[警告] fernflower 失败，降级到 CFR...")
        for f in output_dir.rglob("*.java"):
            f.unlink(missing_ok=True)
        return _run_decompile(_CFR_JAR, jar_path, output_dir, java_bin)

    return _run_decompile(dec_jar, jar_path, output_dir, java_bin)


# ── 嵌套 JAR 逐 JAR 独立反编译（并行 + 失败隔离） ──────────────


def _decompile_single_nested_jar(
    entry_name: str,
    nested_data: bytes,
    final_output_dir: Path,
    dec_jar: Path,
    java_bin: str,
    timeout: int,
) -> tuple[str, int, int, list[str]]:
    """反编译单个嵌套 JAR（并行 worker）。

    在隔离临时目录中创建 JAR → CFR 反编译 → 移动到最终目录。
    单个 JAR 超时/失败不影响其他 JAR 的处理。

    返回 (entry_name, class_count, java_count, [error_strings])。
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="jar-decompile-single-"))
    jar_filename = entry_name.split("/")[-1]
    tmp_jar = tmp_dir / jar_filename
    tmp_output = tmp_dir / "output"

    try:
        tmp_jar.write_bytes(nested_data)
        result = _run_decompile(dec_jar, tmp_jar, tmp_output, java_bin, timeout=timeout)

        error_strs: list[str] = []
        if result.errors:
            error_strs = [e[1][:200] for e in result.errors]

        if result.success and result.java_files:
            moved = _move_decompiled(tmp_output, final_output_dir)
            return entry_name, result.class_count, moved, error_strs
        else:
            reason = error_strs if error_strs else ["无 .java 产出"]
            return entry_name, result.class_count, 0, reason
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def decompile_nested_jars_individual(
    outer_jar: Path,
    nested_entries: Sequence[str],
    final_output_dir: Path,
    dec_jar: Path,
    java_bin: str,
    dec_name: str,
    is_auto: bool,
    max_workers: int = _MAX_WORKERS,
    single_jar_timeout: int = _SINGLE_JAR_TIMEOUT,
) -> tuple[int, int, int, list[str]]:
    """逐 JAR 独立反编译，支持多线程并行。

    与旧版 decompile_nested_jars_batch() 的关键区别：
      - 不再合并 JAR → 单个 JAR 超时不会"连坐"其他 JAR
      - 使用 ThreadPoolExecutor 并行执行（每个 worker 启动 CFR 子进程）
      - 单 JAR 超时 180s（vs 旧版批次 600s）
      - 返回失败的 JAR 名列表，便于诊断

    返回 (总 .class 数, 总 .java 产出, 处理的 JAR 数, 失败的 JAR 名列表)。
    """
    if not nested_entries:
        return 0, 0, 0, []

    total_classes = 0
    processed = 0

    # 阶段 A：读取所有嵌套 JAR 内容并统计 class 数
    jar_tasks: list[tuple[str, bytes, int]] = []  # (entry_name, data, class_count)
    with zipfile.ZipFile(outer_jar, "r") as outer_zf:
        for entry in nested_entries:
            try:
                nested_data = outer_zf.read(entry)
            except (zipfile.BadZipFile, KeyError):
                continue

            cnt = 0
            try:
                with zipfile.ZipFile(io.BytesIO(nested_data), "r") as nzf:
                    cnt = sum(
                        1 for e in nzf.namelist()
                        if e.endswith(".class") and not e.endswith("module-info.class")
                    )
            except zipfile.BadZipFile:
                pass

            total_classes += cnt
            jar_tasks.append((entry, nested_data, cnt))
            processed += 1

    if total_classes == 0:
        return 0, 0, processed, []

    # 按 class 数降序排序：大 JAR 先提交，优化并行尾部延迟
    jar_tasks.sort(key=lambda x: x[2], reverse=True)

    # 阶段 B：决定并发度
    # fernflower 在 auto 模式下需串行：它写共享反编译日志，多实例不兼容
    effective_workers = 1 if is_auto and dec_name == "fernflower" else max_workers
    if effective_workers == 1:
        print(f"[信息] 逐 JAR 串行反编译 {len(jar_tasks)} 个业务 JAR"
              f"（单 JAR 超时 {single_jar_timeout}s）")
    else:
        print(f"[信息] 逐 JAR 并行反编译 {len(jar_tasks)} 个业务 JAR"
              f"（{effective_workers} 线程，单 JAR 超时 {single_jar_timeout}s）")

    # 阶段 C：并行提交
    total_java = 0
    failed_jars: list[str] = []
    completed = 0
    start_time = time.monotonic()

    with concurrent.futures.ThreadPoolExecutor(max_workers=effective_workers) as executor:
        futures = {
            executor.submit(
                _decompile_single_nested_jar,
                entry_name, nested_data, final_output_dir,
                dec_jar, java_bin, single_jar_timeout,
            ): entry_name
            for entry_name, nested_data, _cnt in jar_tasks
        }

        for future in concurrent.futures.as_completed(futures):
            completed += 1
            try:
                entry_name, cls_cnt, java_cnt, errors = future.result()
                total_java += java_cnt
                jar_filename = entry_name.split("/")[-1]

                if errors:
                    failed_jars.append(jar_filename)
                    err_brief = errors[0][:120] if errors else "未知错误"
                    print(f"[警告]   [{completed}/{len(jar_tasks)}] {jar_filename}: "
                          f"{java_cnt} 个 .java, 错误: {err_brief}")
                else:
                    print(f"[信息]   [{completed}/{len(jar_tasks)}] {jar_filename}: "
                          f"{java_cnt} 个 .java")
            except (OSError, IOError, RuntimeError) as e:
                jar_filename = futures[future].split("/")[-1]
                failed_jars.append(jar_filename)
                print(f"[警告]   [{completed}/{len(jar_tasks)}] {jar_filename}: 异常 - {e}")

    elapsed = time.monotonic() - start_time
    print(f"[信息] 嵌套反编译完成: {total_java} 个 .java（{elapsed:.0f}s）")
    if failed_jars:
        print(f"[警告] {len(failed_jars)} 个 JAR 反编译失败: "
              f"{', '.join(failed_jars[:8])}"
              + (f" ...共 {len(failed_jars)} 个" if len(failed_jars) > 8 else ""))

    return total_classes, total_java, processed, failed_jars


def _move_decompiled(src_dir: Path, dest_dir: Path) -> int:
    """从源目录移动 .java 文件到目标目录。返回移动的文件数。

    线程安全：使用 _move_lock 保护并发写入同一输出目录。
    """
    moved = 0
    for java_file in src_dir.rglob("*.java"):
        rel = java_file.relative_to(src_dir)
        dest = dest_dir / rel
        if dest.exists():
            continue
        with _move_lock:
            if dest.exists():
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.move(str(java_file), str(dest))
                moved += 1
            except OSError as e:
                print(f"[警告] 文件移动失败: {rel} — {e}", file=sys.stderr)
    return moved


# ── 外层 JAR 反编译（隔离临时目录） ────────────────────────────


def decompile_outer_jar(
    jar_path: Path,
    final_output_dir: Path,
    dec_jar: Path,
    java_bin: str,
    dec_name: str,
    is_auto: bool,
) -> DecompileResult:
    """反编译外层 JAR 到隔离临时目录，再移动到最终目录。

    避免 fernflower 降级清理时误删嵌套 JAR 的反编译输出。
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="jar-decompile-outer-"))
    tmp_output = tmp_dir / "decompile-output"

    try:
        result = decompile_jar(jar_path, tmp_output, dec_jar, java_bin, dec_name, is_auto)
        if result.success and result.java_files:
            # 移动到最终目录
            for java_file in result.java_files:
                rel = java_file.relative_to(tmp_output)
                dest = final_output_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                if not dest.exists():
                    try:
                        shutil.move(str(java_file), str(dest))
                    except OSError:
                        pass
            # 重新统计最终目录中的文件（outer 先于 nested 执行，目录此时只有外层产出）
            result = DecompileResult(
                success=True,
                java_files=tuple(final_output_dir.rglob("*.java")),
                class_count=result.class_count,
                errors=result.errors,
                raw_output=result.raw_output,
            )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return result


# ── 黑名单过滤（反编译后删除） ───────────────────────────────


def apply_blacklist_filter(
    output_dir: Path,
    prefixes: set[str],
    exacts: set[str],
) -> int:
    """删除黑名单匹配的输出目录/文件。返回删除的 .java 文件数量。"""
    if not prefixes and not exacts:
        return 0

    removed_files = 0

    # 收集并删除匹配的顶层目录
    top_dirs = [d for d in output_dir.iterdir() if d.is_dir()]
    for d in top_dirs:
        rel = d.relative_to(output_dir).as_posix() + "/"
        if _matches_blacklist(rel, prefixes, exacts):
            removed_files += sum(1 for _ in d.rglob("*.java"))
            shutil.rmtree(d, ignore_errors=True)
            continue
        removed_files += _remove_blacklisted_subdirs(d, output_dir, prefixes, exacts)

    # 过滤顶层 .java 文件（精确匹配）
    for f in list(output_dir.glob("*.java")):
        rel = f.relative_to(output_dir).as_posix()
        if _matches_blacklist(rel, prefixes, exacts):
            f.unlink(missing_ok=True)
            removed_files += 1

    return removed_files


def _remove_blacklisted_subdirs(
    dir_path: Path,
    output_dir: Path,
    prefixes: set[str],
    exacts: set[str],
) -> int:
    """递归删除匹配黑名单的子目录。返回被删除的 .java 文件数。"""
    removed_files = 0
    try:
        entries = list(dir_path.iterdir())
    except PermissionError:
        return 0

    for entry in entries:
        if entry.is_dir():
            rel = entry.relative_to(output_dir).as_posix() + "/"
            if _matches_blacklist(rel, prefixes, exacts):
                removed_files += sum(1 for _ in entry.rglob("*.java"))
                shutil.rmtree(entry, ignore_errors=True)
            else:
                removed_files += _remove_blacklisted_subdirs(entry, output_dir, prefixes, exacts)

    return removed_files


# ── 资源文件提取 ──────────────────────────────────────────────


def extract_resources(
    jar_path: Path,
    output_dir: Path,
    prefixes: set[str],
    exacts: set[str],
    nested_entries: Sequence[str],
) -> int:
    """从原始 JAR 中提取有审计价值的资源文件（含嵌套 JAR）。

    接收 nested_entries 参数，避免重复扫描嵌套 JAR。
    """
    copied = _extract_resources_from_jar(jar_path, output_dir, prefixes, exacts)

    # 从嵌套业务 JAR 中提取配置文件（复用已扫描的 entries）
    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            for entry in nested_entries:
                try:
                    nested_data = zf.read(entry)
                    with zipfile.ZipFile(io.BytesIO(nested_data), "r") as nzf:
                        for nentry in nzf.namelist():
                            if nentry.endswith("/") or nentry.endswith(".class"):
                                continue
                            ext = Path(nentry).suffix.lower()
                            if ext not in _RESOURCE_EXTENSIONS:
                                continue
                            if _matches_blacklist(nentry, prefixes, exacts):
                                continue
                            dest = output_dir / nentry
                            if dest.exists():
                                continue
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            try:
                                with nzf.open(nentry) as src, open(dest, "wb") as dst:
                                    dst.write(src.read())
                                copied += 1
                            except (zipfile.BadZipFile, OSError):
                                pass
                except (zipfile.BadZipFile, KeyError):
                    pass
    except (zipfile.BadZipFile, OSError) as e:
        print(f"[警告] 无法提取嵌套资源文件: {e}")

    return copied


def _extract_resources_from_jar(
    jar_path: Path,
    output_dir: Path,
    prefixes: set[str],
    exacts: set[str],
) -> int:
    """从单个 JAR 中提取资源文件。"""
    copied = 0
    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith("/") or entry.endswith(".class"):
                    continue

                ext = Path(entry).suffix.lower()
                if ext not in _RESOURCE_EXTENSIONS:
                    continue

                # 去掉 BOOT-INF/classes/ 或 WEB-INF/classes/ 前缀
                clean_path = entry
                for pfx in _NESTED_CLASSES_PREFIXES:
                    if clean_path.startswith(pfx):
                        clean_path = clean_path[len(pfx):]
                        break

                if not clean_path:
                    continue
                if _matches_blacklist(clean_path, prefixes, exacts):
                    continue

                dest = output_dir / clean_path
                dest.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with zf.open(entry) as src, open(dest, "wb") as dst:
                        dst.write(src.read())
                    copied += 1
                except (zipfile.BadZipFile, OSError):
                    pass
    except (zipfile.BadZipFile, OSError) as e:
        print(f"[警告] 无法读取 JAR 资源: {e}")

    return copied


# ── 清理辅助文件 ──────────────────────────────────────────────


def cleanup_auxiliary(output_dir: Path) -> None:
    """删除反编译器产生的辅助文件和空目录。"""
    for name in ("summary.txt",):
        f = output_dir / name
        if f.exists():
            f.unlink(missing_ok=True)

    # 删除空目录
    for d in sorted(output_dir.rglob("*"), reverse=True):
        if d.is_dir() and not any(d.iterdir()):
            d.rmdir()


# ── 统计输出 ──────────────────────────────────────────────────


def count_java_files(output_dir: Path) -> int:
    """统计输出目录中的 .java 文件数量。"""
    return sum(1 for _ in output_dir.rglob("*.java"))


def write_stats(output_dir: Path, stats: Stats) -> None:
    """写入 JSON 统计文件。"""
    stats_file = output_dir / "decompile-stats.json"
    with open(stats_file, "w", encoding="utf-8") as f:
        json.dump({
            "total_classes": stats.total_classes,
            "decompiled_java": stats.decompiled_java,
            "business_classes": stats.business_classes,
            "filtered_classes": stats.filtered_classes,
            "merged_inner": stats.merged_inner,
            "decompile_errors": stats.decompile_errors,
            "nested_jars": stats.nested_jars,
            "resources_copied": stats.resources_copied,
            "output_dir": stats.output_dir,
        }, f, indent=2, ensure_ascii=False)


# ── 主函数 ────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(
        description="JAR/WAR 反编译 + 黑名单过滤",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--jar", required=True, help="目标 JAR/WAR 文件路径")
    parser.add_argument("--output", default=None, help="输出目录（默认: ./decompile-output）")
    parser.add_argument(
        "--blacklist", default=None,
        help="黑名单文件路径（默认: ../jar-audit/assets/blacklist-vector.txt）",
    )
    parser.add_argument(
        "--decompiler", choices=["auto", "cfr", "fernflower"], default="auto",
        help="反编译器选择（默认: auto 根据 JDK 版本自动选择）",
    )
    parser.add_argument("--java-home", default=None, help="指定 JAVA_HOME")
    parser.add_argument(
        "--keep-all", action="store_true",
        help="跳过黑名单过滤，保留全部反编译结果",
    )
    parser.add_argument(
        "--sequential", action="store_true",
        help="串行反编译嵌套 JAR（默认并行，调试时使用）",
    )
    args = parser.parse_args()

    # ── 参数解析 ──
    jar_path = Path(args.jar).resolve()
    if not jar_path.exists():
        print(f"[错误] 文件不存在: {jar_path}", file=sys.stderr)
        sys.exit(1)
    if not jar_path.name.endswith((".jar", ".war")):
        print(f"[警告] 文件扩展名不是 .jar/.war: {jar_path.name}")

    output_dir = Path(args.output).resolve() if args.output else Path.cwd() / "decompile-output"
    blacklist_path = (
        Path(args.blacklist).resolve() if args.blacklist else _DEFAULT_BLACKLIST
    )
    java_bin = resolve_java_bin(args.java_home)

    # ── 前置检查 ──
    java_version = detect_java_version(java_bin)
    if java_version == 0:
        print("[错误] 无法检测 Java 版本，请确认 Java 已安装", file=sys.stderr)
        sys.exit(1)
    print(f"[信息] Java 版本: {java_version}")

    dec_name, dec_jar = select_decompiler(java_version, args.decompiler)
    if not dec_jar.exists():
        print(f"[错误] 反编译器 JAR 不存在: {dec_jar}", file=sys.stderr)
        sys.exit(1)

    is_auto = args.decompiler == "auto"
    print(f"[信息] 反编译器: {dec_name} ({dec_jar.name})")
    print(f"[信息] 目标: {jar_path.name}")
    print(f"[信息] 输出: {output_dir}")
    print(f"[信息] 黑名单: {blacklist_path if not args.keep_all else '（跳过）'}")
    print()

    # ── 阶段 0：单次扫描 JAR（替代原先的 3 次独立遍历） ──
    jar_name_bl = load_jar_filename_blacklist(_JAR_FILENAME_BLACKLIST)
    try:
        scan = scan_jar(jar_path, jar_name_bl)
    except ValueError as e:
        print(f"[错误] {e}", file=sys.stderr)
        sys.exit(1)
    print(f"[信息] 外层 .class: {scan.outer_classes}，"
          f"嵌套 JAR: {scan.total_nested} 个"
          f"（文件名过滤跳过 {scan.skipped_jars} 个，含 {scan.skipped_classes} 个 .class）"
          f"，待处理 {len(scan.nested_entries)} 个业务 JAR")

    # ── 阶段 1：反编译外层 JAR（隔离临时目录） ──
    output_dir.mkdir(parents=True, exist_ok=True)

    main_result = decompile_outer_jar(
        jar_path, output_dir, dec_jar, java_bin, dec_name, is_auto,
    )
    if not main_result.success and scan.outer_classes > 0:
        print("[错误] 外层反编译失败", file=sys.stderr)
        for k, v in main_result.errors:
            print(f"  {k}: {v[:200]}", file=sys.stderr)
        sys.exit(1)

    outer_java = len(main_result.java_files)
    print(f"[信息] 外层反编译: {outer_java} 个 .java 文件")

    # ── 阶段 2：反编译嵌套 JAR（隔离临时目录 → 安全移动） ──
    bl_prefixes, bl_exacts = (set(), set()) if args.keep_all else load_blacklist(blacklist_path)
    nested_classes = 0
    nested_java = 0
    nested_processed = 0

    if scan.nested_entries:
        workers = 1 if args.sequential else _MAX_WORKERS
        print(f"[信息] 开始逐 JAR 反编译 {len(scan.nested_entries)} 个业务嵌套 JAR...")
        nested_classes, nested_java, nested_processed, _failed = decompile_nested_jars_individual(
            jar_path, scan.nested_entries, output_dir,
            dec_jar, java_bin, dec_name, is_auto,
            max_workers=workers,
        )
        print(f"[信息] 嵌套反编译: {nested_processed} 个 JAR → {nested_java} 个 .java 文件")
    elif scan.total_nested > 0:
        print(f"[信息] 嵌套 JAR: {scan.total_nested} 个（全部为第三方，已跳过）")

    total_java = outer_java + nested_java

    # ── 阶段 3：黑名单过滤 ──
    filtered_files = 0
    if not args.keep_all:
        if bl_prefixes or bl_exacts:
            print(f"[信息] 黑名单过滤: {len(bl_prefixes)} 个前缀规则")
            filtered_files = apply_blacklist_filter(output_dir, bl_prefixes, bl_exacts)
            print(f"[信息] 黑名单过滤: 删除 {filtered_files} 个 .java 文件")
    else:
        print("[信息] 跳过黑名单过滤（--keep-all）")

    # ── 阶段 4：清理 + 资源提取 ──
    cleanup_auxiliary(output_dir)

    resources_copied = extract_resources(
        jar_path, output_dir, bl_prefixes, bl_exacts, scan.nested_entries,
    )
    if resources_copied > 0:
        print(f"[信息] 资源文件: 复制 {resources_copied} 个配置文件")

    # ── 阶段 5：统计输出 ──
    # total_classes = 外层 + 被跳过的嵌套 + 实际处理的嵌套
    total_classes = scan.outer_classes + scan.skipped_classes + nested_classes
    processed_classes = main_result.class_count + nested_classes
    final_count = count_java_files(output_dir)
    merged_inner = max(0, processed_classes - total_java) if processed_classes > 0 else 0
    decompile_errors = max(0, processed_classes - final_count - filtered_files - merged_inner)

    stats = Stats(
        total_classes=total_classes,
        decompiled_java=total_java,
        business_classes=final_count,
        filtered_classes=filtered_files,
        merged_inner=merged_inner,
        decompile_errors=decompile_errors,
        nested_jars=nested_processed,
        resources_copied=resources_copied,
        output_dir=str(output_dir),
    )
    write_stats(output_dir, stats)

    skipped_classes = scan.skipped_classes
    print()
    print("=" * 50)
    print("  反编译统计")
    print("=" * 50)
    print(f"  JAR 中 .class 总数:  {stats.total_classes}")
    print(f"  预跳过（第三方 JAR）: {skipped_classes}")
    print(f"  实际处理 .class:     {processed_classes}")
    print(f"  反编译产出 (.java):  {stats.decompiled_java}")
    print(f"  业务类（保留）:      {stats.business_classes}")
    print(f"  第三方类（黑名单）:  {stats.filtered_classes}")
    print(f"  内部类（合并）:      {stats.merged_inner}")
    print(f"  反编译失败:         {stats.decompile_errors}")
    print(f"  嵌套 JAR 处理:      {stats.nested_jars}")
    print(f"  资源文件:           {stats.resources_copied}")
    print(f"  输出目录:           {stats.output_dir}")
    print("=" * 50)
    print()
    print(f"反编译完成，共 {stats.business_classes} 个业务类"
          f"（预跳过 {skipped_classes} 个第三方 .class，"
          f"过滤 {stats.filtered_classes} 个，"
          f"合并 {stats.merged_inner} 个内部类）。")
    print(f"运行 /code-audit {stats.output_dir} 开始审计。")


if __name__ == "__main__":
    main()
