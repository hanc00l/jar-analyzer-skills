from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path
import yaml


# 向量级黑名单的默认路径（相对 skill 根目录的 assets/）。
# 若文件存在则自动作为每个向量 exclude_class_prefixes 的 base，
# 向量 YAML 中的 exclude_class_prefixes 在 base 之上追加；
# 若 YAML 中显式声明 replace_base_exclude: true 则跳过 base。
_SKILL_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASE_BLACKLIST = _SKILL_ROOT / "assets" / "blacklist-vector.txt"


def _parse_blacklist_lines(text: str) -> list[str]:
    """兼容 jar-analyzer-engine 的 ListParser 语义：
    - 去除 # // /* 开头的注释行
    - 去除空行
    - 把 . 转为 /
    - 去除尾部 *
    保留尾部 / 用于包前缀匹配（startsWith）。
    """
    result: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#") or line.startswith("//") or line.startswith("/*"):
            continue
        # 支持 ; 分隔
        for piece in line.split(";"):
            piece = piece.strip()
            if not piece:
                continue
            while piece.endswith("*"):
                piece = piece[:-1]
            piece = piece.replace(".", "/")
            if piece:
                result.append(piece)
    return result


def load_base_blacklist(path: Path | str | None = None) -> list[str]:
    """读取向量级黑名单 base 文件，返回去重后的规则列表。"""
    target = Path(path) if path else DEFAULT_BASE_BLACKLIST
    if not target.exists():
        return []
    text = target.read_text(encoding="utf-8")
    seen: dict[str, None] = {}
    for rule in _parse_blacklist_lines(text):
        # dict 保序去重
        seen.setdefault(rule, None)
    return list(seen.keys())


@dataclass
class Sink:
    class_name: str
    method_name: str
    method_desc: str | None
    level: str = "medium"
    source: str = "vector"


@dataclass
class RuleSources:
    dfs_sink_box: list[str] = field(default_factory=list)
    vulnerability_keys: list[str] = field(default_factory=list)


@dataclass
class ReduceCfg:
    max_candidates: int = 200
    exclude_class_prefixes: list[str] = field(default_factory=list)
    prefer_app_prefix: bool = True


@dataclass
class AbsenceCfg:
    """Configuration for absence-detection mode (find endpoints WITHOUT security annotations)."""
    entry_table: str = "spring_method_table"
    anno_keywords: list[str] = field(default_factory=list)


@dataclass
class ConfigCheck:
    """A single config audit check: regex pattern match against config files."""
    name: str
    pattern: str
    severity: str = "medium"


@dataclass
class ConfigAuditCfg:
    """Configuration for config audit mode (scan config files for insecure patterns)."""
    checks: list[ConfigCheck] = field(default_factory=list)


@dataclass
class VectorCfg:
    id: str
    name: str
    sinks: list[Sink]
    max_depth: int
    evidence_engine: str
    max_chars: int
    window_lines: int
    batch_size: int
    rule_sources: RuleSources = field(default_factory=RuleSources)
    reduce: ReduceCfg = field(default_factory=ReduceCfg)
    mode: str = "sink"  # "sink" (default) | "absence" | "config"
    absence: AbsenceCfg = field(default_factory=AbsenceCfg)
    config: ConfigAuditCfg = field(default_factory=ConfigAuditCfg)


def _merge_excludes(
    base: list[str],
    extra: list[str],
    replace_base: bool,
) -> list[str]:
    """合并 base 和向量自有的 exclude_class_prefixes，保序去重。
    replace_base=True 时只用 extra，丢弃 base。
    """
    if replace_base:
        sources: list[list[str]] = [extra]
    else:
        sources = [base, extra]
    seen: dict[str, None] = {}
    for src in sources:
        for rule in src:
            if rule:
                seen.setdefault(rule, None)
    return list(seen.keys())


def load_vector(path: str, base_blacklist_path: Path | str | None = None) -> VectorCfg:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    d = data.get("discovery", {}) or {}
    sinks = []
    for s in (d.get("sinks") or []):
        sinks.append(Sink(s["class"], s["method"], s.get("desc"), (s.get("level") or "medium").lower(), "vector"))
    rs = d.get("rule_sources", {}) or {}
    rule_sources = RuleSources(
        dfs_sink_box=list(rs.get("dfs_sink_box") or []),
        vulnerability_keys=list(rs.get("vulnerability_keys") or []),
    )
    red = data.get("reduce", {}) or {}
    base_excludes = load_base_blacklist(base_blacklist_path)
    extra_excludes = list(red.get("exclude_class_prefixes") or [])
    replace_base = bool(red.get("replace_base_exclude", False))
    merged_excludes = _merge_excludes(base_excludes, extra_excludes, replace_base)
    reduce_cfg = ReduceCfg(
        max_candidates=int(red.get("max_candidates", 200)),
        exclude_class_prefixes=merged_excludes,
        prefer_app_prefix=bool(red.get("prefer_app_prefix", True)),
    )
    # config mode checks
    config_checks_raw = list(data.get("discovery", {}).get("config_checks", []))
    config_checks = [
        ConfigCheck(
            name=str(c.get("name", "")),
            pattern=str(c.get("pattern", "")),
            severity=str(c.get("severity", "medium")),
        )
        for c in config_checks_raw
    ]

    return VectorCfg(
        id=data["id"],
        name=data["name"],
        sinks=sinks,
        rule_sources=rule_sources,
        reduce=reduce_cfg,
        max_depth=int(data.get("reachability", {}).get("max_depth", 12)),
        evidence_engine=str(data.get("evidence", {}).get("engine", "fernflower")),
        max_chars=int(data.get("evidence", {}).get("max_chars", 6000)),
        window_lines=int(data.get("evidence", {}).get("window_lines", 25)),
        batch_size=int(data.get("batch", {}).get("size", 5)),
        mode=str(data.get("discovery", {}).get("mode", "sink")),
        absence=AbsenceCfg(
            entry_table=str(data.get("discovery", {}).get("absence", {}).get("entry_table", "spring_method_table")),
            anno_keywords=list(data.get("discovery", {}).get("absence", {}).get("anno_keywords", [])),
        ),
        config=ConfigAuditCfg(checks=config_checks),
    )
