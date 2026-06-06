# CLAUDE.md — jar-analyzer-skills

## 项目定位

基于 jar-analyzer-engine 实现的 **Claude Code Skill**，对 JAR/WAR 包进行自动化代码安全审计。**零 MCP、零 GUI 依赖**——内置 engine.jar，CLI 直接调用完成全流程。

## 仓库结构

```
jar-analyzer-skills/
├── skills/jar-audit/           # ★ 核心 Skill：自动化代码安全审计
│   ├── SKILL.md                #   Skill 定义（状态机、禁止事项、铁律）
│   ├── engine/                 #   Python 审计引擎（16 个模块）
│   ├── scripts/                #   CLI 入口（cli.py → jaudit.py）
│   ├── vectors/                #   21 个漏洞向量定义 + 默认队列
│   ├── schemas/                #   JSON Schema（session/batch/freeze/verify 等）
│   ├── assets/                 #   报告模板、严重性分级、覆盖率徽章
│   ├── references/             #   数据库文档、战术库
│   └── bin/                    #   内置 jar-analyzer-engine-1.2.0.jar
├── skills/jar-decompile/       # ★ 辅助 Skill：JAR 反编译 + 黑名单过滤
│   ├── SKILL.md                #   Skill 定义
│   ├── scripts/decompile.py    #   核心反编译脚本（~970 行）
│   ├── assets/                 #   黑名单文件（独立于 jar-audit）
│   │   ├── blacklist-jar-filename.txt  # JAR 文件名前缀黑名单（166 条规则）
│   │   └── blacklist-vector.txt        # 类路径黑名单（与 jar-audit 一致）
│   └── bin/                    #   cfr-0.152.jar + fernflower.jar
├── jar-audit-agent/            # 参考：早期全自动 Agent 原型（gitignore 排除）
├── jar-analyzer-engine/        # 参考：引擎源码（gitignore 排除）
├── jar-analyzer-claude/        # 参考：Claude Code 插件（gitignore 排除）
├── examples/                   # 测试用 JAR 样本
└── .venv/                      # Python 虚拟环境
```

## skills/jar-audit/ 目录详解

| 目录/文件 | 用途 |
|-----------|------|
| `SKILL.md` | Skill 元数据 + 完整操作规程（状态机、禁止事项、环境约束） |
| `engine/` | 审计引擎核心模块（16 个模块，详见下方） |
| `scripts/cli.py` | CLI 薄壳入口 → `scripts/jaudit.py` 主逻辑（~70KB） |
| `vectors/*.yaml` | 21 个漏洞向量定义（sinks、reduce 规则、reachability、batch 大小） |
| `vectors/default_queue.yaml` | 默认扫描队列（20 个向量，按优先级排序） |
| `schemas/` | JSON Schema（session, batch, freeze, candidate.jsonl, verify.jsonl, inventory） |
| `assets/` | 报告模板（Jinja2）、严重性分级（severity_rubric.yaml）、覆盖率徽章 |
| `references/DATABASE.md` | jar-analyzer-engine 输出的 SQLite 数据库表结构文档 |
| `references/DATABASE_SCHEMA.md` | 数据库 Schema 补充说明 |
| `references/TACTICS_LIBRARY.md` | 审计战术库（取证策略、操作门禁、常见卡点处理） |
| `bin/jar-analyzer-engine-1.2.0.jar` | 内置引擎（21MB），用于 build-db 和反编译 |

### engine/ 模块说明

| 模块 | 职责 |
|------|------|
| `session.py` | Run 会话管理（init、状态持久化） |
| `db.py` | SQLite 数据库连接与查询封装 |
| `vectors.py` | 向量 YAML 加载与解析；自动加载 `assets/blacklist-vector.txt` 作为 exclude base |
| `rulesource.py` | 规则快照（sink 解析、vulnerability.yaml / dfs-sink.json 加载） |
| `graph_cache.py` | 调用图构建与缓存 |
| `reachability.py` | 可达性分析（entry → candidate 最短链） |
| `evidence.py` | 证据切片 + snippet 存储 + hash 落盘 |
| `slicer.py` | 代码切片引擎（window → expand → method 三级） |
| `verify.py` | 验证记录读写（candidate 状态：VULN / SAFE / NEEDS_DEEPER） |
| `compiler.py` | 报告编译（artifacts → audit_report.md） |
| `decompiler.py` | 封装 engine.jar `-d` 反编译调用，带文件缓存 |
| `contracts.py` | 数据契约与类型定义 |
| `ids.py` | 节点 ID 生成（四元组 jar_id / class / method / desc） |
| `sql.py` | SQL 查询构建器 |
| `jar_mcp.py` | MCP 兼容层（保留用于可选取证） |
| `errors.py` | 自定义错误类型 |

## skills/jar-decompile/ 目录详解

| 目录/文件 | 用途 |
|-----------|------|
| `SKILL.md` | Skill 元数据 + 操作说明 |
| `scripts/decompile.py` | 核心反编译脚本（CFR/fernflower + 双层黑名单 + 逐 JAR 并行） |
| `assets/blacklist-jar-filename.txt` | JAR 文件名前缀黑名单（166 条规则，快速预过滤） |
| `assets/blacklist-vector.txt` | 类路径黑名单（与 jar-audit 一致，独立副本） |
| `bin/cfr-0.152.jar` | CFR 反编译器（JDK 6+，默认） |
| `bin/fernflower.jar` | fernflower 反编译器（JDK 21+，可选） |

### 运行要求

| 依赖 | 版本 | 用途 |
|------|------|------|
| Java | 8+ | 运行 CFR 反编译器（默认） |
| JDK | 21+ | fernflower 备选反编译器（可选） |
| Python | 3+ | 运行反编译脚本 |

### 使用示例

```bash
cd skills/jar-decompile
python scripts/decompile.py --jar /path/to/target.jar
# 指定反编译器
python scripts/decompile.py --jar target.jar --decompiler fernflower --java-home /usr/lib/jvm/java-21-openjdk-amd64
```

### 处理流程

```
1. 单次扫描 JAR → 统计 class + 发现嵌套 JAR + 文件名预过滤
2. 反编译外层 JAR → CFR/fernflower
3. 逐 JAR 并行反编译嵌套业务 JAR（ThreadPoolExecutor + 单 JAR 超时 180s）
4. 黑名单过滤 → 删除第三方包输出目录（类路径级别）
5. 提取配置文件（.yml/.xml/.properties）
6. 输出统计摘要
```

### 铁律

1. **禁止**：AI 重新写脚本；只能用已有的 `scripts/decompile.py`
2. **禁止**：修改原始 JAR/WAR 文件
3. **禁止**：在系统目录创建输出
4. **反编译失败单个类不阻塞整体流程**

## 运行要求

| 依赖 | 版本 | 用途 |
|------|------|------|
| Java | 8+ | 运行内置 engine.jar（build-db + 反编译） |
| Python | 3+ | 运行审计 CLI（PyYAML + Jinja2） |

**无需 jar-analyzer GUI、无需 MCP 服务。**

## 审计流水线

```
auto-audit --jar <target.jar>
```

一键完成 Phase 1（build-db → init → profile → graph → 对默认队列每个向量 freeze → reach → next），然后进入 VERIFY LOOP：

```
evidence --decompile → submit → next（重复直到候选处理完毕）→ report
```

### 逐步模式（备选）

```
init [--jar <target.jar>]  →  build-db  →  profile  →  graph
  → freeze --vector <v>  →  reach --vector <v>
  → next / evidence --decompile / submit（循环）
  → report
```

## 审计向量

21 个漏洞向量（`vectors/` 目录）：

| 模式 | 向量 | 说明 |
|------|------|------|
| sink | `rce` `sqli` `xss` `ssrf` `deser` `xxe` `ssti` `lfi` `jndi` `file` `reflect` `expr` `redirect` `traversal` `log` `view` `auth` `crypto` `info-leak` | 基于 sink 可达性分析 |
| absence | `noauth` | 检测无认证注解的端点 |
| config | `config-audit` | 扫描配置文件不安全配置和硬编码凭据 |

默认执行队列（20 个）定义在 `vectors/default_queue.yaml`（不含 `traversal`）。

## 铁律

1. **Fact**：节点 = 四元组 `(jar_id, class, method, desc)`，禁止只用名字 join
2. **Evidence**：submit 必须带 `snippet_ref` 或 `chain_trace` 或 `sql_proof`
3. **Report**：报告只读 artifacts 编译；`--strict` 未完成 coverage 直接 fail
4. **禁止**：AI 重新写脚本/正则/curl；只能用已有的 `scripts/cli.py` 子命令
5. **禁止**：猜路径/扫描 /tmp；取证用 `evidence --decompile`（自动反编译+切片）

## 黑名单架构（双层过滤）

| 层级 | 文件 | 规则数 | 用法 | 严格度 |
|------|------|--------|------|--------|
| **引擎级** | `assets/blacklist-engine.txt` | ~80 | `build-db -b` 传入；排除的类不入 SQLite，sink 也会丢失 | 严格：不含 JDK/Apache 全包/序列化库/模板引擎/ORM/Groovy 等 sink 宿主 |
| **向量级** | `assets/blacklist-vector.txt` | ~185 | `engine/vectors.py` 加载每个向量 YAML 时自动合并为 base | 宽松：包含引擎级 + 框架/SDK/驱动，sink 由向量 YAML 独立匹配 |

**引擎级覆盖范围（10 大类）**：日志、测试、字节码/代码生成、监控/可观测性、注解/静态分析、API 文档、Kotlin/Scala 运行时、工具类/CLI、缓存/调度、云 SDK/消息队列/APM

> ⚠️ **引擎级不包含 Groovy**：`groovy/` 和 `org/codehaus/groovy/` 已从引擎级移除，仅保留在向量级。原因：`GroovyShell.evaluate()`、`groovy.util.Eval` 是直接的 RCE sink，若在 `build-db` 阶段剔除将导致基于 Groovy 的代码注入漏洞（如 Jenkins/Spring Cloud Gateway 场景）无法被发现。

**向量级合并语义**：
- 默认：`base ∪ vector.exclude_class_prefixes`（向量可在 base 上追加）
- 向量 YAML 中设 `reduce.replace_base_exclude: true` 可完全替换 base（用于 deser/ssti/xxe 等需保留 gadget/sink 库内部调用链的场景）

**典型调用**：

```bash
# 引擎级：在 build-db 时减小数据库体积（可选）
python scripts/cli.py build-db --jar <target.jar> \
    -b skills/jar-audit/assets/blacklist-engine.txt

# 向量级：自动生效，无需显式调用
python scripts/cli.py auto-audit --jar <target.jar>
```

**维护原则**：
- 新增通用第三方库排除项 → 编辑 `blacklist-vector.txt`
- 新增"绝不可能是 sink"的库（如新的字节码/日志框架）→ 同时编辑 `blacklist-engine.txt`（需验证无安全敏感方法）
- 单个向量特殊保留某些库（如 deser 保留 commons-collections gadget）→ 在向量 YAML 用 `replace_base_exclude` 覆盖
- 引擎级新增前必须确认该库不包含 `exec/eval/parse/readObject/loadClass` 等方法

## 测试命令

### jar-audit

```bash
cd skills/jar-audit
python scripts/cli.py auto-audit --jar ../../examples/vuln-springboot2-3.0.3.jar
```

### jar-decompile

```bash
cd skills/jar-decompile
python scripts/decompile.py --jar ../../examples/vuln-springboot2-3.0.3.jar --output ./test-output
```

### 全部单元测试

```bash
cd skills/jar-audit
python -m pytest tests/ -v        # 57 个测试（41 unit + 16 pipeline）
```

## 重要

1. 项目的注释及文档使用**中文**
