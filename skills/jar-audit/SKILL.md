---
name: jar-audit
description: 基于 jar-analyzer-engine（CLI）的证据驱动 Java 安全审计 Skill。全自动编排：build-db → init → profile → graph → freeze → reach → evidence --decompile → submit → report。零 GUI/MCP 依赖。
---
# jar-audit（全自动 / Evidence+Coverage）

## 环境要求
- **Java 8+**（运行 jar-analyzer-engine）
- **Python 3+** + Jinja2（`pip install -r scripts/requirements.txt`）
- **无需 GUI、无需 MCP 服务**

## 数据源
- **DB(SQLite)**：由 `jar-analyzer-engine -j` 自动构建，Freeze/coverage/entry/graph 全部基于此
- **反编译**：由 `jar-analyzer-engine -d` 自动完成（替代 MCP），缓存到 `runs/<id>/decompile/`

## 黑名单架构（双层过滤）

| 层级 | 文件 | 用法 | 严格度 |
|------|------|------|--------|
| **引擎级** | `assets/blacklist-engine.txt` | `auto-audit` 默认挂载到 `build-db -b`；可用 `--no-engine-blacklist` 关闭、`--engine-blacklist <path>` 覆盖 | 严格：不含 sink 宿主（JDK/Jakarta/Apache 全包/序列化库/模板引擎/ORM 等） |
| **向量级** | `assets/blacklist-vector.txt` | `engine/vectors.py` 加载每个向量 YAML 时自动合并为 base；可在 YAML 用 `replace_base_exclude: true` 完全替换 | 宽松：包含引擎级 + 框架/SDK/驱动，sink 由向量 YAML 独立匹配 |

调优战术与 `replace_base_exclude` 用法详见 `references/TACTICS_LIBRARY.md` § 6。

## 禁止事项
- **禁止 AI 重新写 Python/正则/临时脚本**去解析输出、拼 SQL、拼 HTTP URL；只能调用已存在的 `<python> scripts/cli.py <subcommand>`
- **禁止手写 curl/HTTP 调用**：本技能不使用 HTTP 通道
- **禁止用 grep/自写脚本从输出中抽代码**：必须用 `evidence --decompile`（自动反编译+切片）
- **禁止在错误目录执行 cli**：任何 `<python> scripts/cli.py ...` 之前，必须先进入技能根目录
- **禁止"猜路径/临时注入"取证**：禁止扫描 `/tmp`/`/var/folders`、禁止 `find` 猜路径
- **遇到工具不支持/候选未覆盖时必须停下**：只能输出"需要扩展 skill（新增向量 sink/规则）"

## 环境约束
- **Python 命令自动检测**：`init` / `auto-audit` 输出中会显示检测到的 Python 命令，后续都应使用相同命令
- **Session 连续性**：当 `init` 或 `auto-audit` 完成时，**立即捕获输出中的 Run ID**
- **关键**：所有后续命令**必须完整复制**输出中显示的命令（包含 `--run <ID>` 参数）

## 操作细则
- 详细操作门禁见 `references/TACTICS_LIBRARY.md`

## 铁律
- **Fact**：节点=四元组 `(jar_id,class,method,desc)`；禁止只用名字 join/追链
- **Evidence**：submit 必须带 `snippet_ref` 或 `chain_trace` 或 `sql_proof`，否则拒绝写入
- **Report**：报告只读 artifacts 编译；`--strict` 未完成 coverage 直接 fail

## 状态机（命令参考）

用 `<python> scripts/cli.py`（`<python>` 为自动检测的命令）：

### 全自动入口（推荐）
- `auto-audit --jar <target.jar>`：一键完成 Phase 1（build-db → init → profile → graph → 对默认队列每个向量 freeze → reach → next）

### 编排模式
- `run --db <path> [--vectors rce,sqli]`：编排执行 init → profile → graph → 逐向量 freeze → reach → next（不含 build-db，需预先构建 DB）

### 逐步模式（备选）
- `init [--jar <target.jar>]`：创建 run；`--jar` 时自动先构建 DB
- `build-db --jar <target.jar>`：单独构建 DB
- `preflight [--db <path> | --cwd <dir>]`：环境检查（DB 存在性 + Schema 完整性）
- `profile --run <ID> --db <path>`：写 profile
- `freeze --vector <v> --run <ID> --db <path>`：圈地+降噪+sink_resolution
- `graph --run <ID> --db <path>`：构建调用图
- `reach --vector <v> --run <ID> --db <path>`：可达性分析
- `next --vector <v> --limit 5 --run <ID>`：生成 batch
- `evidence --decompile --candidate-id <CID> --batch-id <BID> --run <ID> --vector <v> --auto-fallback`：自动反编译+切片+落盘证据
- `submit --candidate-id <CID> --batch-id <BID> --status VULN|SAFE|NEEDS_DEEPER --run <ID> --vector <v>`：提交判定
- `report [--strict] --run <ID>`：编译审计报告
- `status --run <ID>`：查看进度

## 全自动审计流程（推荐）

### 一键启动

```bash
cd <skill-root>
<python> scripts/cli.py auto-audit --jar /path/to/target.war
```

自动完成：
1. 调用 engine.jar 构建数据库
2. 创建 run 会话（保存 target_jar 到 session）
3. 分析应用特征（profile）
4. 构建调用图（graph）
5. 对默认队列每个向量执行 freeze → reach → next

### VERIFY LOOP（必须循环）

Phase 1 完成后，对每个向量的每个 batch：

1. **取证**：
```bash
<python> scripts/cli.py evidence \
  --decompile \
  --vector <v> \
  --candidate-id <CID> \
  --batch-id <BID> \
  --auto-fallback \
  --run <ID>
```
`--decompile` 自动完成：从 candidate 获取类名 → 调用 engine.jar 反编译 → 缓存 → 切片 → 落盘证据

2. **阅读切片输出**，判断漏洞状态

3. **提交判定**：
```bash
<python> scripts/cli.py submit \
  --vector <v> \
  --candidate-id <CID> \
  --batch-id <BID> \
  --status VULN|SAFE|NEEDS_DEEPER \
  --reasoning "..." \
  --run <ID>
```

4. **继续取下一批**：
```bash
<python> scripts/cli.py next --vector <v> --limit 5 --run <ID>
```

5. **直到该向量没有可取候选**，然后处理下一个向量

### 什么时候允许生成报告
- 只有在 **至少完成一次完整的 VERIFY LOOP** 后才允许 `report`
- `report` 不是"结束"；如果存在 Remaining TopK，必须继续循环

### 停止条件
- 全部向量的所有候选都已提交为 final（VULN/SAFE）
- 或已标记为 NEEDS_DEEPER 并在 reasoning 中写明阻断原因

## 审计向量

21 个漏洞向量（`vectors/` 目录）：

| 模式 | 向量 | 说明 |
|------|------|------|
| sink | `rce` `sqli` `xss` `ssrf` `deser` `xxe` `ssti` `lfi` `jndi` `file` `reflect` `expr` `redirect` `traversal` `log` `view` `auth` `crypto` | 基于 sink 可达性分析 |
| absence | `noauth` | 检测无认证注解的端点 |
| config | `config-audit` | 扫描配置文件不安全配置和硬编码凭据 |
| sink | `info-leak` | 检测 printStackTrace / System.out 等信息泄露 |

默认执行队列（20 个）定义在 `vectors/default_queue.yaml`（不含 `traversal`）。
