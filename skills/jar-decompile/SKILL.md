---
name: jar-decompile
description: JAR/WAR 反编译 + 黑名单过滤 + 嵌套 JAR 递归处理。将字节码反编译为 Java 源码，自动过滤第三方依赖，递归处理 Spring Boot fat JAR 中的嵌套 JAR，输出纯净业务代码供 /code-audit 审计。
whenToUse: 反编译 JAR/WAR 包、提取业务代码、为代码审计准备源码
priority: 3
alwaysApply: false
---

# jar-decompile（反编译 + 黑名单过滤）

## 环境要求

- **Python 3+**
- **Java 8+**（CFR 反编译器，默认）
- **JDK 21+**（fernflower 反编译器，可选；`--decompiler auto` 自动检测）
- **无需 GUI、无需 MCP 服务**

## 数据源

- **反编译器**：`bin/cfr-0.152.jar`（JDK 6-14）或 `bin/fernflower.jar`（JDK 21+）
- **黑名单**：复用 `../jar-audit/assets/blacklist-vector.txt`（~360 条规则，覆盖 Spring/Apache/Google/云 SDK 等常见第三方库）

## 禁止事项

- **禁止 AI 重新写 Python/正则/临时脚本**去解析输出；只能调用已存在的 `python scripts/decompile.py`
- **禁止修改原始 JAR/WAR 文件**
- **禁止在系统目录创建输出**（必须在项目目录下）

## 环境约束

- **Java 版本自动检测**：CFR（默认），fernflower 需显式 `--decompiler fernflower`（需 JDK 21+）
- **fernflower 需要 JDK 21+**：若当前 JDK < 21，自动降级到 CFR
- **黑名单默认使用向量级**（更全面）：可用 `--blacklist <path>` 指定其他黑名单文件

## 命令参考

用 `python scripts/decompile.py`（或 `python3`）：

### 基本用法（推荐）

```bash
cd <skill-root>
python scripts/decompile.py --jar /path/to/target.jar
```

### 完整选项

```
python scripts/decompile.py --jar <target.jar|war> [选项]

选项:
  --output <dir>           输出目录（默认: ./decompile-output）
  --blacklist <path>       黑名单文件（默认: ../jar-audit/assets/blacklist-vector.txt）
  --decompiler <auto|cfr|fernflower>  反编译器选择（默认: auto）
  --java-home <path>       指定 JAVA_HOME
  --keep-all               跳过黑名单过滤，保留全部源码
```

### 反编译器选择策略

| 模式 | JDK ≥ 21 | JDK < 21 |
|------|----------|----------|
| `auto`（默认） | CFR | CFR |
| `cfr` | 强制 CFR | CFR |
| `fernflower` | fernflower | 报错 |

## 处理流程

```
1. 反编译外层 JAR → .java 文件
2. 扫描嵌套 JAR（BOOT-INF/lib/、WEB-INF/lib/）→ 逐个反编译
3. 黑名单过滤 → 删除第三方包目录
4. 提取资源文件（.yml/.xml/.properties 等，含嵌套 JAR 中的）
5. 输出统计摘要
```

### 嵌套 JAR 处理

Spring Boot fat JAR 和 WAR 包中的嵌套 JAR 会被自动发现并逐个反编译：
- `BOOT-INF/lib/*.jar`（Spring Boot）
- `WEB-INF/lib/*.jar`（WAR）

每个嵌套 JAR 被提取到临时文件后用相同的反编译器处理，输出合并到同一输出目录。

## 输出结构

```
decompile-output/
├── com/example/controller/UserController.java   # 业务代码
├── com/example/service/OrderService.java
├── com/example/common/crypto/SmCryptoUtil.java     # 来自嵌套 JAR 的业务代码
├── application.yml                              # 配置文件（从 JAR 提取）
├── decompile-stats.json                         # 统计数据
└── ...（仅非黑名单的类和资源）
```

### 统计输出示例

```
==================================================
  反编译统计
==================================================
  总 .class 数:      3540
  反编译产出 (.java): 2100
  业务类（保留）:     120
  第三方类（过滤）:   1950
  内部类（合并）:     30
  反编译失败:        0
  嵌套 JAR:          45
  资源文件:          8
  输出目录:          /path/to/decompile-output
==================================================

反编译完成，共 120 个业务类（过滤 1950 个第三方类，合并 30 个内部类，处理 45 个嵌套 JAR）。
运行 /code-audit /path/to/decompile-output 开始审计。
```

统计关系：`总 .class 数 = 业务类 + 第三方类 + 内部类 + 反编译失败`

## 对接 code-audit

反编译完成后，运行 `/code-audit <output-dir>` 对反编译输出进行代码审计。

## 黑名单格式

复用 jar-audit 的黑名单格式：

```
# 注释
org/springframework/    # 包前缀匹配（尾部 /）
com/google/gson/        # 包前缀匹配
ch/qos/logback/         # 包前缀匹配
```

匹配规则：类路径以黑名单条目为前缀的类将被过滤。

## 错误处理

| 场景 | 行为 |
|------|------|
| fernflower 失败 | 自动降级到 CFR |
| 单个嵌套 JAR 损坏 | 跳过，继续处理其他 |
| 单个类反编译失败 | 跳过，记录到统计 |
| 黑名单文件不存在 | 警告并跳过过滤 |
| Java 未安装 | 报错退出 |
| JAR 格式损坏 | 报错退出 |
