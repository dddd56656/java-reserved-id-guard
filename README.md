# java-reserved-id-guard

一个精简、离线、面向防御的 **Java 17** 工具库与命令行 JSON 工具，用于**保留身份规范化（Canonicalization）**、**Unicode UTS #39 易混淆字符（Confusable）骨架检测**，以及 **CWE-184 禁止输入不完整（Incomplete List of Disallowed Inputs）策略审计**。

> **免责声明与背景边界**：本项目选题受本地情报记录 `intel/corpus.jsonl:c9eadaac2e2d569b`（**CVE-2026-133146**：Ping Identity PingAM，CWE-184，CISA KEV 收录日期 `2026-12-17`，修复截止日期 `2026-12-20`）所代表的漏洞类别启发而构建。本仓库为**通用防御性校验与策略审计示例工具**，非 PingAM 官方补丁或插件，亦不包含任何 PingAM 内部实现细节、私有代码或真实漏洞利用载荷；所有样本策略与测试向量均为合成数据。

## 核心功能

1. **多阶段保留身份校验（`IdentityGuard`）**
   - 默认内置 15 个保守保留身份（`admin`、`administrator`、`root`、`system`、`superuser`、`anonymous`、`guest`、`support`、`security`、`operator`、`amadmin`、`service`、`owner`、`noreply`、`postmaster`），支持通过 `.json` 或换行文本文件扩展或覆盖。
   - 白名单优先策略（`IdentityPolicy`）：支持配置长度上下限（硬上限 `4096` 字符，防止无界内存/CPU 消耗）、邮箱模式（`+tag` 子地址剥离、可选本地部分点号折叠 `.`）、允许正则、混合脚本阻断、易混淆骨架阻断、不可见/双向控制字符阻断与百分号编码阻断。
   - 稳定规则编号：
     - `IDG001`：空值、长度越界、首尾空白或控制字符（`Cc`）
     - `IDG002`：不可见、零宽、格式或双向文本覆盖字符（`Cf` / `DEFAULT_IGNORABLE_CODE_POINT`，如 `U+200B`、`U+200D`、`U+202E`、`U+2066`、`U+FEFF`）
     - `IDG003`：百分号编码绕过（如 `%61dmin`、`%2561dmin`、`%00`，最多有界解码 3 轮）或非法分隔符位置（首尾点、连续点、路径分隔符等）
     - `IDG004`：NFKC 或非 ASCII 大小写折叠差异（全角 `ａｄｍｉｎ`、罗马数字 `ⅰ`、连字 `ﬁ`、开尔文符 `K`、土耳其语 `İ`/`ı`）
     - `IDG005`：UTS #39 易混淆骨架与保留身份碰撞（复用 ICU4J `SpoofChecker.getSkeleton`，如西里尔 `аdmin`、希腊 `Αdmin`、ASCII `rn`→`m` 碰撞 `systern`→`system`）
     - `IDG006`：规范化后精确命中保留身份（含邮箱 `+tag` 子地址与可选点号折叠，如 `Admin+test@example.com`、`a.d.m.i.n@example.com`）
     - `IDG007`：混合脚本或限制等级违规（`SINGLE_SCRIPT_RESTRICTIVE` / `MIXED_NUMBERS`）
     - `IDG008`：CWE-184 白名单正则校验失败
   - 所有输出字段均通过 `TextSanitizer.escapeForDisplay` 对控制/不可见/非 ASCII 字符执行 `\uXXXX` 转义，避免 CLI JSON 日志注入终端控制序列或双向欺骗字符。

2. **IAM 策略配置审计（`PolicyAuditor`）**
   - 支持读取 UTF-8 `.json` 与 `.properties` 策略配置文件（单文件硬上限 `1 MiB`），检测以下 CWE-184 反模式：
     - `AUD001`：仅黑名单模式（`denylist`/`blacklist`）或缺失/过于宽松的白名单正则（如 `.*`）
     - `AUD002`：禁用或缺失 NFKC Unicode 规范化
     - `AUD003`：禁用大小写折叠、开启 `localeSensitive: true`、配置非 `ROOT` 语言环境（如 `tr`）或使用不安全的 `.toLowerCase()` 提示
     - `AUD004`：禁用 UTS #39 易混淆检测或混合脚本检测
     - `AUD005`：保留列表缺失核心高权身份，或包含未规范化条目（如 `Admin`）及易混淆重复项（如 `\u0430dmin`）
     - `AUD006`：禁用不可见/双向字符或百分号编码检测
   - 内置合成样本：`samples/policy-clean.json`、`samples/policy-flawed.json`、`samples/policy-flawed.properties`。

3. **JSON 命令行接口（`Main`）**
   - `check --identity <val> [--reserved-file <path>] [--policy <path>] [--email-mode]`
   - `audit-policy --file <path>`
   - `demo`：确定性对比 `trimmed.toLowerCase(Locale.ROOT)`、`trimmed.toLowerCase(Locale.forLanguageTag("tr"))` 两个朴素基线与 `IdentityGuard`
   - 显式退出码：`0` = 允许/合规/演示零漏报零误报，`2` = 阻断/检出策略缺陷，`1` = 参数/配置/IO 错误

## 复用清单 vs 薄胶水代码

本工具不自研 Unicode 规范化表或易混淆映射表，直接复用成熟开源库与国际标准：

| 依赖 / 插件 | 精确坐标与版本 | 许可证 | 职责 |
| --- | --- | --- | --- |
| ICU4J | `com.ibm.icu:icu4j:79.1` | Unicode-3.0 | `Normalizer2`（NFKC / NFKC_Casefold）、`SpoofChecker`（UTS #39 骨架、限制等级、混合数字）、`UCharacter`/`UProperty` 字符属性 |
| Jackson Databind | `com.fasterxml.jackson.core:jackson-databind:2.17.2` | Apache License 2.0 | JSON 配置解析与 CLI 结构化 JSON 输出 |
| JUnit Jupiter | `org.junit.jupiter:junit-jupiter:5.10.3`（test） | Eclipse Public License v2.0 | 单元测试与参数化测试 |
| Maven 构建插件 | `maven-resources-plugin:3.3.1`、`maven-compiler-plugin:3.13.0`、`maven-surefire-plugin:3.2.5`、`maven-jar-plugin:3.4.2`、`maven-shade-plugin:3.5.0` | Apache License 2.0 | UTF-8 编译（`-release 17 -Xlint:all`）、测试、打包与可执行 Uber-JAR |

薄胶水代码（`src/main/java/io/github/dddd56656/reservedid/`）：
- `RuleCode`、`Finding`、`CheckResult`、`PolicyAuditReport`：规则枚举与不可变 Java 17 Record 模型
- `IdentityPolicy`、`ReservedIdentitySet`：策略校验与保留身份注册表（含预计算 UTS #39 骨架）
- `TextSanitizer`：转义输出、空白/控制/不可见字符探测与有界百分号解码
- `IdentityGuard`、`PolicyAuditor`、`DemoRunner`、`Main`：检查流水线、策略审计器、基线对比演示与 CLI 入口

## 实测环境、构建、测试与 CLI 结果

### 环境与产物
- 构建工具：`Apache Maven 3.9.5`（运行于 `Eclipse Adoptium OpenJDK 17.0.20.1`），PATH 运行时：`Microsoft OpenJDK 17.0.21.0.2`
- 编码策略：已在 `pom.xml` 中显式固定 `project.build.sourceEncoding=UTF-8`、`maven.compiler.encoding=UTF-8`、Surefire `-Dfile.encoding=UTF-8`，避免 Windows 默认 GBK 编码导致 Unicode 损坏
- 实测构建产物（已加入 `.gitignore`，不提交至 Git）：
  - 瘦包：`target/java-reserved-id-guard-0.1.0.jar`（`48,499` B / `0.05 MB`）
  - 可执行 Uber-JAR：`target/java-reserved-id-guard-0.1.0-all.jar`（`17,606,398` B / `16.79 MB`）

### 构建与单元测试
```bash
mvn -B test package
```
实测结果：编译零错误零警告（`-Xlint:all`），`BUILD SUCCESS`；Surefire 汇总：
- `IdentityGuardTest`: `Tests run: 18, Failures: 0, Errors: 0, Skipped: 0`
- `MainCliTest`: `Tests run: 4, Failures: 0, Errors: 0, Skipped: 0`
- `PolicyAuditorTest`: `Tests run: 5, Failures: 0, Errors: 0, Skipped: 0`
- 合计：**`Tests run: 27, Failures: 0, Errors: 0, Skipped: 0`**

### CLI 实测命令与输出摘要
```bash
# 正常用户名（退出码 0，allowed=true）
java -Dfile.encoding=UTF-8 -jar target/java-reserved-id-guard-0.1.0-all.jar check --identity alice

# 西里尔同形字符 \u0430dmin（退出码 2，骨架 "adrnin" 碰撞 "admin"，触发 IDG007/IDG005/IDG008）
java -Dfile.encoding=UTF-8 -jar target/java-reserved-id-guard-0.1.0-all.jar check --identity $'\u0430dmin'

# 邮箱 +tag 子地址绕过（退出码 2，canonical="admin@example.com"，触发 IDG006）
java -Dfile.encoding=UTF-8 -jar target/java-reserved-id-guard-0.1.0-all.jar check --identity 'Admin+test@example.com' --email-mode

# 合规策略样本（退出码 0，clean=true，findingCount=0）
java -Dfile.encoding=UTF-8 -jar target/java-reserved-id-guard-0.1.0-all.jar audit-policy --file samples/policy-clean.json

# 缺陷 JSON / Properties 策略样本（退出码均 2，均检出 AUD001~AUD006 共 6 项）
java -Dfile.encoding=UTF-8 -jar target/java-reserved-id-guard-0.1.0-all.jar audit-policy --file samples/policy-flawed.json
java -Dfile.encoding=UTF-8 -jar target/java-reserved-id-guard-0.1.0-all.jar audit-policy --file samples/policy-flawed.properties

# 合成对比演示（退出码 0）
java -Dfile.encoding=UTF-8 -jar target/java-reserved-id-guard-0.1.0-all.jar demo
```

`demo` 实测汇总（6 个正常样本 + 19 个绕过向量）：
- `benignTotal=6`, `benignAllowed=6`, `benignFalsePositives=0`
- `bypassTotal=19`, `naiveRootBypassed=16`, `naiveTurkishBypassed=16`, `guardBlocked=19`, `guardMissed=0`
- 双向土耳其语区域设置陷阱实测：
  - `ADMIN`（ASCII 大写 `I`）：`Locale.ROOT` 拦住，土耳其语 `Locale("tr")` 绕过（变为 `admın`），`IdentityGuard` 阻断（`IDG006`）
  - `ADM\u0130N`（土耳其语带点大写 `İ`）：`Locale.ROOT` 绕过（变为 `admi\u0307n`），土耳其语 `Locale("tr")` 拦住，`IdentityGuard` 阻断（`IDG004, IDG008`）
- `whitespace_admin`（`" admin "`）与 `control_nul`（`"admin\u0000"`）因 Java `String.trim()` 会裁剪 `<= U+0020` 字符而被两个朴素基线拦住，`IdentityGuard` 仍以 `IDG001, IDG006` 明确阻断；其余 16 个绕过向量（全角、罗马数字 `ⅰ`、连字 `ﬁ`、开尔文符 `K`、零宽空格/连接符、双向覆盖符、西里尔/希腊同形字、首尾点号、邮箱 `+tag` 与点号折叠、百分号编码 `%61dmin`、混合脚本用户名）同时绕过两个朴素基线，并被 `IdentityGuard` 全部阻断。

> Windows PowerShell 下若直接传递非 ASCII 字符参数，可用 `([char]0x0430) + 'dmin'` 构造后传入 `java -Dfile.encoding=UTF-8 -jar ...`。

## 已核验参考资料

以下外部链接均已在 `2026-12-19` 实际发起 HTTP 请求核验状态码：

- [NVD — CVE-2026-133146](https://nvd.nist.gov/vuln/detail/CVE-2026-133146)（HTTP `200`，规范化路径 `/vuln/detail/cve-2026-133146`）
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)（HTTP `200`）
- [CWE-184: Incomplete List of Disallowed Inputs](https://cwe.mitre.org/data/definitions/184.html)（HTTP `200`）
- [Unicode UTS #39: Unicode Security Mechanisms](https://www.unicode.org/reports/tr39/)（HTTP `200`）
- [ICU 官方网站](https://icu.unicode.org/)（HTTP `200`）
- [ICU4J User Guide](https://unicode-org.github.io/icu/userguide/icu4j/)（HTTP `200`）
- [ICU4J `SpoofChecker` API 文档](https://unicode-org.github.io/icu-docs/apidoc/released/icu4j/com/ibm/icu/text/SpoofChecker.html)（HTTP `200`）
- [unicode-org/icu GitHub 仓库](https://github.com/unicode-org/icu)（HTTP `200`）
- [RFC 8264: PRECIS Framework](https://www.rfc-editor.org/info/rfc8264/)（`rfc8264` 重定向 HTTP `200`）
- [RFC 8265: Preparation, Enforcement, and Comparison of Internationalized Strings Representing Usernames and Passwords](https://www.rfc-editor.org/info/rfc8265/)（`rfc8265` 重定向 HTTP `200`）
- [FasterXML/jackson-databind](https://github.com/FasterXML/jackson-databind)（HTTP `200`）
- [JUnit 5](https://junit.org/)（`junit.org/junit5/` 重定向 HTTP `200`）

## 诚实限制说明

1. **离线防御工具**：本工具不连接任何 IAM、LDAP、OAuth 或 PingAM 服务，不提供在线拦截中间件或官方补丁。
2. **标准骨架边界**：UTS #39 `skeleton` 基于标准易混淆字符表，无法完全替代具体渲染字体下的视觉字形检测，也不能替代服务端 RBAC/ABAC 授权校验、唯一性约束事务或身份提供商自身的规范化逻辑。
3. **默认策略偏严格**：默认允许规则面向纯 ASCII 标识符，若业务需支持国际化用户名（Unicode 标识符），应结合 RFC 8265 PRECIS Profile 调整策略并重新评估碰撞风险。
4. **邮箱点号折叠可配置**：并非所有邮件系统都忽略本地部分中的点号（如 Gmail 风格），`stripDotsInLocalPart` 可在 `IdentityPolicy` 中关闭，以免误伤需要区分点号的域。
5. **合成测试与云端 CI**：`samples/` 与 `demo` 向量均为合成数据；`.github/workflows/ci.yml`（Ubuntu + JDK 17 Temurin）待推送后由 GitHub Actions 实际运行验证。
