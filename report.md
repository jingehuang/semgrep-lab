# Semgrep 作业报告：不安全的 `yaml.load()`

## 1. 目标漏洞 / 坏模式

**Python 中使用 `yaml.load()` 未显式指定 `SafeLoader`**，对应 CWE-502（不可信数据反序列化）。

- **危害**：PyYAML 默认的 `Loader`（以及历史上的 `FullLoader`、`UnsafeLoader`）会在反序列化时执行 YAML 标签如 `!!python/object/apply:os.system`，将任意攻击者可控的 YAML 输入直接变成**远程代码执行（RCE）**。
- **PyYAML 6.0** 终于把默认 Loader 改成必须显式传参，但**大量生产代码**仍在使用 `yaml.load(data)` 的老写法。

## 2. 为什么适合写成规则（可重复判据）

人工审计时的判据是一句话：**"只要看到 `yaml.load(...)` 调用，且没有把 `Loader` 设成 `SafeLoader`/`CSafeLoader`，就报警"**。

这个判据满足"可规则化"的三个条件：

1. **语法级可识别**：关键信号就是一个 `yaml.load` 调用的 AST 节点，不需要跨函数数据流分析。
2. **安全与不安全写法是结构可区分的**：`yaml.safe_load(...)` 和 `yaml.load(..., Loader=yaml.SafeLoader)` 都是独立的语法形状，可以用 `pattern-not` 精确排除。
3. **判据稳定**：不依赖具体变量名、业务字段，不同项目复制过去仍然有效。

相比"靠代码注释猜业务意图"之类的判据，这条规则有**明确的可重复性**，也是 Semgrep 最适合的使用场景。

## 3. 规则解释

规则文件：[`rules/yaml_load_unsafe.yaml`](rules/yaml_load_unsafe.yaml)

```yaml
patterns:
  - pattern: yaml.load(...)                              # (A) 命中所有 yaml.load 调用
  - pattern-not: yaml.load(..., Loader=yaml.SafeLoader)  # (B) 排除 SafeLoader
  - pattern-not: yaml.load(..., Loader=yaml.CSafeLoader) # (C) 排除 C 加速 SafeLoader
  - pattern-not: yaml.load("...", ...)                   # (D) 排除字面量常量
```

- **(A)** 是宽粗鲁的初始命中，`...` 匹配任意参数列表，覆盖包括 `yaml.load(x)`、`yaml.load(x, Loader=yaml.FullLoader)`、`yaml.load(x, Loader=yaml.UnsafeLoader)` 的所有危险写法。
- **(B)/(C)** 用 `pattern-not` 精确排除唯一的安全写法——显式传入 `SafeLoader` 或 `CSafeLoader`。注意 `FullLoader` **不算**安全（PyYAML < 5.4 仍可被绕过 RCE），所以没在这里排除。
- **(D)** 工程化加强：对 `yaml.load("key: val")` 这类字面量字符串不报警。doctest、fixture、文档示例里大量存在字面量 YAML，这些不是外部输入。这一条明显体现了"粗规则 → 加 pattern-not 降 FP"的迭代流程（讲义 §7.2）。

另外没有用 `yaml.safe_load(...)` 作为 `pattern-not`——因为 `yaml.safe_load` 从名字上就不会匹配 `yaml.load(...)`，不需要排除。

## 4. 扫描结果

对 `src/` 下 3 个文件扫描，得到 4 条命中（见 [`output/semgrep.txt`](output/semgrep.txt) / [`output/semgrep.json`](output/semgrep.json)）：

| 文件              | 行 | 代码片段                                    | 是否真阳性 |
| ----------------- | -- | ------------------------------------------- | ---------- |
| `src/server.py`   | 12 | `yaml.load(raw)`                            | ✅ TP     |
| `src/server.py`   | 20 | `yaml.load(raw, Loader=yaml.FullLoader)`    | ✅ TP     |
| `src/loader.py`   | 9  | `yaml.load(f)`                              | ✅ TP     |
| `src/loader.py`   | 15 | `yaml.load(f, Loader=yaml.UnsafeLoader)`    | ✅ TP     |

被**正确忽略**的安全写法（位于 `src/loader.py` 和 `src/test_loader.py`）：
- `yaml.load(f, Loader=yaml.SafeLoader)`（loader.py:21）
- `yaml.safe_load(f)`（loader.py:27）
- `yaml.load("version: 1\nname: demo")`（test_loader.py:7，字面量）
- `yaml.dump(payload)`（test_loader.py:14，非 `yaml.load` API）

## 5. 误报 / 漏报与局限

### 可能的误报（FP）

- **命名冲突**：某个用户类也定义了 `yaml.load(...)` 同名方法。Semgrep 的 pattern 本质是语法匹配，不做类型检查，所以 `class Foo: self.yaml.load(...)` 会被命中。缓解：加 `metavariable-pattern` 约束 `yaml` 是模块级别的 `import`。
- **字面量 + f-string**：`yaml.load(f"version: {1}")` 目前被 (D) 排除为"字面量"，但其实 f-string 可能拼接外部内容。当前规则接受这个 FP（对应性更偏"简单安全"的取舍）。

### 可能的漏报（FN）

- **别名导入**：`import yaml as y; y.load(data)`——规则写的是 `yaml.load`，别名不会命中。
- **从模块 `from yaml import load`**：直接 `load(data)` 也会漏。
- **通过变量引用 Loader**：`loader_cls = yaml.Loader; yaml.load(data, Loader=loader_cls)` 不会被 (B)/(C) 排除——但**这种写法默认也不安全**，所以这是"误把不安全写法漏掉"的 FN。
- **其它反序列化家族**：`ruamel.yaml`、`pickle.loads`、`marshal.loads` 都不在规则覆盖范围内——有意选择了"单一坏 API 的规则"而非大而全的反序列化规则。

### 我这条规则故意不覆盖的变体（limitation）

1. **别名导入 / `from yaml import load`** — 覆盖它们需要加 `pattern-either` 和一堆具名 variant，会把规则膨胀到 20+ 行；对讲义训练目的不成比例。
2. **非 `yaml` 模块的其它反序列化 API**（pickle、marshal、dill） — 它们是独立的规则单元，应该各自成文件。
3. **数据流追踪**（输入真来自请求 vs. 可信配置） — 那是 taint 模式的范畴（讲义 §6），本规则只做语法级命中。

## 6. 运行方式

```bash
# 激活环境
conda activate test

# 自测（需要解除代理变量）
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy
cd /workspace/lixinlei/semgrep-lab
semgrep --test rules/

# 扫描
semgrep -c rules/yaml_load_unsafe.yaml src/                        # 人读
semgrep -c rules/yaml_load_unsafe.yaml src/ --json -o output/semgrep.json
```
