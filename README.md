# 共享经营台账的对象授权缺口审计

入口和读取节点用合成代号。calls 给出已抽取的静态关系，无可执行请求。资料均为本地合成记录。

以 Python 3.11.2 运行，无第三方依赖。`records/` 中的 `rights`、`graph`、`evidence` 对应独立来源。每份材料是 JSON 对象数组，`id` 在同一来源内唯一。报告和观察的时间以各原始记录给出的字段为准。

```sh
python3 -m unittest -v
python3 records_view.py
```

资料入口列出来源、记录标识及条数。通过 `--source` 指定来源，`--offset` 和 `--limit` 限定读取的位置与数量。`--records` 可指定同样结构的其他资料目录。

---

## 本地审计工具 `audit.py`

`audit.py` 只读本地合成摘要，不发起任何请求。它把**脱敏入口/静态调用摘要（graph）**、
**授权对象约定（rights）** 和**测试证明/现网路由/发布回执（evidence）** 按真实读取路径
（`entry@version` 及其 `linked_route → deliver` 链）合并核对，输出：

- 未绑定所属对象即提交后台任务（schedule/enqueue/…）；
- 成品（download/attachment）访问是否沿用入口原有范围；
- 动态分支 `unconfirmed` / `unverified` / `dynamic` 等摘要不足 → **未知范围登记**；
- 共享对象已批准范围（如 joint_sheet / `j-7`）核验后保留可用，不做“一刀切”封禁；
- 测试证明按版本与授权对象复核（页面回归不能代替成品授权证据）；
- 实际发布包/现网 routes 中“任务入口 + 成品访问入口”是否齐备，旧缺口版本是否仍在现网；
- 同一读取路径上的 graph、evidence、release 发现合并为一条缺口。

### 常用命令

```sh
# 完整 JSON 审计报告（默认读取 ./records）
python3 audit.py

# 中文 Markdown 报告
python3 audit.py --format md

# 业务经办三问
python3 audit.py --view boundaries   # 哪类记录需补边界
python3 audit.py --view shared       # 有哪些共同账仍可用
python3 audit.py --view fixes        # 哪份修复还缺证据

# 其他视图：gaps / unknown / evidence / releases / paths / summary
python3 audit.py --view releases

# 存档报告
python3 audit.py --format md --out audit-report.md
python3 audit.py --out audit-report.json

# CI 门槛：有确认缺口或发布包不齐备/现网暴露缺口时退出 1
python3 audit.py --check
# 严格模式：未知范围、缺证据修复、仅证据缺口也判不通过
python3 audit.py --check --strict

# 修订后：以上一轮 JSON 报告为基线，对照变动的授权对象/路径复核证明
python3 audit.py examples/revised/records \
  --baseline audit-report.json --view all
```

`audit.py [目录]` 的位置参数等价于 `--records DIR`；维护组分别提供的角色、区域约定等
可放进同一资料目录，或用 `--also-records DIR` 追加多个目录（同来源记录合并，跨目录
重复 id 会报错）。

### 维护组三类约定输入（可选，提供后自动识别）

| 关注点 | 建议文件/形状 | 作用 |
| --- | --- | --- |
| 登录角色 | `roles.json`：`{role, entries|grants|permissions}` | 登记角色→入口授权；角色核对不替代对象级核对 |
| 组织与记录所属区域约定 | `scope_conventions.json`：`{object|object_kind, boundary, caller_field, record_field, rule}` | 解释 `member_org` / 区域 / `approved_project` 边界如何匹配 |
| 各读取环节在哪个对象核对权限 | `step_checks.json`：`{entry, version, step|call, object, timing}`，`timing` 如 `before_schedule` / `after_schedule` / `before_fetch` | 权威补齐“读取环节→rights 对象→核对时机”，可消除未知项或确认“先入队后核对” |

未提供这些来源时，报告的 `conventions` 段会明确“未提供”，相关路径保持未知范围登记，
不会替维护组推定对象类别。来源类型同时按文件名和记录形状识别（例如带 `test_scope`
或 `routes` 的记录归入 evidence）。

### 判定状态

- 授权结论 `authorization_verdict`：`covered` / `gap` / `unknown` / `not_assessed`
- 证据结论 `evidence_verdict`：`sufficient` / `partial` / `missing` / `no_proof`
- 合并缺口 `gap_type`：`authorization`（含 gap/unknown）或 `evidence_only`
- 发布结论：`complete` / `incomplete` / `unknown_or_pending` / `gap_in_package`

### 样例与测试

- `examples/revised/records/` 是“修订后且约定齐备”的合成资料：r3 打印在 `schedule`
  前完成对象核对、成品 `scope_from_origin=true`、proof-4 含 `artifact_check=true`
  且覆盖 download、发布 routes 同时含 print 与 download、回执 `verified`、j-7 保留。
  该目录通过 `python3 audit.py examples/revised/records --check --strict`（退出 0）。
- `audit-report.md` / `audit-report.json` 是对当前 `records/` 的核对结果。
- `test_audit.py` 覆盖当前资料结论、合并、未知登记、共享范围保留、证据版本适用、
  基线对象变动复核、发布齐备性与 CLI；`python3 -m unittest` 全部通过。
