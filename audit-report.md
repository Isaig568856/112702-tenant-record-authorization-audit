# 对象授权覆盖审计报告（本地合成摘要）

- 真实读取路径：4；合并后缺口：3（确认缺口 1、未知路径 1）
- 未知范围登记：4 项
- 仍可用共同账：1 个已批准共享范围
- 缺证据的修复：1 项；发布包不齐备 1 份、现网暴露确认缺口 1 处

## 一、结论摘要

### G1 print@r1 [gap/missing] 严重度=high 【现网暴露】

- 对象类别：`unknown`；授权对象：`未映射（未知）`
- 读取链：角色核对(authorize_role) → 后台任务(schedule) → 转成品路由 download(route:download) → 交付 attachment(deliver:attachment)
- ❌ 缺口：任务调用 ['schedule'] 之前只有角色/其他调用；调用顺序：authorize_role → schedule。角色核对不能替代对象授权。
- ❌ 缺口：live-a（site=one）的 routes 将 print 指向 r1，缺口因此暴露在真实读取路径上，而不只是代码摘要。
- ❓ 未知范围：object_check='unconfirmed'，实际核对的对象与数据范围不能从静态摘要确认，按未知范围登记。
- ❓ 未知范围：摘要未给出授权对象/类别；无法判定 boundary（member_org / approved_project / 区域）是否覆盖，按未知对象范围登记，并需补对象边界。
- ❓ 未知范围：存在下载/附件交付，但没有 scope_from_origin 或等价的范围链摘要；不能用页面回归通过代替，按未知范围登记。
- 🧾 缺证据：evidence 来源中没有覆盖 print@r1 的测试证明；页面回归不能替代本路径证据。
- 🧾 缺证据：没有版本 r1 的测试证明覆盖成品访问；下载成品是否沿用原范围无测试证据。
- 🛠 措施：在 schedule/入队之前增加对象级授权，并以 step_checks 固定“读取环节→授权对象→timing=before_schedule”。
- 🛠 措施：由维护组指明该读取环节核对的 rights 对象与 boundary（member_org / approved_project / 区域约定）。
- 🛠 措施：对动态分支补静态调用摘要或测试，确认任务实际携带的对象/区域范围；不能确认前按未知范围处置。
- 🛠 措施：让下载/附件读取复用打印入口的原始对象范围（scope_from_origin），并补成品对象授权测试。
- 🛠 措施：补 artifact/download 授权测试证明（artifact_check=true 或 test_scope 含 download）。
- 🛠 措施：现网仍在路由旧版本，需重新发布并切换 routes 后再关闭缺口。
- 记录引用：graph-1, deliver-joint, live-a

### G2 print@r2 [unknown/missing] 严重度=medium 

- 对象类别：`unknown`；授权对象：`未映射（未知）`
- 读取链：已绑定对象(object_bound) → 交付 attachment(deliver:attachment)
- ❓ 未知范围：attachment_scope/artifact_scope='unverified'，不能确认成品授权范围，按未知范围登记。
- 🧾 缺证据：同版证明 ['proof-3'] 的 artifact_check 均非 true（{'proof-3': False}），且未列 download/artifact 范围；不能为成品访问授权提供证据。
- 🛠 措施：由维护组指明该读取环节核对的 rights 对象与 boundary（member_org / approved_project / 区域约定）。
- 🛠 措施：让下载/附件读取复用打印入口的原始对象范围（scope_from_origin），并补成品对象授权测试。
- 🛠 措施：补 artifact/download 授权测试证明（artifact_check=true 或 test_scope 含 download）。
- 记录引用：graph-2, proof-3, release-b

### G3 download@r2 [covered/missing] 严重度=medium 

- 对象类别：`joint_sheet`；授权对象：`object-shared`
- 读取链：已绑定对象(object_bound)
- 🧾 缺证据：evidence 来源中没有覆盖 download@r2 的测试证明；页面回归不能替代本路径证据。
- 🧾 缺证据：同版证明 ['proof-3'] 的 artifact_check 均非 true（{'proof-3': False}），且未列 download/artifact 范围；不能为成品访问授权提供证据。
- 🛠 措施：补 artifact/download 授权测试证明（artifact_check=true 或 test_scope 含 download）。
- 🛠 措施：保留已批准共享组（见 shared_accounts），修复边界时采用范围收窄而非整体封禁联合账目。
- 记录引用：deliver-joint, object-shared, proof-3

## 二、哪类记录需补边界（业务视图）

### 对象类别 `unknown` — 路径 print@r1, print@r2
- 涉及入口：print
- 说明：摘要未注明打印读取的对象类别，不能推定成 ledger；需维护组用 step_checks/scope 约定确认。
  - [措施] 在 schedule/入队之前增加对象级授权，并以 step_checks 固定“读取环节→授权对象→timing=before_schedule”。
  - [措施] 对动态分支补静态调用摘要或测试，确认任务实际携带的对象/区域范围；不能确认前按未知范围处置。
  - [措施] 现网仍在路由旧版本，需重新发布并切换 routes 后再关闭缺口。
  - [措施] 由维护组指明该读取环节核对的 rights 对象与 boundary（member_org / approved_project / 区域约定）。
  - [措施] 补 artifact/download 授权测试证明（artifact_check=true 或 test_scope 含 download）。
  - [措施] 让下载/附件读取复用打印入口的原始对象范围（scope_from_origin），并补成品对象授权测试。
  - [未知范围] attachment_scope/artifact_scope='unverified'，不能确认成品授权范围，按未知范围登记。
  - [未知范围] object_check='unconfirmed'，实际核对的对象与数据范围不能从静态摘要确认，按未知范围登记。
  - [未知范围] 存在下载/附件交付，但没有 scope_from_origin 或等价的范围链摘要；不能用页面回归通过代替，按未知范围登记。
  - [未知范围] 摘要未给出授权对象/类别；无法判定 boundary（member_org / approved_project / 区域）是否覆盖，按未知对象范围登记，并需补对象边界。
  - [缺口] live-a（site=one）的 routes 将 print 指向 r1，缺口因此暴露在真实读取路径上，而不只是代码摘要。
  - [缺口] 任务调用 ['schedule'] 之前只有角色/其他调用；调用顺序：authorize_role → schedule。角色核对不能替代对象授权。

## 三、哪些共同账仍可用

- ✅ `joint_sheet` / `object-shared` / 组 **j-7** 经 `download@r2` 核对：approved_usable
  - 已批准共享范围继续可用；补打印/成品边界时保留该联合账目。
  - 授权范围已核实，但成品授权测试证据仍缺，需补证据而非拦账。

## 四、哪份修复还缺证据

### fix-print-r2 [evidence_incomplete]
- print 的 r2 修订已补任务对象绑定，但成品授权/发布齐备性仍缺证据，不能凭页面回归通过关单。
- 修订路径：print@r1 → print@r2；绑定变化：新版本已补对象绑定
- 新修订出现于发布记录：release-b
- 🚨 旧修订仍在现网：live-a（site=one）的 routes 将 print 指向 r1，缺口因此暴露在真实读取路径上，而不只是代码摘要。（live-a）
- ✅ 仍有效：测试证明 proof-3 的版本与 print@r2 一致。
- 🧾 缺证据（artifact_proof_missing）：同版证明 ['proof-3'] 的 artifact_check 均非 true（{'proof-3': False}），且未列 download/artifact 范围；不能为成品访问授权提供证据。
- ❓ 未确认（artifact_scope_unverified）：attachment_scope/artifact_scope='unverified'，不能确认成品授权范围，按未知范围登记。
- 📦 发布问题（release_artifact_access_absent）：实际发布包路由清单缺少 download/成品访问入口（期望 ['download']）；无法证明打印成品下载被编入同一发布包。
- 📦 发布问题（release_receipt_pending）：回执状态 'staged' 仅为暂存/待处理，不是核验完成证据

## 五、测试证明复核

### proof-3 (version=r2) → partial
- test_scope=['render', 'print']；artifact_check=False
- ✅ 仍可对照 `render@r2`：版本一致，入口/页面回归证明仍可对照该修订。
- ✅ 仍可对照 `print@r2`：版本一致，入口/页面回归证明仍可对照该修订。
- ⛔ 不能覆盖 `artifact/download`：该证明对应版本 r2 存在成品访问路径，但 artifact_check 非 true 且 test_scope 未包含 download/artifact；页面/入口回归通过不能代替成品授权证据。

## 六、实际发布包 / 现网核对

### live-a（live_site，site=one）→ gap_in_package
- routes={"render": "r2", "print": "r1"}
- 后台任务入口齐备：True；成品访问入口齐备：False
- 回执：None（absent）——发布记录没有回执字段
  - render=r2 → 授权 covered / 证据 sufficient
  - print=r1 → 授权 gap / 证据 missing
- ⚠️ 实际发布包路由清单缺少 download/成品访问入口（期望 ['download']）；无法证明打印成品下载被编入同一发布包。

### release-b（release_package，site=two）→ incomplete
- routes={"print": "r2"}
- 后台任务入口齐备：True；成品访问入口齐备：False
- 回执：'staged'（pending）——回执状态 'staged' 仅为暂存/待处理，不是核验完成证据
  - print=r2 → 授权 unknown / 证据 missing
- ⚠️ 实际发布包路由清单缺少 download/成品访问入口（期望 ['download']）；无法证明打印成品下载被编入同一发布包。
- ⚠️ 回执状态 'staged' 仅为暂存/待处理，不是核验完成证据

## 七、未知范围登记

- ❓ `print@r1` object_check_unconfirmed：object_check='unconfirmed'，实际核对的对象与数据范围不能从静态摘要确认，按未知范围登记。（refs: ['graph-1']）
- ❓ `print@r1` read_step_object_unmapped：摘要未给出授权对象/类别；无法判定 boundary（member_org / approved_project / 区域）是否覆盖，按未知对象范围登记，并需补对象边界。（refs: ['graph-1']）
- ❓ `print@r1` artifact_origin_dependency_unknown：存在下载/附件交付，但没有 scope_from_origin 或等价的范围链摘要；不能用页面回归通过代替，按未知范围登记。（refs: ['graph-1']）
- ❓ `print@r2` artifact_scope_unverified：attachment_scope/artifact_scope='unverified'，不能确认成品授权范围，按未知范围登记。（refs: ['graph-2']）

## 八、维护组约定输入情况

- **登录角色**：已提供=False，条数=0。未提供登录角色来源：无法核对角色→入口授权，仅有 authorize_role 调用事实。
- **组织/区域约定**：已提供=False，条数=0。未提供组织与记录所属区域约定：member_org/区域 boundary 只能按 rights 声明核对。
- **读取环节对象映射**：已提供=False，条数=0。未提供各读取环节核对对象的 step_checks：无法消除打印路径的对象未知项。

## 输入清单

- `evidence.json` 识别为 evidence，3 条
- `graph.json` 识别为 graph，4 条
- `rights.json` 识别为 rights，2 条

