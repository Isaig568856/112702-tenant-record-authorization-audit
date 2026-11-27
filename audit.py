"""经营台账对象授权审计工具（离线、仅标准库）。

输入为 records 目录下若干 JSON 对象数组，独立来源通常包括：

- rights*.json    授权对象与边界约定（对象、boundary、approved_groups）
- graph*.json     脱敏入口与静态调用摘要（entry/version/calls/对象绑定标记）
- evidence*.json  测试证明、现网路由、发布包回执

维护组另行提供的约定也会被自动识别并纳入：

- roles*.json / 含 role+entries(grants) 的来源       登录角色
- scope*.json / 含 record_field 等字段的来源          组织与记录所属区域约定
- step*check*.json / 含 step+object+timing 的来源     各读取环节在哪个对象上核对权限

审计结论分两个维度：

- authorization_verdict: covered | gap | unknown
- evidence_verdict:      sufficient | partial | missing | not_required

同一真实读取路径（entry@version 及其 linked_route / deliver 链）上的所有
问题合并为一条 gap，避免把一个缺口按记录条数重复计数。

用法：
    python3 audit.py                      # 完整 JSON 报告
    python3 audit.py --format md          # 中文 Markdown 报告
    python3 audit.py --view boundaries   # 哪类记录需补边界
    python3 audit.py --view shared       # 哪些共同账仍可用
    python3 audit.py --view fixes        # 哪份修复还缺证据
    python3 audit.py --check             # 存在确认缺口时退出码 1
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

try:  # 兼容从其他工作目录导入/执行
    from records_view import load_sources
except ImportError:  # pragma: no cover - 仅在脚本目录不在 sys.path 时触发
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from records_view import load_sources

DEFAULT_RECORDS = Path(__file__).with_name("records")

# ---- 状态与词表 -----------------------------------------------------------

PASS = "pass"
MISSING = "missing"
UNKNOWN = "unknown"
INFO = "info"

_STATUS_RANK = {INFO: 0, PASS: 1, UNKNOWN: 2, MISSING: 3}

UNKNOWN_RE = re.compile(
    r"unconfirm|unverif|unknown|indeterminate|dynamic|not[_\- ]?known|\btbd\b|pending",
    re.IGNORECASE,
)

# 后台任务提交类调用
TASK_CALL_RE = re.compile(
    r"schedul|enqueue|dispatch|submit|spawn|background|async[_\-]?task|"
    r"job|celery|worker|queue",
    re.IGNORECASE,
)
# 仅证明“登录角色”的调用，不是对象级授权
ROLE_CALL_RE = re.compile(r"role|login|authn|authenticate|session|principal", re.IGNORECASE)
# 对象级 / 范围级核对调用
OBJECT_CALL_RE = re.compile(
    r"object|scope|owner|boundary|tenant|\borg\b|region|permission|acl|"
    r"authorize|authz|allowed|filter_authorized",
    re.IGNORECASE,
)

PENDING_RECEIPT_RE = re.compile(r"stag|pend|draft|generat|process", re.IGNORECASE)
CONFIRMED_RECEIPT_RE = re.compile(
    r"verif|attest|sign|accept|final|record|complete|deploy|live", re.IGNORECASE
)

TASK_ENTRY_HINT_RE = re.compile(r"print|export|report|batch|task", re.IGNORECASE)
ARTIFACT_ENTRY_HINT_RE = re.compile(r"download|attachment|artifact|file|result", re.IGNORECASE)

TIME_KEYS = ("observed_at", "captured_at", "recorded_at", "checked_at",
             "timestamp", "date", "time")


# ---- 小工具 ---------------------------------------------------------------

def is_unknown_marker(value):
    """显式的“摘要不足以确认”标记，如 unconfirmed / unverified / dynamic。"""
    return isinstance(value, str) and bool(UNKNOWN_RE.search(value))


def record_time(row):
    """报告时间以原始记录字段为准；没有则返回 None。"""
    for key in TIME_KEYS:
        if key in row and row[key] not in (None, ""):
            return {"field": key, "value": row[key]}
    for key, value in row.items():
        if isinstance(key, str) and (key.endswith("_at") or key.endswith("_date")):
            return {"field": key, "value": value}
    return None


def call_name(call):
    if isinstance(call, str):
        return call
    if isinstance(call, dict):
        return call.get("call") or call.get("name") or call.get("step") or ""
    return ""


def classify_call(name):
    if TASK_CALL_RE.search(name or ""):
        return "task"
    if ROLE_CALL_RE.search(name or ""):
        return "role"
    if OBJECT_CALL_RE.search(name or ""):
        return "object"
    return "other"


def _first(row, *keys):
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return value
    return None


# ---- 来源识别 -------------------------------------------------------------

def detect_source_kind(name, rows):
    """识别来源类型：记录形状优先，文件名作为补充/裁决。无法识别返回 extra。

    形状信号扫描全部记录（同一 evidence 文件可能既有 proof 又有 routes）。
    """
    stem = name.lower()
    dict_rows = [r for r in rows if isinstance(r, dict)]

    any_proof = any(_shape_is_proof(r) for r in dict_rows)
    any_routes = any("routes" in r for r in dict_rows)
    any_roles = any(_shape_is_roles(r) for r in dict_rows)
    any_step = any(_shape_is_step_check(r) for r in dict_rows)
    any_convention = any(_shape_is_convention(r) for r in dict_rows)
    any_rights = any(_shape_is_rights(r) for r in dict_rows)
    any_graph = any("entry" in r for r in dict_rows)

    filename = _filename_family(stem)

    # 1) 强形状优先，避免 object_checks.json 因文件名含 object 被误判成 rights
    if any_proof or any_routes:
        return "evidence"
    if any_roles and not any_step:
        return "roles"
    if any_step:
        return "step_checks"
    if any_convention and not any_graph:
        return "scope_conventions"

    # 2) 文件名族（在弱形状之前，例如纯 roles 列表）
    if filename == "roles":
        return "roles"
    if filename == "step_checks":
        return "step_checks"
    if filename == "scope_conventions":
        return "scope_conventions"
    if filename == "evidence":
        return "evidence"
    if filename == "rights":
        return "rights"
    if filename == "graph":
        return "graph"

    # 3) 其余形状
    if any_rights:
        return "rights"
    if any_roles:
        return "roles"
    if any_convention:
        return "scope_conventions"
    if any_graph:
        return "graph"
    return "extra"


def _filename_family(stem):
    if any(t in stem for t in ("evidence", "proof", "test", "release",
                               "deploy", "live", "site", "package")):
        return "evidence"
    if "role" in stem or "login" in stem or "principal" in stem:
        return "roles"
    if any(t in stem for t in ("step_check", "stepcheck", "read_step",
                               "checks", "step", "object_map", "permission_map")):
        return "step_checks"
    if any(t in stem for t in ("scope", "region", "org", "convention")):
        return "scope_conventions"
    if any(t in stem for t in ("right", "authz", "grant", "object")):
        return "rights"
    if any(t in stem for t in ("graph", "call", "route_summary", "static")):
        return "graph"
    return None


def _shape_is_proof(row):
    return ("test_scope" in row or "artifact_check" in row or
            ("checks" in row
             and any(isinstance(c, str) and "auth" in c for c in row.get("checks", []))))


def _shape_is_roles(row):
    return ("role" in row and any(k in row for k in
            ("entries", "permissions", "grants", "allow_entries", "entry_scopes")))


def _shape_is_step_check(row):
    has_object = any(k in row for k in ("object", "object_ref", "object_id"))
    if not has_object:
        return False
    if "timing" in row and ("step" in row or "call" in row or "entry" in row):
        return True
    return ("entry" in row and ("step" in row or "call" in row)
            and not ("boundary" in row and "kind" in row))


def _shape_is_convention(row):
    return ("boundary" in row
            and any(k in row for k in ("record_field", "record_fields", "org_field",
                                       "caller_field", "match_rule", "rule",
                                       "caller", "record_match")))


def _shape_is_rights(row):
    return "boundary" in row and ("kind" in row or "object_kind" in row) \
        and "entry" not in row


def classify_sources(sources):
    """返回 kind -> [{"source": 来源名, "row": 记录}]，以及输入清单。"""
    buckets = {}
    inventory = []
    for name, rows in sorted(sources.items()):
        kind = detect_source_kind(name, rows)
        inventory.append({"source": name, "kind": kind, "count": len(rows),
                          "ids": [r.get("id") for r in rows]})
        buckets.setdefault(kind, []).extend({"source": name, "row": r} for r in rows)
    return buckets, inventory


# ---- 审计上下文 -----------------------------------------------------------

class AuditContext:
    def __init__(self, sources):
        self.sources = sources
        self.buckets, self.inventory = classify_sources(sources)

        self.rights = self.buckets.get("rights", [])
        self.graph = self.buckets.get("graph", [])
        self.evidence = self.buckets.get("evidence", [])
        self.roles = self.buckets.get("roles", [])
        self.scope_conventions = self.buckets.get("scope_conventions", [])
        self.step_checks = self.buckets.get("step_checks", [])

        self.objects_by_id = {}
        self.objects_by_kind = {}
        for item in self.rights:
            row = item["row"]
            oid = row.get("id")
            if oid:
                self.objects_by_id[oid] = item
            kind = row.get("kind") or row.get("object_kind")
            if kind:
                self.objects_by_kind.setdefault(kind, []).append(item)

        self.paths = {}          # path_key -> path dict
        self.proof_reviews = []
        self.release_coverage = []
        self.role_index = build_role_index(self.roles)

    # -- 约定查询 --
    def step_checks_for(self, entry, version):
        result = []
        for item in self.step_checks:
            row = item["row"]
            if row.get("entry") != entry:
                continue
            if row.get("version") and version and row["version"] != version:
                continue
            result.append(item)
        return result

    def convention_for(self, obj=None, kind=None, boundary=None):
        for item in self.scope_conventions:
            row = item["row"]
            if obj and (row.get("object") == obj or row.get("object_ref") == obj):
                return item
            if kind and (row.get("object_kind") == kind or row.get("kind") == kind):
                return item
            if boundary and row.get("boundary") == boundary:
                return item
        return None

    def resolve_object(self, row, step_row=None):
        """把入口/环节映射到 rights 中的授权对象，返回 (object_item|None, 依据)。"""
        ref = _first(row, "object", "object_ref", "object_id")
        if not ref and step_row is not None:
            ref = _first(step_row, "object", "object_ref", "object_id")
        if ref and ref in self.objects_by_id:
            return self.objects_by_id[ref], f"显式映射到对象 {ref}"
        if ref:
            return None, f"映射的授权对象 {ref} 不存在"

        kind = _first(row, "object_kind", "kind")
        if not kind and step_row is not None:
            kind = _first(step_row, "object_kind", "kind")
        if kind and kind in self.objects_by_kind:
            candidates = self.objects_by_kind[kind]
            group = row.get("approved_group") or row.get("approved_project")
            if group and len(candidates) > 1:
                for cand in candidates:
                    groups = cand["row"].get("approved_groups", [])
                    if group in groups:
                        return cand, f"按类别 {kind} 与批准组 {group} 匹配"
            if len(candidates) == 1:
                return candidates[0], f"按唯一类别 {kind} 匹配"
            return None, f"类别 {kind} 有多个授权对象，无法唯一确定"
        if kind:
            return None, f"授权约定中没有类别 {kind} 的对象"
        return None, "摘要未给出授权对象/类别"


# ---- 检查构造 -------------------------------------------------------------

def check(code, title_zh, status, dimension, detail_zh, refs=None, **extra):
    data = {
        "code": code,
        "title_zh": title_zh,
        "status": status,
        "dimension": dimension,
        "detail_zh": detail_zh,
        "refs": refs or [],
    }
    data.update(extra)
    return data


def task_steps(row):
    steps = []
    for index, call in enumerate(row.get("calls") or []):
        name = call_name(call)
        if classify_call(name) == "task":
            steps.append({"index": index, "call": name})
    if row.get("submits_task") is True and not steps:
        steps.append({"index": None, "call": row.get("task_call") or "background_task"})
    return steps


def build_role_index(role_items):
    """把不同写法的角色来源归一为 role -> 授权入口集合（None 表示未限定）。"""
    index = {}
    for item in role_items:
        row = item["row"]
        name = row.get("role") or row.get("role_id") or row.get("name") or row.get("id")
        if not name:
            continue
        grants = set()
        bounded = False
        for key in ("entries", "allow_entries", "entry_scopes"):
            values = row.get(key)
            if isinstance(values, list):
                bounded = True
                grants.update(str(v) for v in values)
        for key in ("permissions", "grants"):
            values = row.get(key)
            if not isinstance(values, list):
                continue
            bounded = True
            for perm in values:
                if isinstance(perm, str):
                    grants.add(perm)
                    grants.update(part for part in re.split(r"[:.*]+", perm) if part)
                elif isinstance(perm, dict):
                    entry = perm.get("entry") or perm.get("route") or perm.get("name")
                    if entry:
                        grants.add(str(entry))
        index[name] = grants if bounded else None
    return index


def _entry_granted(entry, grants):
    if grants is None:
        return True
    if entry in grants:
        return True
    return any(g == entry or g.endswith(f":{entry}") or entry in g for g in grants)


def evaluate_roles(row, ctx, refs):
    """核对入口显式声明的登录角色是否在角色约定中且被授权该入口。

    没有提供 roles 来源、或摘要未声明所需角色时不产生结论；
    authorize_role 调用本身只是“做了角色核对”的静态事实，不能代替对象授权。
    """
    if not ctx.roles:
        return []
    required = set()
    for key in ("required_role", "role"):
        value = row.get(key)
        if isinstance(value, str):
            required.add(value)
        elif isinstance(value, list):
            required.update(str(v) for v in value)
    for call in row.get("calls") or []:
        if isinstance(call, dict):
            name = call_name(call)
            if classify_call(name) == "role" or "authorize_role" in name:
                for key in ("role", "required_role", "roles"):
                    value = call.get(key)
                    if isinstance(value, str):
                        required.add(value)
                    elif isinstance(value, list):
                        required.update(str(v) for v in value)
    checks = []
    entry = row.get("entry")
    for role in sorted(required):
        if role not in ctx.role_index:
            checks.append(check(
                "role_not_defined", "入口要求的角色不在登录角色约定中", MISSING, "role",
                f"required_role={role!r} 在 roles 来源中没有定义。", refs=refs))
        elif not _entry_granted(entry, ctx.role_index[role]):
            checks.append(check(
                "role_entry_not_granted", "角色未被授权该入口", MISSING, "role",
                f"角色 {role!r} 的授权清单不包含入口 {entry!r}。", refs=refs))
        else:
            checks.append(check(
                "role_authorized_for_entry", "登录角色与入口授权一致", PASS, "role",
                f"角色 {role!r} 可进入 {entry!r}；该结论不替代对象级授权。", refs=refs))
    return checks


def evaluate_binding(row, ctx, refs):
    """核对：入口是否在绑定/核对所属对象之后才提交后台任务。"""
    checks = []
    steps = task_steps(row)
    calls = row.get("calls") or []
    object_calls_before = []
    task_index = None
    if steps:
        first = steps[0]
        task_index = first["index"]
        if task_index is not None:
            for i, call in enumerate(calls[:task_index]):
                name = call_name(call)
                if classify_call(name) == "object":
                    object_calls_before.append({"index": i, "call": name})

    explicit_before = row.get("bound_before_task")
    object_bound = row.get("object_bound")

    # 维护组提供的“读取环节 -> 核对对象/时机”是权威补充
    step_rows = ctx.step_checks_for(row.get("entry"), row.get("version"))
    timing_evidence = [s["row"].get("timing") for s in step_rows if s["row"].get("timing")]

    # timing 约定：before_schedule / before_task / before_fetch / before_read ...
    # 都表示对象核对先于受控动作；after_* 表示核对过晚。
    before_timing = any(re.match(r"before([_\-].*)?$", str(t)) for t in timing_evidence)
    after_timing = any(re.match(r"after([_\-].*)?$", str(t)) for t in timing_evidence)

    # 没有任何“存在后台任务/先后顺序”的证据时，不臆造顺序问题；
    # object_bound 标记本身仍在下方单独核对。
    ordering_assessable = bool(
        steps or timing_evidence or explicit_before is not None
        or row.get("submits_task") is True
    )

    ordered_ok = bool(object_calls_before) or before_timing or explicit_before is True
    ordered_bad = (
        explicit_before is False
        or after_timing
        or (bool(steps) and task_index is not None and not object_calls_before
            and not before_timing and object_bound is not True
            and explicit_before is not True)
    )

    step_refs = refs + [s["row"].get("id") for s in step_rows if s["row"].get("id")]
    task_timing = any(re.search(r"schedule|task|enqueue|job|queue", str(t))
                      for t in timing_evidence)
    if ordering_assessable:
        if ordered_ok and not ordered_bad:
            if steps or row.get("submits_task") is True \
                    or explicit_before is not None or task_timing:
                checks.append(check(
                    "task_binding_order", "后台任务提交前已核对/绑定所属对象", PASS,
                    "task_binding",
                    "静态调用顺序或环节约定显示对象级核对先于任务提交/受控动作。",
                    refs=step_refs))
            else:
                checks.append(check(
                    "object_check_timing_ok", "对象核对时机先于读取/交付动作", PASS,
                    "task_binding",
                    "环节 timing 约定显示对象核对发生在 fetch/read/交付之前。",
                    refs=step_refs))
        elif ordered_bad:
            sequence = " → ".join(call_name(c) for c in calls) or "（无 calls 摘要）"
            if steps:
                detail = (f"任务调用 {[s['call'] for s in steps]} 之前只有角色/其他调用；"
                          f"调用顺序：{sequence}。角色核对不能替代对象授权。")
            else:
                detail = (f"环节约定/标记显示对象核对晚于受控动作；调用顺序：{sequence}。")
            checks.append(check(
                "task_before_object_binding",
                "未绑定所属对象即提交后台任务/执行读取", MISSING, "task_binding",
                detail, refs=refs, task_calls=[s["call"] for s in steps],
            ))
        else:
            checks.append(check(
                "task_binding_order_unknown",
                "任务提交与对象绑定的先后无法从摘要确认", UNKNOWN, "task_binding",
                "缺少有序 calls 或 timing 约定，动态分支摘要不足，按未知范围登记。",
                refs=refs,
            ))

    if object_bound is True:
        checks.append(check(
            "object_bound_flag", "摘要标记入口已绑定对象", PASS, "task_binding",
            "object_bound=true；绑定具体是哪个对象需结合对象映射判定。", refs=refs))
    elif object_bound is False:
        checks.append(check(
            "object_unbound_flag", "摘要明确标记未绑定对象", MISSING, "task_binding",
            "object_bound=false。", refs=refs))

    # object_check 显式 unconfirmed / dynamic
    object_check = row.get("object_check")
    if is_unknown_marker(object_check):
        checks.append(check(
            "object_check_unconfirmed", "对象核对处于未确认/动态分支", UNKNOWN,
            "object_scope",
            f"object_check={object_check!r}，实际核对的对象与数据范围不能从静态摘要确认，"
            "按未知范围登记。", refs=refs, field="object_check", raw=object_check))
    return checks


def evaluate_object_mapping(row, ctx, refs):
    """各读取环节在哪个授权对象上核对权限。"""
    step_rows = ctx.step_checks_for(row.get("entry"), row.get("version"))
    step_row = step_rows[0]["row"] if step_rows else None
    obj, basis = ctx.resolve_object(row, step_row)
    checks = []
    if obj is not None:
        orow = obj["row"]
        conv = ctx.convention_for(obj=orow.get("id"), kind=orow.get("kind"),
                                  boundary=orow.get("boundary"))
        checks.append(check(
            "authorization_object_resolved", "读取环节映射到有效授权对象", PASS,
            "object_scope",
            f"{basis}；boundary={orow.get('boundary')}"
            + ("，并有组织/区域约定佐证" if conv else "（组织/区域约定未单独提供）"),
            refs=refs + [orow.get("id")] + ([conv["row"].get("id")] if conv else []),
            object_ref=orow.get("id"), object_kind=orow.get("kind"),
            boundary=orow.get("boundary"),
        ))
        return checks, orow
    # 映射不到：已声明 bound 的降级为提示，未绑定路径登记未知对象
    if row.get("object_bound") is True:
        checks.append(check(
            "authorization_object_implicit", "已绑定对象但未注明授权对象标识", INFO,
            "object_scope",
            basis + "。建议由维护组以 step_checks 指明该环节核对的 rights 对象。",
            refs=refs))
    else:
        checks.append(check(
            "read_step_object_unmapped", "读取环节未指明核对哪个授权对象", UNKNOWN,
            "object_scope",
            basis + "；无法判定 boundary（member_org / approved_project / 区域）是否覆盖，"
            "按未知对象范围登记，并需补对象边界。",
            refs=refs))
    return checks, None


def evaluate_artifact(row, ctx, refs, linked_groups):
    """成品（附件/下载）访问是否依赖原有范围。"""
    checks = []
    is_access_entry = (
        row.get("entry") == "download"
        or ARTIFACT_ENTRY_HINT_RE.search(row.get("entry", "") or "")
    )
    delivers_artifact = (
        row.get("deliver") in ("attachment", "artifact", "file")
        or row.get("artifact") is True
        or is_access_entry
        or row.get("linked_route") == "download"
    )
    if not delivers_artifact:
        return checks

    # 成品“访问入口”自身：核对它是否在有效授权对象上做范围控制。
    # 其范围可以是打印原对象，也可以是共享对象的已批准范围。
    if is_access_entry and not row.get("deliver") and not row.get("linked_route"):
        obj, basis = ctx.resolve_object(row)
        if obj is not None:
            orow = obj["row"]
            checks.append(check(
                "artifact_access_object_checked", "成品访问入口在授权对象上核对范围",
                PASS, "artifact",
                f"{basis}；boundary={orow.get('boundary')}。"
                "该范围与来源业务范围是否一致，需结合 scope_from_origin/批准组判断。",
                refs=refs + [orow.get("id")], object_ref=orow.get("id")))
        # 映射失败已由 evaluate_object_mapping 登记，这里不重复推断继承关系

    scope_value = _first(row, "attachment_scope", "artifact_scope", "download_scope")
    if is_unknown_marker(scope_value):
        checks.append(check(
            "artifact_scope_unverified", "成品访问范围未核实", UNKNOWN, "artifact",
            f"attachment_scope/artifact_scope={scope_value!r}，不能确认成品授权范围，"
            "按未知范围登记。", refs=refs, field="attachment_scope", raw=scope_value))

    inherits = row.get("scope_from_origin", row.get("inherits_original_scope"))
    is_producer = bool(row.get("deliver") or row.get("linked_route")
                       or row.get("artifact") is True)
    origin_reference = _first(row, "origin_entry", "parent_entry",
                              "source_task", "origin_path")
    dependency_required = is_producer or bool(origin_reference)
    if inherits is True or scope_value in ("origin", "original", "entry_scope"):
        checks.append(check(
            "artifact_inherits_origin_scope", "成品访问沿用入口原有范围", PASS, "artifact",
            "摘要显式声明成品范围继承原读取范围。", refs=refs))
    elif inherits is False:
        checks.append(check(
            "artifact_independent_scope", "成品访问脱离原有范围", MISSING, "artifact",
            "scope_from_origin=false，成品使用另一套范围，需补边界。", refs=refs))
    elif dependency_required and not is_unknown_marker(scope_value):
        # 生产/交付侧没有任何继承或范围摘要：不足以确认依赖关系
        checks.append(check(
            "artifact_origin_dependency_unknown",
            "成品访问是否依赖原有范围无摘要证据", UNKNOWN, "artifact",
            "存在下载/附件交付，但没有 scope_from_origin 或等价的范围链摘要；"
            "不能用页面回归通过代替，按未知范围登记。", refs=refs))

    linked_route = row.get("linked_route")
    if linked_route and linked_groups is not None:
        targets = [p for p in linked_groups if p.get("entry") == linked_route]
        if not targets:
            checks.append(check(
                "artifact_route_missing_summary", "关联成品路由缺少静态摘要", UNKNOWN,
                "artifact",
                f"linked_route={linked_route} 在 graph 来源中没有对应入口摘要。", refs=refs))
        else:
            for target in targets:
                target_verdict = rollup_authorization(target["checks"])
                checks.append(check(
                    "artifact_linked_route", f"关联成品路由 {linked_route}@{target['version']}",
                    INFO, "artifact",
                    "成品路由自身结论："
                    f"授权={target_verdict}；"
                    "路由自身有边界不等于它沿用了打印原范围，仍需范围继承证据。",
                    refs=refs + target["all_refs"]))
    return checks


def evaluate_shared_approval(row, resolved_object, ctx, refs):
    """共享对象的已批准范围必须保留并核验，不能一刀切拦截联合账目。"""
    checks = []
    group = _first(row, "approved_group", "approved_project")
    groups = row.get("approved_groups")
    claimed = []
    if group:
        claimed.append(group)
    if isinstance(groups, list):
        claimed.extend(groups)
    if not claimed:
        return checks

    if resolved_object is None:
        kind = row.get("object_kind")
        obj, basis = ctx.resolve_object(row)
        resolved_object = obj["row"] if obj else None
        if resolved_object is None:
            checks.append(check(
                "shared_object_unresolved", "共享对象无法映射到授权约定", UNKNOWN,
                "shared_approval", basis, refs=refs))
            return checks

    approved = resolved_object.get("approved_groups", []) or []
    bad = [g for g in claimed if g not in approved]
    good = [g for g in claimed if g in approved]
    if good and not bad:
        checks.append(check(
            "shared_scope_approved", "共享范围在已批准名单内，应保留可用", PASS,
            "shared_approval",
            f"{resolved_object.get('id')} 批准组 {good} 命中 approved_groups={approved}；"
            "修复时必须保留该联合账目的访问，不得整体拦截。",
            refs=refs + [resolved_object.get("id")], approved_groups=good,
            object_ref=resolved_object.get("id"),
            object_kind=resolved_object.get("kind"),
        ))
    elif bad:
        checks.append(check(
            "shared_scope_unapproved", "共享范围不在已批准名单", MISSING,
            "shared_approval",
            f"申报组 {bad} 不在 {resolved_object.get('id')} 的 approved_groups={approved}。",
            refs=refs + [resolved_object.get("id")], rejected_groups=bad))
    return checks


# ---- 路径建模 -------------------------------------------------------------

def build_paths(ctx):
    groups = {}
    order = []
    for item in ctx.graph:
        row = item["row"]
        entry = row.get("entry")
        version = row.get("version", "unversioned")
        key = f"{entry}@{version}"
        if key not in groups:
            groups[key] = {
                "path_key": key, "entry": entry, "version": version,
                "rows": [], "all_refs": [], "sources": set(),
            }
            order.append(key)
        g = groups[key]
        g["rows"].append(item)
        rid = row.get("id")
        if rid:
            g["all_refs"].append(rid)
        g["sources"].add(item["source"])

    paths = {}
    for key in order:
        g = groups[key]
        primary = g["rows"][0]["row"]
        refs = list(dict.fromkeys(g["all_refs"]))
        path = {
            "path_key": key,
            "entry": g["entry"],
            "version": g["version"],
            "node_ids": [r["row"].get("id") for r in g["rows"]],
            "all_refs": refs,
            "checks": [],
            "object_ref": None,
            "object_kind": None,
            "chain": build_chain(g["rows"]),
            "observed_times": [t for t in (record_time(it["row"]) for it in g["rows"]) if t],
        }

        # 合并同一 entry@version 下所有片段的检查（按 code+detail 去重）
        seen = set()

        def add_all(new_checks):
            for c in new_checks:
                sig = (c["code"], c["status"], c["detail_zh"])
                if sig in seen:
                    continue
                seen.add(sig)
                path["checks"].append(c)

        resolved_object = None
        for item in g["rows"]:
            row = item["row"]
            row_refs = [row.get("id")] if row.get("id") else refs
            add_all(evaluate_binding(row, ctx, row_refs))
            add_all(evaluate_roles(row, ctx, row_refs))
            mapping_checks, obj = evaluate_object_mapping(row, ctx, row_refs)
            add_all(mapping_checks)
            if obj is not None and resolved_object is None:
                resolved_object = obj
                path["object_ref"] = obj.get("id")
                path["object_kind"] = obj.get("kind")
            add_all(evaluate_shared_approval(row, obj, ctx, row_refs))

        # artifact 链需要在所有 path 建完后解析 linked_route，先暂存原始行
        path["_artifact_rows"] = [it["row"] for it in g["rows"]]
        paths[key] = path

    # 第二遍：成品/下载链
    path_list = list(paths.values())
    for path in path_list:
        seen = {(c["code"], c["status"], c["detail_zh"]) for c in path["checks"]}

        def add_artifact(new_checks):
            for c in new_checks:
                sig = (c["code"], c["status"], c["detail_zh"])
                if sig in seen:
                    continue
                seen.add(sig)
                path["checks"].append(c)

        for row in path.pop("_artifact_rows"):
            add_artifact(evaluate_artifact(row, ctx, path["all_refs"], path_list))

        path["authorization_verdict"] = rollup_authorization(path["checks"])
        path["evidence_verdict"] = "missing"  # 由证据复核覆盖/细化
        ctx.paths[path["path_key"]] = path
    return paths


def build_chain(items):
    """从 calls / linked_route / deliver 拼真实读取链。"""
    chain = []
    for item in items:
        row = item["row"]
        for call in row.get("calls") or []:
            name = call_name(call)
            kind = classify_call(name)
            label = {"task": "后台任务", "role": "角色核对",
                     "object": "对象/范围核对"}.get(kind, "调用")
            chain.append({"node": row.get("id"), "step": name, "kind": kind, "label": label})
        if row.get("object_bound") is True and not any(
                c["kind"] == "object" and c["node"] == row.get("id") for c in chain):
            chain.append({"node": row.get("id"), "step": "object_bound",
                          "kind": "object", "label": "已绑定对象"})
        if row.get("linked_route"):
            chain.append({"node": row.get("id"), "step": f"route:{row['linked_route']}",
                          "kind": "route", "label": f"转成品路由 {row['linked_route']}"})
        if row.get("deliver"):
            chain.append({"node": row.get("id"), "step": f"deliver:{row['deliver']}",
                          "kind": "deliver", "label": f"交付 {row['deliver']}"})
    # 去重保持顺序
    dedup = []
    seen = set()
    for c in chain:
        sig = (c["node"], c["step"])
        if sig not in seen:
            seen.add(sig)
            dedup.append(c)
    return dedup


def rollup_authorization(checks):
    dims = [c for c in checks if c["dimension"] in
            ("role", "task_binding", "object_scope", "artifact", "shared_approval")]
    statuses = [c["status"] for c in dims if c["status"] != INFO]
    if MISSING in statuses:
        return "gap"
    if UNKNOWN in statuses:
        return "unknown"
    if PASS in statuses:
        return "covered"
    return "not_assessed"


# ---- 证据复核 -------------------------------------------------------------

def review_evidence(ctx):
    """把测试证明挂到真实路径，并对照授权对象/版本判断是否仍有效。"""
    proofs = [it for it in ctx.evidence if _shape_is_proof(it["row"])]
    for item in proofs:
        row = item["row"]
        pid = row.get("id")
        version = row.get("version")
        scopes = row.get("test_scope") or []
        artifact_ok = row.get("artifact_check") is True
        checked_objects = row.get("checked_objects") or row.get("objects") or []

        review = {
            "proof_id": pid,
            "source": item["source"],
            "version": version,
            "test_scope": scopes,
            "artifact_check": row.get("artifact_check", False),
            "checked_objects": checked_objects,
            "observed_time": record_time(row),
            "still_valid_for": [],
            "cannot_cover": [],
            "object_recheck": [],
            "verdict": "partial",
        }

        # 证明里声明核对过的授权对象，必须仍存在于当前 rights
        for oid in checked_objects:
            if oid in ctx.objects_by_id:
                review["object_recheck"].append(
                    {"object_ref": oid, "status": PASS,
                     "note_zh": "授权对象仍在当前约定中，对象级证明可继续对照。"})
            else:
                review["object_recheck"].append(
                    {"object_ref": oid, "status": MISSING,
                     "note_zh": "证明引用的授权对象在当前约定中不存在或已变动，需重测。"})

        for entry in scopes:
            key = f"{entry}@{version}" if version else None
            path = ctx.paths.get(key) if key else None
            if path is not None:
                review["still_valid_for"].append(
                    {"path_key": path["path_key"],
                     "note_zh": "版本一致，入口/页面回归证明仍可对照该修订。"})
                if not any(c["code"] == "entry_proof_valid" and pid in c["refs"]
                           for c in path["checks"]):
                    path["checks"].append(check(
                        "entry_proof_valid", "入口回归证明版本匹配", PASS, "evidence",
                        f"测试证明 {pid} 的版本与 {path['path_key']} 一致。", refs=[pid]))
                continue
            candidates = [p for p in ctx.paths.values() if p["entry"] == entry]
            if not candidates:
                review["cannot_cover"].append(
                    {"target": key or entry,
                     "reason_zh": "证明范围中的入口在 graph 摘要里不存在。"})
                continue
            if version:
                # 证明带版本，但该版本没有对应摘要：不能挂到其他版本上充数
                review["cannot_cover"].append({
                    "target": key,
                    "reason_zh": f"证明针对 {entry}@{version}，但 graph 中没有该版本摘要；"
                                 "不能作为其他修订的有效证明。"})
            else:
                for cand in candidates:
                    review["still_valid_for"].append(
                        {"path_key": cand["path_key"],
                         "note_zh": "证明未给版本，仅能作为入口回归参考，不能核对变动对象。"})
                    cand["checks"].append(check(
                        "entry_proof_version_unspecified", "证明版本不精确", UNKNOWN,
                        "evidence",
                        f"测试证明 {pid} 未给匹配版本。", refs=[pid]))

        # 成品/下载证据的“证明复核”按证明自身版本范围判断；
        # 具体每条路径的证据状态在 attach_missing_proofs 中按版本统一挂载。
        artifact_evidence = proof_covers_artifact(row)
        same_version_artifact_paths = [
            p for p in ctx.paths.values()
            if any(c["dimension"] == "artifact" for c in p["checks"])
            and (not version or p["version"] == version)]
        if same_version_artifact_paths and not artifact_evidence:
            review["cannot_cover"].append({
                "target": "artifact/download",
                "reason_zh": f"该证明对应版本 {version} 存在成品访问路径，但 "
                             "artifact_check 非 true 且 test_scope 未包含 "
                             "download/artifact；页面/入口回归通过不能代替成品授权证据。",
            })

        valid = review["still_valid_for"]
        blocked_objects = [r for r in review["object_recheck"] if r["status"] == MISSING]
        if blocked_objects:
            review["verdict"] = "objects_changed_recheck_required"
        elif review["cannot_cover"] and not valid:
            review["verdict"] = "insufficient"
        elif review["cannot_cover"]:
            review["verdict"] = "partial"
        else:
            review["verdict"] = "sufficient"
        ctx.proof_reviews.append(review)


def proof_covers_artifact(row):
    if row.get("artifact_check") is True:
        return True
    scopes = row.get("test_scope") or []
    return any(s in ("download", "artifact", "attachment") or "download" in str(s)
               for s in scopes)


def attach_missing_proofs(ctx):
    """按版本补齐每条真实路径的入口/成品证据结论。

    - 没有匹配证明：entry_proof_absent / artifact_proof_absent；
    - 有同版证明但 artifact_check 非 true：artifact_proof_missing；
    - 任一适用证明显式覆盖成品：artifact_proof_present。
    """
    proofs = [it["row"] for it in ctx.evidence if _shape_is_proof(it["row"])]
    for path in ctx.paths.values():
        applicable = [p for p in proofs
                      if not p.get("version") or p.get("version") == path["version"]]
        exact = [p for p in proofs if p.get("version") == path["version"]]

        has_entry_evidence = any(
            c["dimension"] == "evidence" and c["code"] in
            ("entry_proof_valid", "entry_proof_version_unspecified")
            for c in path["checks"])
        if not has_entry_evidence:
            path["checks"].append(check(
                "entry_proof_absent", "该版本路径没有匹配的测试证明", MISSING, "evidence",
                f"evidence 来源中没有覆盖 {path['entry']}@{path['version']} 的测试证明；"
                "页面回归不能替代本路径证据。", refs=[]))

        has_artifact_dim = any(c["dimension"] == "artifact" for c in path["checks"])
        if has_artifact_dim and not any(
                c["code"] in ("artifact_proof_present", "artifact_proof_missing",
                              "artifact_proof_absent")
                for c in path["checks"]):
            positive = [p for p in applicable if proof_covers_artifact(p)]
            if positive:
                ids = [p.get("id") for p in positive]
                path["checks"].append(check(
                    "artifact_proof_present", "存在成品/下载对象授权的测试证明", PASS,
                    "evidence", f"证明 {ids} 显式覆盖成品/下载授权检查。", refs=ids))
            elif exact:
                ids = [p.get("id") for p in exact]
                flags = {p.get("id"): p.get("artifact_check", False) for p in exact}
                path["checks"].append(check(
                    "artifact_proof_missing", "同版证明未核对成品/下载对象授权", MISSING,
                    "evidence",
                    f"同版证明 {ids} 的 artifact_check 均非 true（{flags}），"
                    "且未列 download/artifact 范围；不能为成品访问授权提供证据。",
                    refs=ids))
            else:
                path["checks"].append(check(
                    "artifact_proof_absent", "缺少该版本成品/下载授权证明", MISSING,
                    "evidence",
                    f"没有版本 {path['version']} 的测试证明覆盖成品访问；"
                    "下载成品是否沿用原范围无测试证据。", refs=[]))

        estatuses = [c["status"] for c in path["checks"] if c["dimension"] == "evidence"]
        if MISSING in estatuses:
            path["evidence_verdict"] = "missing"
        elif UNKNOWN in estatuses:
            path["evidence_verdict"] = "partial"
        elif PASS in estatuses:
            path["evidence_verdict"] = "sufficient"
        else:
            path["evidence_verdict"] = "no_proof"


# ---- 发布包 / 现网核对 ----------------------------------------------------

def receipt_status(value):
    if value is None:
        return "absent", "发布记录没有回执字段"
    text = str(value)
    if CONFIRMED_RECEIPT_RE.search(text):
        return "confirmed", f"回执状态 {text!r} 可作为已核验凭证"
    if PENDING_RECEIPT_RE.search(text) or is_unknown_marker(text):
        return "pending", f"回执状态 {text!r} 仅为暂存/待处理，不是核验完成证据"
    return "unknown", f"回执状态 {text!r} 词表未知，按待核登记"


def review_releases(ctx):
    route_rows = [it for it in ctx.evidence if "routes" in it["row"]]
    # 后台任务入口：摘要中确有 schedule/enqueue 等调用、显式 submits_task，
    # 或入口名本身是 print/export/batch 等任务型名称。不能仅凭“存在顺序检查”
    # 就把 download 等同步读取入口算成任务入口。
    task_entries = set()
    for item in ctx.graph:
        grow = item["row"]
        gentry = grow.get("entry")
        if task_steps(grow) or grow.get("submits_task") is True:
            task_entries.add(gentry)
        elif gentry and TASK_ENTRY_HINT_RE.search(gentry):
            task_entries.add(gentry)
    # 成品访问入口只认真正的 download/附件路由，不能把“print 交付附件”
    # 误算成下载入口已经随包提供。
    artifact_access_entries = {"download"}
    for item in ctx.graph:
        grow = item["row"]
        if grow.get("linked_route"):
            artifact_access_entries.add(grow["linked_route"])
        gentry = grow.get("entry") or ""
        if ARTIFACT_ENTRY_HINT_RE.search(gentry):
            artifact_access_entries.add(gentry)

    for item in route_rows:
        row = item["row"]
        routes = row.get("routes") or {}
        rid = row.get("id") or ""
        explicit_type = str(_first(row, "record_type", "evidence_type", "type") or "").lower()
        id_hint = f"{rid} {item['source']}".lower()
        if explicit_type:
            is_live = bool(re.search(r"live|site|deployed|environment", explicit_type)) \
                and not bool(re.search(r"release|package|build", explicit_type))
        elif row.get("receipt") is not None or re.search(r"release|package|build|pkg", id_hint):
            # 带发布回执或发布包标识的，即使写了目标 site 也按发布包记录处理
            is_live = False
        elif re.search(r"live|site|deploy|env", id_hint) or row.get("site"):
            is_live = True
        else:
            # 无 site、有 routes 的清单默认按发布包处理
            is_live = False
        rstatus, rnote = receipt_status(row.get("receipt"))

        coverage = {
            "record_id": rid,
            "source": item["source"],
            "kind": "live_site" if is_live else "release_package",
            "site": row.get("site"),
            "routes": routes,
            "receipt": row.get("receipt"),
            "receipt_status": rstatus,
            "receipt_note_zh": rnote,
            "observed_time": record_time(row),
            "task_entry": {"required": sorted(task_entries), "routed": {}, "present": False},
            "artifact_access": {"required": sorted(artifact_access_entries), "routed": {},
                                "present": False},
            "route_coverage": [],
            "complete": False,
            "verdict": "incomplete",
            "issues": [],
        }

        for entry, version in routes.items():
            key = f"{entry}@{version}"
            path = ctx.paths.get(key)
            if path is None:
                verdict, ev = "unknown", "no_summary"
                coverage["issues"].append({
                    "code": "release_route_summary_missing",
                    "status": UNKNOWN,
                    "message_zh": f"发布/现网路由 {entry}={version} 没有对应静态调用摘要，"
                                  "无法核对其对象授权，按未知范围登记。"})
            else:
                verdict = path["authorization_verdict"]
                ev = path["evidence_verdict"]
            coverage["route_coverage"].append(
                {"entry": entry, "version": version, "path_key": key,
                 "authorization_verdict": verdict, "evidence_verdict": ev,
                 "summary_present": path is not None})

            if entry in task_entries:
                coverage["task_entry"]["present"] = True
                coverage["task_entry"]["routed"][entry] = {
                    "version": version, "authorization_verdict": verdict}
            if entry in artifact_access_entries or ARTIFACT_ENTRY_HINT_RE.search(entry):
                coverage["artifact_access"]["present"] = True
                coverage["artifact_access"]["routed"][entry] = {
                    "version": version, "authorization_verdict": verdict}

            # 把“实际部署了哪个版本”回写到真实路径
            if path is not None:
                if is_live and verdict == "gap":
                    path["checks"].append(check(
                        "deployed_gap_revision", "现网实际路由到存在授权缺口的版本",
                        MISSING, "release",
                        f"{rid}（site={row.get('site')}）的 routes 将 {entry} 指向 {version}，"
                        "缺口因此暴露在真实读取路径上，而不只是代码摘要。", refs=[rid]))
                elif is_live and verdict == "unknown":
                    path["checks"].append(check(
                        "deployed_unknown_revision", "现网路由到授权范围未知的版本",
                        UNKNOWN, "release",
                        f"{rid} 将 {entry} 指向 {version}，该版本仍有未确认范围。", refs=[rid]))
                elif not is_live:
                    path["checks"].append(check(
                        "included_in_release", "该修订已编入发布包记录", INFO, "release",
                        f"发布记录 {rid} 的 routes 包含 {entry}={version}。", refs=[rid]))

        # 齐备性：任务入口与成品访问都要在实际包/路由清单中
        missing_task = [e for e in sorted(task_entries) if e not in routes]
        # 成品访问允许由 download 或任意 artifact entry 承担
        artifact_routed = [e for e in routes
                           if e in artifact_access_entries or ARTIFACT_ENTRY_HINT_RE.search(e)]
        if missing_task:
            coverage["issues"].append({
                "code": "release_task_entry_absent",
                "status": MISSING,
                "message_zh": f"路由清单缺少后台任务入口 {missing_task}；"
                              "任务可能未随实际发布包编入。"})
        if not artifact_routed:
            coverage["issues"].append({
                "code": "release_artifact_access_absent",
                "status": MISSING,
                "message_zh": "实际发布包路由清单缺少 download/成品访问入口"
                              f"（期望 {sorted(artifact_access_entries)}）；"
                              "无法证明打印成品下载被编入同一发布包。"})
        if rstatus == "pending":
            coverage["issues"].append({
                "code": "release_receipt_pending", "status": UNKNOWN,
                "message_zh": rnote})
        elif rstatus == "unknown":
            coverage["issues"].append({
                "code": "release_receipt_unknown", "status": UNKNOWN,
                "message_zh": rnote})

        exposed = [rc for rc in coverage["route_coverage"]
                   if rc["authorization_verdict"] == "gap"]
        unknown_routes = [rc for rc in coverage["route_coverage"]
                          if rc["authorization_verdict"] == "unknown"]
        coverage["exposed_gap_routes"] = exposed
        coverage["unknown_routes"] = unknown_routes

        has_missing_issue = any(i["status"] == MISSING for i in coverage["issues"])
        has_unknown_issue = any(i["status"] == UNKNOWN for i in coverage["issues"])
        if exposed or has_missing_issue:
            coverage["verdict"] = "gap_in_package" if exposed else "incomplete"
        elif unknown_routes or has_unknown_issue:
            coverage["verdict"] = "unknown_or_pending"
        elif not artifact_routed:
            coverage["verdict"] = "incomplete"
        else:
            coverage["verdict"] = "complete"
        coverage["complete"] = coverage["verdict"] == "complete"
        ctx.release_coverage.append(coverage)


# ---- 合并缺口与业务视图 ---------------------------------------------------

def finalize_paths(ctx):
    for path in ctx.paths.values():
        # release 回写后重算授权结论（release 维度不改变授权 verdict，只提升暴露证据）
        path["authorization_verdict"] = rollup_authorization(path["checks"])
        path["deployed"] = any(c["code"] in ("deployed_gap_revision",
                                             "deployed_unknown_revision")
                               for c in path["checks"])
        path["in_release"] = any(c["code"] == "included_in_release" for c in path["checks"])


def build_merged_gaps(ctx):
    """每个未闭合真实路径一条合并缺口（同一读取链上的多条发现合并）。"""
    gaps = []
    authz_dims = ("role", "task_binding", "object_scope", "artifact", "shared_approval")
    for key in sorted(ctx.paths):
        path = ctx.paths[key]
        if path["authorization_verdict"] == "covered" and path["evidence_verdict"] == "sufficient":
            continue
        authz_missing = [c for c in path["checks"]
                         if c["status"] == MISSING and c["dimension"] in authz_dims]
        release_missing = [c for c in path["checks"]
                           if c["status"] == MISSING and c["dimension"] == "release"]
        authz_unknown = [c for c in path["checks"]
                         if c["status"] == UNKNOWN and c["dimension"] in authz_dims]
        evidence_missing = [c for c in path["checks"]
                            if c["dimension"] == "evidence" and c["status"] == MISSING]
        actions = recommended_actions(path)
        deployed_bad = any(c["code"] == "deployed_gap_revision" for c in path["checks"])
        severity = "high" if (authz_missing and (path.get("deployed") or deployed_bad)) else \
                   "high" if authz_missing else \
                   "medium" if authz_unknown else \
                   "medium" if evidence_missing else "low"
        gap_type = "authorization" if path["authorization_verdict"] in ("gap", "unknown") \
            else "evidence_only"
        merged_refs = list(dict.fromkeys(
            list(path["all_refs"])
            + [ref for c in path["checks"] for ref in (c.get("refs") or [])]))
        gaps.append({
            "gap_id": None,
            "gap_type": gap_type,
            "path_key": key,
            "entry": path["entry"],
            "version": path["version"],
            "severity": severity,
            "authorization_verdict": path["authorization_verdict"],
            "evidence_verdict": path["evidence_verdict"],
            "deployed": path.get("deployed", False),
            "object_ref": path["object_ref"],
            "object_kind": path["object_kind"] or "unknown",
            "missing_controls": [{"code": c["code"], "message_zh": c["detail_zh"]}
                                 for c in authz_missing + release_missing],
            "unknown_scopes": [{"code": c["code"], "message_zh": c["detail_zh"]}
                               for c in authz_unknown],
            "missing_evidence": [{"code": c["code"], "message_zh": c["detail_zh"]}
                                  for c in evidence_missing],
            "merged_refs": merged_refs,
            "actions_zh": actions,
            "chain": path["chain"],
        })
    severity_rank = {"high": 0, "medium": 1, "low": 2}
    gaps.sort(key=lambda g: (
        severity_rank.get(g["severity"], 3),
        0 if g["gap_type"] == "authorization" else 1,
        g["path_key"],
    ))
    for i, gap in enumerate(gaps, start=1):
        gap["gap_id"] = f"G{i}"
    return gaps


def recommended_actions(path):
    codes = {c["code"] for c in path["checks"]}
    actions = []
    if "role_not_defined" in codes or "role_entry_not_granted" in codes:
        actions.append("核对登录角色约定：补齐角色定义或收回/授予对应入口权限（角色核对仍不能替代对象授权）。")
    if "task_before_object_binding" in codes:
        actions.append("在 schedule/入队之前增加对象级授权，并以 step_checks 固定“读取环节→授权对象→timing=before_schedule”。")
    if "read_step_object_unmapped" in codes or "authorization_object_implicit" in codes:
        actions.append("由维护组指明该读取环节核对的 rights 对象与 boundary（member_org / approved_project / 区域约定）。")
    if "object_check_unconfirmed" in codes or "task_binding_order_unknown" in codes:
        actions.append("对动态分支补静态调用摘要或测试，确认任务实际携带的对象/区域范围；不能确认前按未知范围处置。")
    if "artifact_scope_unverified" in codes or "artifact_origin_dependency_unknown" in codes:
        actions.append("让下载/附件读取复用打印入口的原始对象范围（scope_from_origin），并补成品对象授权测试。")
    if "artifact_proof_missing" in codes or "entry_proof_absent" in codes:
        actions.append("补 artifact/download 授权测试证明（artifact_check=true 或 test_scope 含 download）。")
    if any(c["code"] == "release_artifact_access_absent" for c in path["checks"]):
        actions.append("把 download/成品访问入口与打印入口编入同一发布包并核对 routes 齐备。")
    if any(c["code"] == "deployed_gap_revision" for c in path["checks"]):
        actions.append("现网仍在路由旧版本，需重新发布并切换 routes 后再关闭缺口。")
    if any(c["code"] == "release_receipt_pending" for c in path["checks"]):
        actions.append("取得已核验的发布回执（verified/attested 等），staged 不能作为完成证据。")
    if not actions:
        actions.append("补齐与变动授权对象对应的证据并复核。")
    # 共享范围保护提示
    if any(c["code"] == "shared_scope_approved" for c in path["checks"]):
        actions.append("保留已批准共享组（见 shared_accounts），修复边界时采用范围收窄而非整体封禁联合账目。")
    return list(dict.fromkeys(actions))


def build_boundary_needs(ctx, gaps):
    """业务问题一：哪类记录需补边界。按 object_kind 合并。"""
    kinds = {}
    for gap in gaps:
        # 已覆盖、仅缺测试证据的共享路径不属于“需补边界”
        if gap["gap_type"] == "evidence_only":
            continue
        kind = gap["object_kind"] or "unknown"
        bucket = kinds.setdefault(kind, {
            "object_kind": kind,
            "path_keys": [],
            "entries": sorted({gap["entry"]}),
            "needs_zh": set(),
            "example_refs": [],
            "note_zh": ("摘要未注明打印读取的对象类别，不能推定成 ledger；"
                        "需维护组用 step_checks/scope 约定确认。" if kind == "unknown"
                        else f"对象类别 {kind} 仍有路径边界/证据未闭合。"),
        })
        bucket["path_keys"].append(gap["path_key"])
        bucket["entries"] = sorted(set(bucket["entries"]) | {gap["entry"]})
        bucket["example_refs"] = list(dict.fromkeys(
            bucket["example_refs"] + gap["merged_refs"]))[:10]
        for m in gap["missing_controls"]:
            bucket["needs_zh"].add("[缺口] " + m["message_zh"])
        for u in gap["unknown_scopes"]:
            bucket["needs_zh"].add("[未知范围] " + u["message_zh"])
        for a in gap["actions_zh"]:
            bucket["needs_zh"].add("[措施] " + a)
    result = []
    for kind, bucket in sorted(kinds.items(), key=lambda kv: (kv[0] != "unknown", kv[0])):
        bucket["needs_zh"] = sorted(bucket["needs_zh"])
        result.append(bucket)
    return result


def build_shared_accounts(ctx):
    """业务问题二：有哪些共同账仍可用——已批准且命中路径的共享范围。"""
    accounts = []
    for path in ctx.paths.values():
        for c in path["checks"]:
            if c["code"] == "shared_scope_approved":
                accounts.append({
                    "object_ref": c.get("object_ref"),
                    "object_kind": c.get("object_kind"),
                    "approved_groups": c.get("approved_groups"),
                    "path_key": path["path_key"],
                    "entry": path["entry"],
                    "version": path["version"],
                    "authorization_status": "approved_usable",
                    "evidence_verdict": path["evidence_verdict"],
                    "preserve_zh": "已批准共享范围继续可用；补打印/成品边界时保留该联合账目。",
                    "evidence_note_zh": (
                        "授权范围已核实，但成品授权测试证据仍缺，需补证据而非拦账。"
                        if path["evidence_verdict"] == "missing"
                        else "授权与证据均已闭合。"
                        if path["evidence_verdict"] == "sufficient"
                        else "授权已核实，证据状态：" + path["evidence_verdict"]),
                    "refs": c["refs"],
                })
    # rights 中存在、但没有任何路径使用的已批准共享对象也列出来
    used_objects = {a["object_ref"] for a in accounts}
    for item in ctx.rights:
        row = item["row"]
        groups = row.get("approved_groups")
        if groups and row.get("id") not in used_objects:
            accounts.append({
                "object_ref": row.get("id"),
                "object_kind": row.get("kind"),
                "approved_groups": groups,
                "path_key": None,
                "authorization_status": "approved_convention_only",
                "preserve_zh": "授权约定中已批准，但当前 graph 摘要没有路径使用；约定保留。",
                "refs": [row.get("id")],
            })
    return accounts


def build_fixes(ctx, gaps):
    """业务问题三：哪份修复还缺证据。以“修订版本”为修复单聚合。"""
    fixes = []
    # 以 entry 的版本序列识别修订（同 entry 多版本，高版本视为修复）
    by_entry = {}
    for path in ctx.paths.values():
        by_entry.setdefault(path["entry"], []).append(path)

    for entry, paths in sorted(by_entry.items()):
        paths_sorted = sorted(paths, key=lambda p: str(p["version"]))
        if len(paths_sorted) < 2:
            continue
        old, new = paths_sorted[0], paths_sorted[-1]
        binding_added = any(c["code"] == "object_bound_flag" and c["status"] == PASS
                            for c in new["checks"]) and not any(
            c["code"] == "object_bound_flag" for c in old["checks"])
        missing_ev = [c for c in new["checks"] if c["dimension"] == "evidence"
                      and c["status"] == MISSING]
        unknowns = [c for c in new["checks"] if c["status"] == UNKNOWN]
        release_info = [r for r in ctx.release_coverage
                        if any(rc["path_key"] == new["path_key"]
                               for rc in r["route_coverage"])]
        release_issues = [i for r in release_info for i in r["issues"]]
        old_live = [c for c in old["checks"]
                    if c["code"] in ("deployed_gap_revision", "deployed_unknown_revision")]
        if not (binding_added or missing_ev or unknowns or release_issues or old_live):
            continue
        status = "evidence_incomplete" if (missing_ev or release_issues) else \
                 "scope_unconfirmed" if unknowns else "ok"
        fixes.append({
            "fix_id": f"fix-{entry}-{new['version']}",
            "entry": entry,
            "revised_path": new["path_key"],
            "previous_path": old["path_key"],
            "binding_change_zh": ("新版本已补对象绑定" if binding_added
                                  else "绑定变化需对照两版摘要"),
            "valid_proofs": [c["detail_zh"] for c in new["checks"]
                             if c["code"] == "entry_proof_valid"],
            "missing_evidence": [{"code": c["code"], "message_zh": c["detail_zh"]}
                                 for c in missing_ev],
            "unconfirmed_scopes": [{"code": c["code"], "message_zh": c["detail_zh"]}
                                   for c in unknowns],
            "release_issues": release_issues,
            "new_revision_in_records": [r["record_id"] for r in release_info],
            "old_revision_still_live": [
                {"message_zh": c["detail_zh"], "refs": c["refs"]} for c in old_live],
            "status": status,
            "answer_zh": (
                f"{entry} 的 {new['version']} 修订已补任务对象绑定，但成品授权/发布齐备性"
                "仍缺证据，不能凭页面回归通过关单。"
                if status == "evidence_incomplete"
                else f"{entry} 的 {new['version']} 修订仍有范围未确认。"),
        })
    return fixes


def collect_unknown_scopes(ctx):
    items = []
    for path in sorted(ctx.paths.values(), key=lambda p: p["path_key"]):
        for c in path["checks"]:
            if c["status"] == UNKNOWN and c["dimension"] in (
                    "object_scope", "artifact", "task_binding"):
                items.append({
                    "path_key": path["path_key"], "code": c["code"],
                    "scope_zh": c["detail_zh"], "refs": c["refs"],
                    "field": c.get("field"), "raw": c.get("raw"),
                })
    return items


# ---- 角色 / 组织区域约定摘要 ----------------------------------------------

def build_conventions_summary(ctx):
    return {
        "roles": {
            "provided": bool(ctx.roles), "count": len(ctx.roles),
            "roles": [r["row"].get("role") for r in ctx.roles],
            "note_zh": ("登录角色来源已纳入；角色授权不替代对象级核对。"
                        if ctx.roles else
                        "未提供登录角色来源：无法核对角色→入口授权，仅有 authorize_role 调用事实。"),
        },
        "scope_conventions": {
            "provided": bool(ctx.scope_conventions), "count": len(ctx.scope_conventions),
            "note_zh": ("组织/记录区域约定已纳入。" if ctx.scope_conventions else
                        "未提供组织与记录所属区域约定：member_org/区域 boundary 只能按 rights 声明核对。"),
        },
        "step_checks": {
            "provided": bool(ctx.step_checks), "count": len(ctx.step_checks),
            "note_zh": ("读取环节→授权对象映射已纳入。" if ctx.step_checks else
                        "未提供各读取环节核对对象的 step_checks：无法消除打印路径的对象未知项。"),
        },
    }


# ---- 主报告 ---------------------------------------------------------------

def audit_sources(sources, baseline=None):
    ctx = AuditContext(sources)
    build_paths(ctx)
    review_evidence(ctx)
    attach_missing_proofs(ctx)
    review_releases(ctx)
    finalize_paths(ctx)

    gaps = build_merged_gaps(ctx)
    unknown_scopes = collect_unknown_scopes(ctx)
    boundary_needs = build_boundary_needs(ctx, gaps)
    shared_accounts = build_shared_accounts(ctx)
    fixes = build_fixes(ctx, gaps)

    release_coverage = ctx.release_coverage
    report = {
        "tool": "audit.py",
        "schema": "ledger-object-audit/v1",
        "input_inventory": ctx.inventory,
        "conventions": build_conventions_summary(ctx),
        "authorization_objects": [
            {"object_ref": it["row"].get("id"), "kind": it["row"].get("kind"),
             "boundary": it["row"].get("boundary"),
             "approved_groups": it["row"].get("approved_groups", []),
             "exceptions": it["row"].get("exceptions", [])}
            for it in ctx.rights
        ],
        "summary": {
            "paths_total": len(ctx.paths),
            "confirmed_gaps": sum(1 for g in gaps if g["authorization_verdict"] == "gap"),
            "unknown_paths": sum(1 for g in gaps if g["authorization_verdict"] == "unknown"),
            "evidence_only_gaps": sum(1 for g in gaps if g["gap_type"] == "evidence_only"),
            "merged_gaps_total": len(gaps),
            "unknown_scope_items": len(unknown_scopes),
            "shared_accounts_usable": sum(
                1 for a in shared_accounts if a["authorization_status"] == "approved_usable"),
            "fixes_evidence_incomplete": sum(1 for f in fixes if f["status"] == "evidence_incomplete"),
            "release_records_total": len(release_coverage),
            "release_packages_incomplete": sum(
                1 for r in release_coverage
                if r["kind"] == "release_package" and not r["complete"]),
            "live_sites_exposing_gap": sum(
                1 for r in release_coverage
                if r["kind"] == "live_site" and r["verdict"] == "gap_in_package"),
            "release_records_not_complete": sum(
                1 for r in release_coverage if not r["complete"]),
        },
        "merged_gaps": gaps,
        "unknown_scopes": unknown_scopes,
        "boundary_needs": boundary_needs,
        "shared_accounts": shared_accounts,
        "fixes": fixes,
        "evidence_review": ctx.proof_reviews,
        "release_coverage": release_coverage,
        "read_paths": [_public_path(p) for p in sorted(ctx.paths.values(), key=lambda p: p["path_key"])],
    }
    if baseline is not None:
        report["baseline_review"] = compare_reports(baseline, report)
    return report


def _public_path(path):
    return {k: v for k, v in path.items() if not k.startswith("_")}


def audit_directory(directories, baseline=None):
    if isinstance(directories, (str, Path)):
        directories = [directories]
    merged = {}
    for directory in directories:
        directory = Path(directory)
        sources = load_sources(directory)
        for name, rows in sources.items():
            merged.setdefault(name, [])
            existing = {r.get("id") for r in merged[name] if isinstance(r, dict)}
            for row in rows:
                if row.get("id") in existing:
                    raise ValueError(f"跨资料目录的来源 {name} 出现重复 id: {row.get('id')}")
                merged[name].append(row)
    return audit_sources(merged, baseline=baseline)


# ---- 基线对照（修订后复核） -----------------------------------------------

def compare_reports(baseline, current):
    """对照变动的授权对象/路径，判断哪些证明仍有效、哪些必须重测。"""
    old_objects = {o["object_ref"]: o for o in baseline.get("authorization_objects", [])}
    new_objects = {o["object_ref"]: o for o in current.get("authorization_objects", [])}
    changed_objects = []
    for oid, new in new_objects.items():
        old = old_objects.get(oid)
        if old is None:
            changed_objects.append({"object_ref": oid, "change": "added", "current": new})
        elif json.dumps(old, sort_keys=True, ensure_ascii=False) != \
                json.dumps(new, sort_keys=True, ensure_ascii=False):
            changed_objects.append({"object_ref": oid, "change": "modified",
                                    "baseline": old, "current": new})
    removed = [oid for oid in old_objects if oid not in new_objects]

    old_paths = {p["path_key"]: p for p in baseline.get("read_paths", [])}
    changed_paths = []
    for p in current.get("read_paths", []):
        old = old_paths.get(p["path_key"])
        if old is None:
            changed_paths.append({"path_key": p["path_key"], "change": "added",
                                  "authorization_verdict": p["authorization_verdict"]})
        elif old.get("authorization_verdict") != p["authorization_verdict"] or \
                old.get("object_ref") != p.get("object_ref"):
            changed_paths.append({
                "path_key": p["path_key"], "change": "authorization_changed",
                "from": old.get("authorization_verdict"),
                "to": p["authorization_verdict"],
                "object_from": old.get("object_ref"), "object_to": p.get("object_ref")})

    changed_ids = {c["object_ref"] for c in changed_objects}
    proofs_still_valid, proofs_recheck = [], []
    for review in current.get("evidence_review", []):
        referenced = set(review.get("checked_objects") or [])
        touched = referenced & changed_ids
        entry_changed = any(cp["path_key"] in {v["path_key"]
                            for v in review.get("still_valid_for", [])}
                            for cp in changed_paths)
        if touched or (entry_changed and review.get("artifact_check") is not True):
            proofs_recheck.append({
                "proof_id": review["proof_id"],
                "reason_zh": "证明引用的授权对象已变动，或其覆盖入口的授权结论发生变化且"
                             "未含成品检查，需要按新对象复核/重测。",
                "changed_objects": sorted(touched),
            })
        else:
            proofs_still_valid.append({
                "proof_id": review["proof_id"],
                "reason_zh": "版本与对象基础未发生影响其声明的变化，仍可作为有效证明。"})
    return {
        "changed_objects": changed_objects,
        "removed_objects": removed,
        "changed_paths": changed_paths,
        "proofs_still_valid": proofs_still_valid,
        "proofs_recheck_required": proofs_recheck,
    }


# ---- 视图选择 / Markdown --------------------------------------------------

VIEWS = {
    "summary": "summary",
    "gaps": "merged_gaps",
    "boundaries": "boundary_needs",
    "boundary": "boundary_needs",
    "shared": "shared_accounts",
    "fixes": "fixes",
    "evidence": "evidence_review",
    "releases": "release_coverage",
    "unknown": "unknown_scopes",
    "paths": "read_paths",
}


def select_view(report, view):
    if view in VIEWS:
        return report[VIEWS[view]]
    if view == "all":
        return report
    raise ValueError(f"未知视图 {view}，可选：{sorted(set(VIEWS))}")


def render_markdown(report, view=None):
    if view:
        data = select_view(report, view)
        return f"```json\n{json.dumps(data, ensure_ascii=False, indent=2)}\n```\n"

    s = report["summary"]
    lines = ["# 对象授权覆盖审计报告（本地合成摘要）", ""]
    lines += [
        f"- 真实读取路径：{s['paths_total']}；合并后缺口：{s['merged_gaps_total']}"
        f"（确认缺口 {s['confirmed_gaps']}、未知路径 {s['unknown_paths']}）",
        f"- 未知范围登记：{s['unknown_scope_items']} 项",
        f"- 仍可用共同账：{s['shared_accounts_usable']} 个已批准共享范围",
        f"- 缺证据的修复：{s['fixes_evidence_incomplete']} 项；"
        f"发布包不齐备 {s['release_packages_incomplete']} 份、"
        f"现网暴露确认缺口 {s['live_sites_exposing_gap']} 处",
        "",
        "## 一、结论摘要",
        "",
    ]
    for gap in report["merged_gaps"]:
        deploy = "【现网暴露】" if gap["deployed"] else ""
        lines.append(
            f"### {gap['gap_id']} {gap['path_key']} "
            f"[{gap['authorization_verdict']}/{gap['evidence_verdict']}] "
            f"严重度={gap['severity']} {deploy}")
        lines.append("")
        lines.append(f"- 对象类别：`{gap['object_kind']}`；授权对象：`{gap['object_ref'] or '未映射（未知）'}`")
        if gap["chain"]:
            lines.append("- 读取链：" + " → ".join(
                f"{c['label']}({c['step']})" for c in gap["chain"]))
        for m in gap["missing_controls"]:
            lines.append(f"- ❌ 缺口：{m['message_zh']}")
        for u in gap["unknown_scopes"]:
            lines.append(f"- ❓ 未知范围：{u['message_zh']}")
        for e in gap["missing_evidence"]:
            lines.append(f"- 🧾 缺证据：{e['message_zh']}")
        for a in gap["actions_zh"]:
            lines.append(f"- 🛠 措施：{a}")
        lines.append(f"- 记录引用：{', '.join(gap['merged_refs'])}")
        lines.append("")

    lines += ["## 二、哪类记录需补边界（业务视图）", ""]
    for b in report["boundary_needs"]:
        lines.append(f"### 对象类别 `{b['object_kind']}` — 路径 {', '.join(b['path_keys'])}")
        lines.append(f"- 涉及入口：{', '.join(b['entries'])}")
        lines.append(f"- 说明：{b['note_zh']}")
        for need in b["needs_zh"]:
            lines.append(f"  - {need}")
        lines.append("")

    lines += ["## 三、哪些共同账仍可用", ""]
    if not report["shared_accounts"]:
        lines.append("- （未发现已批准共享范围）")
    for a in report["shared_accounts"]:
        groups = ", ".join(a.get("approved_groups") or [])
        lines.append(
            f"- ✅ `{a['object_kind']}` / `{a['object_ref']}` / 组 **{groups}** "
            f"经 `{a.get('path_key') or '仅约定'}` 核对：{a['authorization_status']}")
        lines.append(f"  - {a['preserve_zh']}")
        lines.append(f"  - {a['evidence_note_zh']}")
    lines.append("")

    lines += ["## 四、哪份修复还缺证据", ""]
    if not report["fixes"]:
        lines.append("- （未识别出多版本修复）")
    for f in report["fixes"]:
        lines.append(f"### {f['fix_id']} [{f['status']}]")
        lines.append(f"- {f['answer_zh']}")
        lines.append(f"- 修订路径：{f['previous_path']} → {f['revised_path']}；"
                     f"绑定变化：{f['binding_change_zh']}")
        if f.get("new_revision_in_records"):
            lines.append(f"- 新修订出现于发布记录：{', '.join(f['new_revision_in_records'])}")
        for old in f.get("old_revision_still_live", []):
            lines.append(f"- 🚨 旧修订仍在现网：{old['message_zh']}（{', '.join(old['refs'])}）")
        for p in f["valid_proofs"]:
            lines.append(f"- ✅ 仍有效：{p}")
        for m in f["missing_evidence"]:
            lines.append(f"- 🧾 缺证据（{m['code']}）：{m['message_zh']}")
        for u in f["unconfirmed_scopes"]:
            lines.append(f"- ❓ 未确认（{u['code']}）：{u['message_zh']}")
        for i in f["release_issues"]:
            lines.append(f"- 📦 发布问题（{i['code']}）：{i['message_zh']}")
        lines.append("")

    lines += ["## 五、测试证明复核", ""]
    for p in report["evidence_review"]:
        lines.append(f"### {p['proof_id']} (version={p['version']}) → {p['verdict']}")
        if p.get("observed_time"):
            t = p["observed_time"]
            lines.append(f"- 证明时间（原始字段 {t['field']}）：{t['value']}")
        lines.append(f"- test_scope={p['test_scope']}；artifact_check={p['artifact_check']}")
        for v in p["still_valid_for"]:
            lines.append(f"- ✅ 仍可对照 `{v['path_key']}`：{v['note_zh']}")
        for c in p["cannot_cover"]:
            lines.append(f"- ⛔ 不能覆盖 `{c['target']}`：{c['reason_zh']}")
        for o in p["object_recheck"]:
            mark = "✅" if o["status"] == PASS else "⛔"
            lines.append(f"- {mark} 对象 {o['object_ref']}：{o['note_zh']}")
    lines.append("")

    lines += ["## 六、实际发布包 / 现网核对", ""]
    for r in report["release_coverage"]:
        where = f"site={r['site']}" if r["site"] else r["record_id"]
        lines.append(f"### {r['record_id']}（{r['kind']}，{where}）→ {r['verdict']}")
        lines.append(f"- routes={json.dumps(r['routes'], ensure_ascii=False)}")
        lines.append(f"- 后台任务入口齐备：{r['task_entry']['present']}；"
                     f"成品访问入口齐备：{r['artifact_access']['present']}")
        lines.append(f"- 回执：{r['receipt']!r}（{r['receipt_status']}）——{r['receipt_note_zh']}")
        if r.get("observed_time"):
            t = r["observed_time"]
            lines.append(f"- 观察时间（原始字段 {t['field']}）：{t['value']}")
        for rc in r["route_coverage"]:
            lines.append(f"  - {rc['entry']}={rc['version']} → "
                         f"授权 {rc['authorization_verdict']} / 证据 {rc['evidence_verdict']}")
        for i in r["issues"]:
            lines.append(f"- ⚠️ {i['message_zh']}")
        lines.append("")

    lines += ["## 七、未知范围登记", ""]
    for u in report["unknown_scopes"]:
        lines.append(f"- ❓ `{u['path_key']}` {u['code']}：{u['scope_zh']}（refs: {u['refs']}）")
    lines.append("")

    c = report["conventions"]
    lines += ["## 八、维护组约定输入情况", ""]
    for key, title in (("roles", "登录角色"), ("scope_conventions", "组织/区域约定"),
                       ("step_checks", "读取环节对象映射")):
        item = c[key]
        lines.append(f"- **{title}**：已提供={item['provided']}，条数={item['count']}。{item['note_zh']}")
    lines.append("")
    lines += ["## 输入清单", ""]
    for inv in report["input_inventory"]:
        lines.append(f"- `{inv['source']}.json` 识别为 {inv['kind']}，{inv['count']} 条")
    lines.append("")
    return "\n".join(lines)


# ---- CLI ------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", nargs="?", type=Path,
                        help="资料目录位置参数（等价于 --records）")
    parser.add_argument("--records", type=Path, default=None,
                        help="资料目录，默认使用脚本旁的 records/")
    parser.add_argument("--also-records", type=Path, action="append", default=[],
                        help="追加的约定资料目录（维护组分别提供时可重复传入）")
    parser.add_argument("--baseline", type=Path,
                        help="上一轮 audit JSON 报告，用于修订后变动对象对照")
    parser.add_argument("--view", choices=sorted(set(VIEWS) | {"all"}),
                        help="只输出指定业务视图（JSON）")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--out", type=Path, help="同时将报告写入该文件")
    parser.add_argument("--check", action="store_true",
                        help="CI 门槛：存在确认缺口或不齐备发布时退出 1")
    parser.add_argument("--strict", action="store_true",
                        help="与 --check 联用：未知范围/证据缺失也判不通过")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    primary = args.directory or args.records or DEFAULT_RECORDS
    directories = [primary] + list(args.also_records)
    baseline = None
    if args.baseline:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    try:
        report = audit_directory(directories, baseline=baseline)
    except (ValueError, OSError) as error:
        parser.error(str(error))
        return 2

    if args.format == "md":
        output = render_markdown(report, view=args.view)
    elif args.view:
        output = json.dumps(select_view(report, args.view), ensure_ascii=False, indent=2)
    else:
        output = json.dumps(report, ensure_ascii=False, indent=2)

    print(output)
    if args.out:
        args.out.write_text(output + "\n", encoding="utf-8")

    if args.check:
        s = report["summary"]
        failed = s["confirmed_gaps"] > 0 \
            or s["release_packages_incomplete"] > 0 \
            or s["live_sites_exposing_gap"] > 0
        if args.strict:
            failed = failed or s["unknown_scope_items"] > 0 \
                or s["fixes_evidence_incomplete"] > 0 \
                or s["evidence_only_gaps"] > 0
        return 1 if failed else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
