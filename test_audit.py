"""审计工具规则测试：当前合成资料 + 临时构造的边界情形。"""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import audit
from audit import audit_directory, audit_sources, compare_reports, main

ROOT = Path(__file__).parent / "records"
REVISED = Path(__file__).parent / "examples" / "revised" / "records"


def write_fixture(directory, files):
    for name, rows in files.items():
        (Path(directory) / name).write_text(
            json.dumps(rows, ensure_ascii=False), encoding="utf-8")


def codes(path):
    return {c["code"]: c for c in path["checks"]}


class CurrentRecordsAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit_directory(ROOT)
        cls.paths = {p["path_key"]: p for p in cls.report["read_paths"]}

    def test_inventory_identifies_three_sources(self):
        kinds = {inv["kind"] for inv in self.report["input_inventory"]}
        self.assertIn("rights", kinds)
        self.assertIn("graph", kinds)
        self.assertIn("evidence", kinds)

    def test_builds_four_versioned_read_paths(self):
        self.assertEqual(
            set(self.paths),
            {"print@r1", "print@r2", "render@r2", "download@r2"})

    def test_print_r1_schedules_before_object_binding(self):
        path = self.paths["print@r1"]
        checks = codes(path)
        self.assertIn("task_before_object_binding", checks)
        self.assertEqual(checks["task_before_object_binding"]["status"], "missing")
        self.assertEqual(path["authorization_verdict"], "gap")
        self.assertTrue(path["deployed"])
        self.assertIn("schedule", checks["task_before_object_binding"]["detail_zh"])

    def test_dynamic_and_unverified_scopes_are_registered_unknown(self):
        unknown = {(u["path_key"], u["code"]) for u in self.report["unknown_scopes"]}
        self.assertIn(("print@r1", "object_check_unconfirmed"), unknown)
        self.assertIn(("print@r2", "artifact_scope_unverified"), unknown)
        # 没有范围继承摘要时，成品依赖也按未知登记
        self.assertIn(("print@r1", "artifact_origin_dependency_unknown"), unknown)
        # 打印路径未指明授权对象
        self.assertIn(("print@r1", "read_step_object_unmapped"), unknown)

    def test_gaps_are_merged_per_real_path_with_cross_source_refs(self):
        gaps = {g["path_key"]: g for g in self.report["merged_gaps"]}
        self.assertEqual(set(gaps), {"print@r1", "print@r2", "download@r2"})
        g1 = gaps["print@r1"]
        # graph 摘要、现网路由、关联成品链合并进同一条缺口
        for ref in ("graph-1", "live-a"):
            self.assertIn(ref, g1["merged_refs"])
        self.assertIn("deliver-joint", g1["merged_refs"])
        self.assertEqual(g1["severity"], "high")
        self.assertEqual(g1["gap_id"], "G1")

    def test_render_page_regression_is_covered(self):
        path = self.paths["render@r2"]
        self.assertEqual(path["authorization_verdict"], "covered")
        self.assertEqual(path["evidence_verdict"], "sufficient")

    def test_shared_joint_sheet_j7_remains_approved_and_usable(self):
        shared = self.report["shared_accounts"]
        self.assertEqual(len(shared), 1)
        account = shared[0]
        self.assertEqual(account["object_kind"], "joint_sheet")
        self.assertEqual(account["approved_groups"], ["j-7"])
        self.assertEqual(account["authorization_status"], "approved_usable")
        # 共同账不应进入“需补边界”
        kinds = {b["object_kind"] for b in self.report["boundary_needs"]}
        self.assertEqual(kinds, {"unknown"})

    def test_proof3_is_entry_only_and_cannot_replace_artifact_evidence(self):
        reviews = {p["proof_id"]: p for p in self.report["evidence_review"]}
        proof = reviews["proof-3"]
        valid_paths = {v["path_key"] for v in proof["still_valid_for"]}
        self.assertEqual(valid_paths, {"render@r2", "print@r2"})
        self.assertFalse(proof["artifact_check"])
        self.assertTrue(any(c["target"] == "artifact/download"
                            for c in proof["cannot_cover"]))
        # r1 不得引用 r2 证明
        g1_evidence = [c for c in self.paths["print@r1"]["checks"]
                       if c["dimension"] == "evidence"]
        code_names = {c["code"] for c in g1_evidence}
        self.assertIn("entry_proof_absent", code_names)
        self.assertIn("artifact_proof_absent", code_names)
        self.assertNotIn("proof-3", [r for c in g1_evidence for r in c["refs"]])

    def test_release_and_live_package_completeness(self):
        rel = {r["record_id"]: r for r in self.report["release_coverage"]}
        live = rel["live-a"]
        staged = rel["release-b"]
        self.assertEqual(live["kind"], "live_site")
        self.assertEqual(live["verdict"], "gap_in_package")
        self.assertFalse(live["artifact_access"]["present"])
        self.assertTrue(live["task_entry"]["present"])

        self.assertEqual(staged["kind"], "release_package")
        self.assertEqual(staged["verdict"], "incomplete")
        self.assertFalse(staged["artifact_access"]["present"])
        issue_codes = {i["code"] for i in staged["issues"]}
        self.assertIn("release_artifact_access_absent", issue_codes)
        self.assertIn("release_receipt_pending", issue_codes)

    def test_fix_r2_lacks_evidence_and_old_revision_still_live(self):
        fixes = {f["fix_id"]: f for f in self.report["fixes"]}
        self.assertIn("fix-print-r2", fixes)
        fix = fixes["fix-print-r2"]
        self.assertEqual(fix["status"], "evidence_incomplete")
        self.assertTrue(fix["old_revision_still_live"])
        codes_missing = {m["code"] for m in fix["missing_evidence"]}
        self.assertIn("artifact_proof_missing", codes_missing)
        release_codes = {i["code"] for i in fix["release_issues"]}
        self.assertIn("release_artifact_access_absent", release_codes)

    def test_summary_numbers(self):
        s = self.report["summary"]
        self.assertEqual(s["paths_total"], 4)
        self.assertEqual(s["confirmed_gaps"], 1)
        self.assertEqual(s["unknown_paths"], 1)
        self.assertEqual(s["shared_accounts_usable"], 1)
        self.assertEqual(s["live_sites_exposing_gap"], 1)
        self.assertEqual(s["release_packages_incomplete"], 1)


class RuleSyntheticTests(unittest.TestCase):
    def audit(self, files):
        with tempfile.TemporaryDirectory() as directory:
            write_fixture(directory, files)
            return audit_directory(directory)

    def test_unapproved_shared_group_is_gap(self):
        report = self.audit({
            "rights.json": [
                {"id": "o1", "kind": "joint_sheet", "boundary": "approved_project",
                 "approved_groups": ["j-7"]}],
            "graph.json": [
                {"id": "d1", "version": "r1", "entry": "download",
                 "object_kind": "joint_sheet", "object_bound": True,
                 "approved_group": "j-9"}],
            "evidence.json": [],
        })
        path = report["read_paths"][0]
        self.assertIn("shared_scope_unapproved", codes(path))
        self.assertEqual(path["authorization_verdict"], "gap")
        self.assertFalse(
            [a for a in report["shared_accounts"]
             if a["authorization_status"] == "approved_usable"])

    def test_approved_group_is_retained_as_usable(self):
        report = self.audit({
            "rights.json": [
                {"id": "o1", "kind": "joint_sheet", "boundary": "approved_project",
                 "approved_groups": ["j-7"]}],
            "graph.json": [
                {"id": "d1", "version": "r1", "entry": "download",
                 "object_ref": "o1", "object_bound": True,
                 "approved_group": "j-7"}],
            "evidence.json": [],
        })
        self.assertEqual(report["shared_accounts"][0]["authorization_status"],
                         "approved_usable")

    def test_scope_from_origin_closes_artifact_unknown(self):
        report = self.audit({
            "rights.json": [
                {"id": "o1", "kind": "ledger", "boundary": "member_org"}],
            "graph.json": [
                {"id": "p1", "version": "r1", "entry": "print",
                 "object_ref": "o1", "object_bound": True,
                 "calls": ["authorize_object", "schedule"],
                 "deliver": "attachment", "scope_from_origin": True}],
            "evidence.json": [],
        })
        path = report["read_paths"][0]
        checks = codes(path)
        self.assertIn("artifact_inherits_origin_scope", checks)
        self.assertNotIn("artifact_origin_dependency_unknown", checks)
        self.assertEqual(path["authorization_verdict"], "covered")

    def test_after_schedule_step_check_confirms_gap(self):
        report = self.audit({
            "rights.json": [
                {"id": "o1", "kind": "ledger", "boundary": "member_org"}],
            "graph.json": [
                {"id": "p1", "version": "r9", "entry": "print",
                 "submits_task": True}],
            "step_checks.json": [
                {"id": "s1", "version": "r9", "entry": "print",
                 "step": "late_check", "object": "o1",
                 "timing": "after_schedule"}],
            "evidence.json": [],
        })
        path = report["read_paths"][0]
        self.assertIn("task_before_object_binding", codes(path))
        self.assertEqual(path["authorization_verdict"], "gap")

    def test_dynamic_branch_marker_is_unknown_not_silent_pass(self):
        report = self.audit({
            "rights.json": [],
            "graph.json": [
                {"id": "p1", "version": "r1", "entry": "print",
                 "object_check": "dynamic_branch"}],
            "evidence.json": [],
        })
        self.assertTrue(any(u["code"] == "object_check_unconfirmed"
                            for u in report["unknown_scopes"]))

    def test_duplicate_ids_across_merged_directories_rejected(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            write_fixture(a, {"rights.json": [{"id": "x"}]})
            write_fixture(b, {"rights.json": [{"id": "x"}]})
            with self.assertRaises(ValueError):
                audit_directory([a, b])

    def test_undefined_required_role_is_gap(self):
        report = self.audit({
            "rights.json": [
                {"id": "o1", "kind": "ledger", "boundary": "member_org"}],
            "roles.json": [
                {"id": "r1", "role": "clerk", "entries": ["render"]}],
            "graph.json": [
                {"id": "p1", "version": "r1", "entry": "print",
                 "required_role": "auditor", "object_ref": "o1",
                 "object_bound": True}],
            "evidence.json": [],
        })
        path = report["read_paths"][0]
        self.assertIn("role_not_defined", codes(path))
        self.assertEqual(path["authorization_verdict"], "gap")

    def test_observation_time_uses_original_record_field(self):
        report = self.audit({
            "rights.json": [],
            "graph.json": [],
            "evidence.json": [
                {"id": "live-z", "site": "z", "observed_at": "2026-11-20T08:00:00+08:00",
                 "routes": {"print": "r9"}}],
        })
        rel = report["release_coverage"][0]
        self.assertEqual(rel["observed_time"]["field"], "observed_at")
        self.assertIn("2026-11-20", rel["observed_time"]["value"])

    def test_object_checks_filename_is_step_checks_not_rights(self):
        with tempfile.TemporaryDirectory() as directory:
            write_fixture(directory, {
                "rights.json": [
                    {"id": "o1", "kind": "ledger", "boundary": "member_org"}],
                "graph.json": [
                    {"id": "p1", "version": "r1", "entry": "print",
                     "object_bound": True}],
                "object_checks.json": [
                    {"id": "oc1", "entry": "print", "version": "r1",
                     "step": "load_scoped", "object": "o1",
                     "timing": "before_schedule"}],
                "evidence.json": [],
            })
            report = audit_directory(directory)
            kinds = {i["source"]: i["kind"] for i in report["input_inventory"]}
            self.assertEqual(kinds["object_checks"], "step_checks")
            path = report["read_paths"][0]
            self.assertIn("task_binding_order", codes(path))

    def test_distinct_ids_merge_convention_directory(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            write_fixture(a, {
                "rights.json": [
                    {"id": "o1", "kind": "ledger", "boundary": "member_org"}],
                "graph.json": [
                    {"id": "p1", "version": "r1", "entry": "print",
                     "object_bound": True}],
                "evidence.json": []})
            write_fixture(b, {
                "step_checks.json": [
                    {"id": "s1", "version": "r1", "entry": "print",
                     "object": "o1", "timing": "before_schedule"}]})
            report = audit_directory([a, b])
            self.assertTrue(report["conventions"]["step_checks"]["provided"])
            path = report["read_paths"][0]
            self.assertIn("task_binding_order", codes(path))


class BaselineCompareTests(unittest.TestCase):
    def test_changed_object_forces_proof_recheck(self):
        old_sources = {
            "rights": [{"id": "o1", "kind": "ledger", "boundary": "member_org"}],
            "graph": [],
            "evidence": [{"id": "proof-1", "version": "r1",
                          "test_scope": ["print"], "artifact_check": True,
                          "checked_objects": ["o1"]}],
        }
        new_sources = {
            "rights": [{"id": "o1", "kind": "ledger", "boundary": "region"}],
            "graph": [],
            "evidence": old_sources["evidence"],
        }
        baseline = audit_sources(old_sources)
        current = audit_sources(new_sources, baseline=baseline)
        review = current["baseline_review"]
        changed = {c["object_ref"] for c in review["changed_objects"]}
        self.assertIn("o1", changed)
        recheck = {p["proof_id"] for p in review["proofs_recheck_required"]}
        self.assertIn("proof-1", recheck)


class RevisedFixtureGateTests(unittest.TestCase):
    def test_revised_fixture_is_fully_closed(self):
        report = audit_directory(REVISED)
        s = report["summary"]
        self.assertEqual(s["confirmed_gaps"], 0)
        self.assertEqual(s["unknown_scope_items"], 0)
        self.assertEqual(s["merged_gaps_total"], 0)
        self.assertEqual(s["release_packages_incomplete"], 0)
        self.assertEqual(s["live_sites_exposing_gap"], 0)
        self.assertEqual(s["shared_accounts_usable"], 1)
        self.assertTrue(all(p["evidence_verdict"] == "sufficient"
                            for p in report["read_paths"]))


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(argv)
        return code, buf.getvalue()

    def test_default_view_is_json_report(self):
        code, out = self.run_cli([])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["schema"], "ledger-object-audit/v1")

    def test_check_fails_on_current_records(self):
        code, _ = self.run_cli(["--check"])
        self.assertEqual(code, 1)

    def test_check_passes_on_revised_fixture(self):
        code, out = self.run_cli([str(REVISED), "--check", "--strict"])
        self.assertEqual(code, 0, out)

    def test_business_views_are_json(self):
        for view in ("boundaries", "shared", "fixes", "releases", "unknown", "gaps"):
            code, out = self.run_cli(["--view", view])
            self.assertEqual(code, 0)
            json.loads(out)

    def test_markdown_renders_chinese_report(self):
        code, out = self.run_cli(["--format", "md"])
        self.assertEqual(code, 0)
        self.assertIn("哪类记录需补边界", out)
        self.assertIn("哪些共同账仍可用", out)
        self.assertIn("哪份修复还缺证据", out)
        self.assertIn("j-7", out)

    def test_out_writes_report_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "report.json"
            code, _ = self.run_cli(["--out", str(target)])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(target.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
