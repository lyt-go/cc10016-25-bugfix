"""发现复核回执与评估立案入口测试。

覆盖修复与配套规则：
  - 两边带空格的「无」不再错误立案（核心缺陷）
  - 已审阅且明确无威胁的发现不得建案
  - 类型空缺的发现保留原收件，转入待证实（待复勘）
  - 并发补录：同一照片只登记一次，原复勘只核销一次，独立发现各自关联材料
  - 接办结果：无案 / 待核 / 核实后实案；值班员接办指引
  - 开始评估使用回执核准现场类型；未确认类型拒绝跳级签发
  - 评估待办与巡护复核清单的发现编号对齐
  - 既有评估兼容：原分类原描述不被后续补录改写，签发结果可沿记录复核

可直接运行：python3 backend/tests/test_finding_review.py
或用 pytest：python3 -m pytest backend/tests/test_finding_review.py -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

# 将backend加入搜索路径
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import finding_review
from app.cross_module import trigger_threat_from_patrol
from app.finding_review import (
    accept_finding,
    assessment_todo,
    finding_no_for,
    get_receipt,
    receipt_for_patrol,
    review_list,
    supplement_finding,
)
from app.services import service_for
from app.store import store


def _new_patrol(
    *,
    threat_type: str = "",
    finding: str = "一切正常",
    status: str = "已填写",
    route: str = "测试路线",
    crew: str = "一班",
    day: str = "2026-11-28",
) -> int:
    rows = store.rows("patrol_record")
    new_id = max((int(r.get("id", 0)) for r in rows), default=0) + 1
    rows.append({
        "id": new_id,
        "status": status,
        "pending": True,
        "abnormal": False,
        "巡护路线": route,
        "巡护人员": crew,
        "发现情况": finding,
        "威胁类型": threat_type,
        "处置措施": "",
        "巡护日期": day,
        "环境条件": "晴",
        "备注说明": "测试",
    })
    return new_id


def _assessment_count() -> int:
    return len(store.rows("threat_assessment"))


def _threat_service():
    svc = service_for("threat_assessment")
    assert svc is not None
    return svc


class TestIntakeAdjudication(unittest.TestCase):
    """收件裁决：无威胁不建案、类型空缺待复勘、类型明确才立案。"""

    def setUp(self):
        finding_review._reset_for_tests()

    def test_spaced_no_threat_not_filed(self):
        """核心缺陷：两边带空格的「无」不得建立中等级评估。"""
        pid = _new_patrol(threat_type=" 无 ", finding=" 无 ", status="已审阅")
        before = _assessment_count()
        result = trigger_threat_from_patrol(pid)
        self.assertFalse(result["created"])
        self.assertEqual(_assessment_count(), before, "无威胁发现不得建案")
        receipt = result["receipt"]
        self.assertEqual(receipt["当前结论"], "无威胁")
        self.assertEqual(result["处置回执"]["状态"], "无案")
        self.assertIn("已审阅", result["处置回执"]["理由"])
        self.assertIn("不得建案", result["处置回执"]["理由"])

    def test_whitespace_only_type_not_filed(self):
        """只含空白的威胁类型按空缺处理，不得立案。"""
        pid = _new_patrol(threat_type="   ", finding="看到疑似脚印")
        before = _assessment_count()
        result = trigger_threat_from_patrol(pid)
        self.assertFalse(result["created"])
        self.assertEqual(_assessment_count(), before)
        self.assertEqual(result["receipt"]["当前结论"], "待证实")
        self.assertEqual(result["处置回执"]["状态"], "待复勘")

    def test_empty_type_with_fence_photo_pending_keeps_original(self):
        """类型空缺但有当天围栏破坏照片：待复勘且保留原收件现场描述。"""
        scene = "围栏被破坏，已拍当天照片photo-fence-1"
        pid = _new_patrol(threat_type="", finding=scene)
        result = trigger_threat_from_patrol(pid)
        self.assertFalse(result["created"])
        receipt = result["receipt"]
        self.assertEqual(receipt["当前结论"], "待证实")
        self.assertEqual(receipt["现场描述"], scene, "待辨认的现场描述必须保留原收件")
        self.assertEqual(result["处置回执"]["状态"], "待复勘")
        self.assertTrue(result["处置回执"]["理由"])

    def test_confirmed_type_files_case_with_stripped_type(self):
        """类型明确（含首尾空格）核准后立案，威胁类别为去空白后的核准类型。"""
        pid = _new_patrol(threat_type=" 偷猎 ", finding="发现盗猎夹")
        result = trigger_threat_from_patrol(pid)
        self.assertTrue(result["created"])
        assessment = result["assessment"]
        self.assertEqual(assessment["威胁类别"], "偷猎")
        self.assertEqual(assessment["status"], "待评估")
        self.assertEqual(assessment["发现编号"], finding_no_for(pid))
        self.assertEqual(result["处置回执"]["状态"], "案件")
        self.assertIn("偷猎", result["处置回执"]["理由"])

    def test_repeat_trigger_deduplicates(self):
        """并发或重复触发同一发现，只立一案。"""
        pid = _new_patrol(threat_type="偷猎", finding="发现盗猎夹")
        first = trigger_threat_from_patrol(pid)
        second = trigger_threat_from_patrol(pid)
        self.assertTrue(second["created"])
        self.assertTrue(second["deduplicated"])
        self.assertEqual(first["assessment_id"], second["assessment_id"])

    def test_patrol_detail_finds_same_receipt(self):
        """巡护详情能查到同一份发现复核回执及其明确结论。"""
        pid = _new_patrol(threat_type=" 无 ", finding=" 无 ")
        trigger_threat_from_patrol(pid)
        patrol = store.find("patrol_record", pid)
        self.assertEqual(patrol["发现编号"], finding_no_for(pid))
        receipt = receipt_for_patrol(pid)
        self.assertIs(receipt, get_receipt(finding_no_for(pid)), "巡护详情应查到同一份回执")
        self.assertIn(receipt["当前结论"], ("无威胁", "待证实", "可接办"))


class TestSupplementConcurrency(unittest.TestCase):
    """并发补录：迟到重复被忽略，复勘只核销一次，独立发现各自关联材料。"""

    def setUp(self):
        finding_review._reset_for_tests()

    def test_late_duplicate_supplement_ignored_and_resurvey_written_off_once(self):
        """同一照片重发：迟到的一条被忽略，原复勘只核销一次。"""
        pid = _new_patrol(threat_type="", finding="围栏被破坏，待辨认")
        trigger_threat_from_patrol(pid)
        fno = finding_no_for(pid)

        first = supplement_finding(
            fno, team="二班", threat_type="围栏破坏",
            photo="photo-fence-1", method="现场复勘",
        )
        self.assertTrue(first["registered"])
        self.assertEqual(first["receipt"]["当前结论"], "可接办")
        self.assertEqual(first["receipt"]["核准威胁类型"], "围栏破坏")
        self.assertTrue(first["receipt"]["复勘核销"]["已核销"])
        self.assertEqual(first["receipt"]["复勘核销"]["核销批次"], 1)

        late = supplement_finding(
            fno, team="三班", threat_type="围栏破坏",
            photo="photo-fence-1", method="现场复勘",
        )
        self.assertFalse(late["registered"])
        self.assertTrue(late["deduplicated"])
        receipt = get_receipt(fno)
        self.assertEqual(len(receipt["材料清单"]), 1, "同一照片只登记一次")
        self.assertEqual(receipt["复勘核销"]["核销批次"], 1, "原复勘只核销一次")

    def test_independent_findings_keep_own_materials(self):
        """同一照片发到不同发现：各自关联各自的材料，互不去重。"""
        pid_a = _new_patrol(threat_type="", finding="东段围栏破损")
        pid_b = _new_patrol(threat_type="", finding="西段围栏破损")
        trigger_threat_from_patrol(pid_a)
        trigger_threat_from_patrol(pid_b)
        r1 = supplement_finding(finding_no_for(pid_a), team="二班", photo="photo-shared")
        r2 = supplement_finding(finding_no_for(pid_b), team="二班", photo="photo-shared")
        self.assertTrue(r1["registered"])
        self.assertTrue(r2["registered"])
        self.assertEqual(len(get_receipt(finding_no_for(pid_a))["材料清单"]), 1)
        self.assertEqual(len(get_receipt(finding_no_for(pid_b))["材料清单"]), 1)

    def test_supplement_requires_intake_first(self):
        result = supplement_finding("FX-9999", team="二班", threat_type="偷猎")
        self.assertIn("error", result)


class TestAcceptance(unittest.TestCase):
    """接办：无案 / 待核 / 核实后实案，以及值班员接办指引。"""

    def setUp(self):
        finding_review._reset_for_tests()

    def test_accept_no_threat_gives_no_case(self):
        pid = _new_patrol(threat_type=" 无 ", finding=" 无 ", status="已审阅")
        trigger_threat_from_patrol(pid)
        before = _assessment_count()
        result = accept_finding(finding_no_for(pid), officer="值班员甲")
        self.assertEqual(result["接办结果"], "无案")
        self.assertEqual(_assessment_count(), before)
        self.assertEqual(result["receipt"]["接办指引"]["方式"], "无需接办")

    def test_accept_unconfirmed_gives_pending_with_options(self):
        """待核：可接现场复勘，也可以先复核照片和来源；需原班组核实。"""
        pid = _new_patrol(threat_type="", finding="围栏被破坏，待辨认")
        trigger_threat_from_patrol(pid)
        before = _assessment_count()
        result = accept_finding(finding_no_for(pid), officer="值班员甲")
        self.assertEqual(result["接办结果"], "待核")
        self.assertEqual(_assessment_count(), before, "待核不立案")
        self.assertIn("现场复勘", result["可选方式"])
        self.assertIn("复核照片和来源", result["可选方式"])
        self.assertEqual(result["receipt"]["接办指引"]["方式"], "需原班组核实")

    def test_accept_after_confirmation_gives_real_case(self):
        """补录核准后接办为实案；重复接办返回既有评估。"""
        pid = _new_patrol(threat_type="", finding="围栏被破坏，待辨认")
        trigger_threat_from_patrol(pid)
        fno = finding_no_for(pid)
        supplement_finding(fno, team="二班", threat_type="围栏破坏", photo="photo-fence-1")
        self.assertEqual(get_receipt(fno)["接办指引"]["方式"], "直接接办")

        result = accept_finding(fno, officer="值班员甲")
        self.assertEqual(result["接办结果"], "实案")
        self.assertTrue(result["created"])
        self.assertEqual(result["assessment"]["威胁类别"], "围栏破坏")
        self.assertEqual(result["处置回执"]["状态"], "案件")

        again = accept_finding(fno, officer="值班员乙")
        self.assertEqual(again["接办结果"], "实案")
        self.assertFalse(again["created"])
        self.assertEqual(again["assessment_id"], result["assessment_id"])

    def test_accept_unknown_finding(self):
        result = accept_finding("FX-9999", officer="值班员甲")
        self.assertIn("error", result)


class TestAssessmentWorkflow(unittest.TestCase):
    """评估办理：核准类型、跳级签发拒绝、待办与复核清单对齐、既有评估兼容。"""

    def setUp(self):
        finding_review._reset_for_tests()

    def _filed_assessment(self, threat_type="围栏破坏") -> tuple[int, dict]:
        pid = _new_patrol(threat_type="", finding="围栏被破坏，待辨认")
        trigger_threat_from_patrol(pid)
        fno = finding_no_for(pid)
        supplement_finding(fno, team="二班", threat_type=threat_type, photo="photo-1")
        accepted = accept_finding(fno, officer="值班员甲")
        return accepted["assessment_id"], accepted["assessment"]

    def test_start_assessment_uses_receipt_approved_type(self):
        """开始评估时使用发现复核回执核准的现场类型。"""
        assessment_id, assessment = self._filed_assessment(threat_type="围栏破坏")
        assessment["威胁类别"] = "待定"  # 模拟立案后被人改动
        entry, message = _threat_service().run_action(assessment_id, "开始评估")
        self.assertIsNotNone(entry, message)
        self.assertEqual(entry["status"], "评估中")
        self.assertEqual(entry["威胁类别"], "围栏破坏", "开始评估应使用回执核准的现场类型")

    def test_skip_level_sign_rejected(self):
        """未开始评估直接签发属于跳级，拒绝。"""
        assessment_id, _ = self._filed_assessment()
        svc = _threat_service()
        entry, message = svc.run_action(assessment_id, "签发报告")
        self.assertIsNone(entry)
        self.assertIn("跳级", message)
        entry, _ = svc.run_action(assessment_id, "开始评估")
        self.assertEqual(entry["status"], "评估中")
        entry, message = svc.run_action(assessment_id, "签发报告")
        self.assertIsNotNone(entry, message)
        self.assertEqual(entry["status"], "已签发")

    def test_unconfirmed_type_cannot_start_or_sign(self):
        """类型未确认的发现关联评估：开始评估与签发都被拒绝。"""
        pid = _new_patrol(threat_type="", finding="围栏被破坏，待辨认")
        trigger_threat_from_patrol(pid)
        fno = finding_no_for(pid)
        rows = store.rows("threat_assessment")
        new_id = max((int(r.get("id", 0)) for r in rows), default=0) + 1
        rows.append({
            "id": new_id, "发现编号": fno, "评估对象": "测试路线",
            "威胁类别": "待定", "威胁程度": "中", "影响范围": "",
            "缓解建议": "", "评估人": "评估员", "评估日期": "2026-11-28",
            "备注说明": "模拟未确认类型的关联评估",
            "status": "待评估", "pending": True, "abnormal": False,
        })
        svc = _threat_service()
        entry, message = svc.run_action(new_id, "开始评估")
        self.assertIsNone(entry)
        self.assertIn("未确认", message)
        entry, message = svc.run_action(new_id, "签发报告")
        self.assertIsNone(entry)
        self.assertIn("未确认", message)

    def test_todo_and_review_list_finding_no_aligned(self):
        """评估待办与巡护复核清单的发现编号对得上。"""
        assessment_id, assessment = self._filed_assessment()
        fno = assessment["发现编号"]
        todo = assessment_todo()
        self.assertIn(fno, [item["发现编号"] for item in todo])
        listing = {item["发现编号"]: item for item in review_list()}
        self.assertIn(fno, listing)
        self.assertEqual(listing[fno]["评估编号"], assessment_id)
        self.assertEqual(listing[fno]["处置状态"], "案件")

    def test_legacy_assessment_compatible(self):
        """无发现编号的既有评估保持原流转与原分类。"""
        svc = _threat_service()
        entry, message = svc.run_action(1, "开始评估")
        self.assertIsNotNone(entry, message)
        self.assertEqual(entry["status"], "评估中")
        self.assertEqual(entry["威胁类别"], "威胁评估样例1", "既有评估保持原分类")

    def test_issued_assessment_keeps_original_after_supplement(self):
        """签发后补录调整结论：既有评估保持原分类原描述，回执留痕可复核。"""
        assessment_id, assessment = self._filed_assessment(threat_type="围栏破坏")
        fno = assessment["发现编号"]
        svc = _threat_service()
        svc.run_action(assessment_id, "开始评估")
        entry, message = svc.run_action(assessment_id, "签发报告")
        self.assertIsNotNone(entry, message)

        result = supplement_finding(fno, team="三班", threat_type="盗伐林木", photo="photo-2")
        self.assertTrue(result["adjusted"])
        receipt = get_receipt(fno)
        self.assertEqual(receipt["核准威胁类型"], "盗伐林木", "回执结论可经补录调整")
        self.assertTrue(any(t["事件"] == "补录调整" for t in receipt["复核轨迹"]))
        issued = store.find("threat_assessment", assessment_id)
        self.assertEqual(issued["status"], "已签发")
        self.assertEqual(issued["威胁类别"], "围栏破坏", "签发结果保持原分类")
        self.assertEqual(issued["影响范围"], "围栏被破坏，待辨认", "签发结果保持原描述")


class TestSameRouteScenario(unittest.TestCase):
    """同一路线两笔发现的完整办理场景。"""

    def setUp(self):
        finding_review._reset_for_tests()

    def test_same_route_two_findings_end_to_end(self):
        route = "北坡巡护线"
        # 一笔确认无威胁（两边带空格的无）
        pid_clear = _new_patrol(threat_type=" 无 ", finding=" 无 ", status="已审阅", route=route)
        # 一笔类型空缺但有当天围栏破坏照片
        pid_fence = _new_patrol(threat_type="", finding="围栏被破坏，当天照片photo-fence-1", route=route)

        clear = trigger_threat_from_patrol(pid_clear)
        self.assertEqual(clear["处置回执"]["状态"], "无案")
        fence = trigger_threat_from_patrol(pid_fence)
        self.assertEqual(fence["处置回执"]["状态"], "待复勘")

        fno = finding_no_for(pid_fence)
        # 另一班并发补交同一发现的照片和类型，有一条迟到
        first = supplement_finding(fno, team="二班", threat_type="围栏破坏", photo="photo-fence-1")
        late = supplement_finding(fno, team="三班", threat_type="围栏破坏", photo="photo-fence-1")
        self.assertTrue(first["registered"])
        self.assertTrue(late["deduplicated"])

        # 值班员凭收件凭据直接接办为实案
        accepted = accept_finding(fno, officer="值班员甲")
        self.assertEqual(accepted["接办结果"], "实案")
        # 无威胁那笔接办为无案
        self.assertEqual(accept_finding(finding_no_for(pid_clear))["接办结果"], "无案")

        # 按回执继续办理已经开始的复核：开始评估 -> 签发
        svc = _threat_service()
        assessment_id = accepted["assessment_id"]
        entry, _ = svc.run_action(assessment_id, "开始评估")
        self.assertEqual(entry["威胁类别"], "围栏破坏")
        entry, message = svc.run_action(assessment_id, "签发报告")
        self.assertIsNotNone(entry, message)
        self.assertEqual(entry["status"], "已签发")


def run_unittest():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for cls in [
        TestIntakeAdjudication,
        TestSupplementConcurrency,
        TestAcceptance,
        TestAssessmentWorkflow,
        TestSameRouteScenario,
    ]:
        suite.addTests(loader.loadTestsFromTestCase(cls))
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(run_unittest())
