"""威胁评估领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。"""
from __future__ import annotations

from typing import Any

from app.finding_review import get_receipt
from app.services.base import BaseModuleService
from app.store import store


class ThreatAssessmentService(BaseModuleService):
    MODULE = "threat_assessment"
    ENTITY = "评估报告"
    OPERATION_TERM = "开始评估"
    LIST_FIELDS = ["评估对象", "威胁类别", "威胁程度", "影响范围", "缓解建议", "评估人", "评估日期", "备注说明"]
    REQUIRED_FIELDS = ["评估对象", "威胁类别", "威胁程度"]
    STATUS_ORDER = ["待评估", "评估中", "已签发", "需更新"]
    ACTION_RULES = {"开始评估": "评估中", "签发报告": "已签发", "申请更新": "需更新"}
    NEGATIVE_ACTIONS = []

    def run_action(self, entry_id: int, action: str) -> tuple[dict[str, Any] | None, str]:
        """关联发现回执的评估按回执办理；无回执的既有评估保持原流转。

        - 开始评估：使用发现复核回执核准的现场类型；类型未确认的不予开始；
        - 签发报告：未确认类型的发现拒绝跳级签发，且须先进入评估中。
        """
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        finding_no = entry.get("发现编号")
        receipt = get_receipt(finding_no) if finding_no else None
        if receipt is not None and action == "开始评估":
            approved = str(receipt.get("核准威胁类型") or "")
            if not approved:
                return None, f"发现 {finding_no} 现场类型未确认，需先补录分类或现场复勘核准，暂不能开始评估"
            entry["威胁类别"] = approved
        if receipt is not None and action == "签发报告":
            if not str(receipt.get("核准威胁类型") or ""):
                return None, f"发现 {finding_no} 类型未确认，拒绝跳级签发"
            if entry.get("status") != "评估中":
                return None, (
                    f"{self.ENTITY} {entry_id} 当前状态为{entry.get('status')}，"
                    "需先开始评估，拒绝跳级签发"
                )
        return super().run_action(entry_id, action)
