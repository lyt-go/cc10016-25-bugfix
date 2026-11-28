"""发现复核回执引擎：巡护发现的收件、补录、接办与立案裁决。

每条巡护记录的发现情况对应唯一一份发现复核回执（发现编号 FX-<巡护记录id>），
评估待办与巡护复核清单都按发现编号对齐：

  - 收件裁决：威胁类型先去除首尾空白再判定。明确无威胁（如「无」「正常」「安全」，
    含两边带空格的写法）不得建案；类型空缺的保留原收件现场描述，转入待证实；
    类型明确的核准现场类型并立案评估。
  - 补录登记：班组可并发补交照片与分类。同一发现同一照片只登记一次，原复勘
    只核销一次，迟到的重复补录被忽略；不同发现的材料各自关联互不影响。
  - 接办办理：值班员凭收件回执接办，按当前结论给出 无案 / 待核 / 实案 结果；
    已立案的发现重复接办只返回既有评估，不重复立案。
  - 处置回执：案件 / 无案 / 待复勘 三种状态均附明确理由；既有评估保持原分类
    和原描述，后续补录只调整回执结论并写入复核轨迹，可沿记录复核。
"""
from __future__ import annotations

import threading
from datetime import date, datetime
from typing import Any

from app.store import store

# 明确无威胁的用语（判定前先 strip，兼容两边带空格的填写）
NO_THREAT_WORDS = ("无", "正常", "安全", "无威胁", "无异常")

_lock = threading.RLock()
_receipts: dict[str, dict[str, Any]] = {}


def finding_no_for(patrol_id: int) -> str:
    """发现编号由巡护记录编号派生，评估待办与巡护复核清单据此对齐。"""
    return f"FX-{int(patrol_id):04d}"


def get_receipt(finding_no: str) -> dict[str, Any] | None:
    return _receipts.get(str(finding_no))


def receipt_for_patrol(patrol_id: int) -> dict[str, Any] | None:
    return _receipts.get(finding_no_for(patrol_id))


def _norm(text: Any) -> str:
    return str(text or "").strip()


def _is_no_threat(text: Any) -> bool:
    return _norm(text) in NO_THREAT_WORDS


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _trail(receipt: dict[str, Any], event: str, detail: str) -> None:
    receipt["复核轨迹"].append({"时间": _now(), "事件": event, "说明": detail})


def _refresh_guidance(receipt: dict[str, Any]) -> None:
    """按当前结论刷新接办指引：值班员能否直接接办，还是需原班组先核实。"""
    conclusion = receipt["当前结论"]
    if conclusion == "可接办":
        receipt["接办指引"] = {
            "方式": "直接接办",
            "说明": "现场类型已核准，值班员可凭收件凭据直接接办立案",
        }
    elif conclusion == "待证实":
        receipt["接办指引"] = {
            "方式": "需原班组核实",
            "说明": "现场类型未确认，需由持原材料的班组完成核实（现场复勘或复核照片和来源）后再接办",
        }
    else:
        receipt["接办指引"] = {
            "方式": "无需接办",
            "说明": "发现已确认无威胁，不予立案",
        }


def _new_receipt(patrol: dict[str, Any]) -> dict[str, Any]:
    finding_no = finding_no_for(patrol["id"])
    receipt = {
        "发现编号": finding_no,
        "patrol_id": patrol["id"],
        "巡护路线": _norm(patrol.get("巡护路线")),
        "巡护人员": _norm(patrol.get("巡护人员")),
        "巡护日期": _norm(patrol.get("巡护日期")),
        # 原收件现场描述：待辨认期间始终保留，补录不得覆盖
        "现场描述": str(patrol.get("发现情况") or ""),
        "当前结论": "",
        "核准威胁类型": "",
        "材料清单": [],
        "复勘核销": {"已核销": False, "核销批次": None},
        "处置回执": {"状态": "", "理由": ""},
        "接办指引": {},
        "评估编号": None,
        "复核轨迹": [],
    }
    _receipts[finding_no] = receipt
    patrol["发现编号"] = finding_no
    _trail(receipt, "收件", "巡护发现收件登记，原收件现场描述已保留供继续辨认")
    return receipt


def _filed_assessment(receipt: dict[str, Any]) -> dict[str, Any] | None:
    assessment_id = receipt.get("评估编号")
    if assessment_id is None:
        return None
    return store.find("threat_assessment", int(assessment_id))


def _create_assessment(receipt: dict[str, Any], patrol: dict[str, Any] | None) -> dict[str, Any]:
    """按回执核准的现场类型立案，评估对象与影响范围沿用原收件描述。"""
    rows = store.rows("threat_assessment")
    new_id = max((int(r.get("id", 0)) for r in rows), default=0) + 1
    scene = receipt["现场描述"]
    assessment = {
        "id": new_id,
        "发现编号": receipt["发现编号"],
        "评估对象": receipt["巡护路线"],
        "威胁类别": receipt["核准威胁类型"],
        "威胁程度": "中",
        "影响范围": scene,
        "缓解建议": f"基于巡护发现：{scene}，建议开展专项评估",
        "评估人": receipt["巡护人员"] or "系统",
        "评估日期": receipt["巡护日期"] or date.today().isoformat(),
        "备注说明": f"由巡护记录 #{receipt['patrol_id']} 触发，发现编号 {receipt['发现编号']}",
        "status": "待评估",
        "pending": True,
        "abnormal": bool(patrol.get("abnormal")) if patrol else False,
    }
    rows.append(assessment)
    return assessment


def intake_finding(patrol_id: int) -> dict[str, Any]:
    """巡护发现收件并裁决是否立案评估（创建评估的唯一入口）。

    裁决结果：
      - 无威胁：威胁类型（或发现情况）明确为无威胁用语，去空白后判定，不得建案；
      - 待证实：威胁类型空缺，保留原收件现场描述，待补录分类或现场复勘；
      - 可接办：威胁类型明确，核准现场类型并立案评估。
    已立案的发现重复触发只返回既有评估，不重复立案。
    """
    patrol = store.find("patrol_record", patrol_id)
    if not patrol:
        return {"error": f"巡护记录 {patrol_id} 不存在"}
    with _lock:
        receipt = _receipts.get(finding_no_for(patrol_id)) or _new_receipt(patrol)
        threat_type = _norm(patrol.get("威胁类型"))
        finding = _norm(patrol.get("发现情况"))

        existing = _filed_assessment(receipt)
        if existing is not None:
            receipt["处置回执"] = {
                "状态": "案件",
                "理由": f"发现已立案为评估#{existing['id']}，并发或重复触发不重复立案",
            }
            _trail(receipt, "重复触发", "发现已立案，返回既有评估")
            _refresh_guidance(receipt)
            return {
                "created": True,
                "deduplicated": True,
                "发现编号": receipt["发现编号"],
                "assessment_id": existing["id"],
                "assessment": existing,
                "receipt": receipt,
                "处置回执": receipt["处置回执"],
            }

        if _is_no_threat(threat_type) or (not threat_type and _is_no_threat(finding)):
            receipt["当前结论"] = "无威胁"
            receipt["核准威胁类型"] = ""
            basis = "威胁类型" if _is_no_threat(threat_type) else "发现情况"
            prefix = "已审阅且" if patrol.get("status") == "已审阅" else ""
            receipt["处置回执"] = {
                "状态": "无案",
                "理由": f"{prefix}{basis}明确为无威胁（{_norm(patrol.get(basis))}），按规定不得建案",
            }
            _trail(receipt, "裁决", receipt["处置回执"]["理由"])
            _refresh_guidance(receipt)
            return {
                "created": False,
                "发现编号": receipt["发现编号"],
                "receipt": receipt,
                "处置回执": receipt["处置回执"],
            }

        if not threat_type:
            receipt["当前结论"] = "待证实"
            receipt["核准威胁类型"] = ""
            receipt["处置回执"] = {
                "状态": "待复勘",
                "理由": "威胁类型空缺未确认，原收件现场描述已保留，需补录分类或现场复勘核准后再立案",
            }
            _trail(receipt, "裁决", "现场类型未确认，转入待证实并保留原收件")
            _refresh_guidance(receipt)
            return {
                "created": False,
                "发现编号": receipt["发现编号"],
                "receipt": receipt,
                "处置回执": receipt["处置回执"],
            }

        receipt["当前结论"] = "可接办"
        receipt["核准威胁类型"] = threat_type
        assessment = _create_assessment(receipt, patrol)
        receipt["评估编号"] = assessment["id"]
        receipt["处置回执"] = {
            "状态": "案件",
            "理由": f"威胁类型已核准为「{threat_type}」，立案评估#{assessment['id']}",
        }
        _trail(receipt, "立案", receipt["处置回执"]["理由"])
        _refresh_guidance(receipt)
        return {
            "created": True,
            "发现编号": receipt["发现编号"],
            "assessment_id": assessment["id"],
            "assessment": assessment,
            "receipt": receipt,
            "处置回执": receipt["处置回执"],
        }


def supplement_finding(
    finding_no: str,
    *,
    team: str = "",
    threat_type: str = "",
    photo: str = "",
    note: str = "",
    method: str = "复核照片和来源",
) -> dict[str, Any]:
    """班组补录发现的材料与分类。

    同一发现同一照片只登记一次：并发补交时迟到的一条被忽略，原复勘只核销
    一次；不同发现各自关联自己的材料。补录确认分类后结论转为可接办；已立
    案的发现补录只调整回执结论并留痕，既有评估保持原分类和原描述。
    """
    with _lock:
        receipt = get_receipt(finding_no)
        if receipt is None:
            return {"error": f"发现 {finding_no} 尚未收件，请先通过巡护记录收件"}
        photo = _norm(photo)
        threat_type = _norm(threat_type)
        team = _norm(team)
        method = _norm(method) or "复核照片和来源"

        if photo and any(m["照片"] == photo for m in receipt["材料清单"]):
            _trail(receipt, "重复补录", f"照片「{photo}」已收件，迟到的重复补录被忽略，复勘核销不重复")
            return {
                "registered": False,
                "deduplicated": True,
                "message": "同一照片已登记，迟到的重复补录被忽略，原复勘只核销一次",
                "receipt": receipt,
            }

        batch = len(receipt["材料清单"]) + 1
        receipt["材料清单"].append({
            "批次号": batch,
            "班组": team,
            "威胁类型": threat_type,
            "照片": photo,
            "方式": method,
            "说明": _norm(note),
            "登记时间": _now(),
        })
        _trail(receipt, "补录", f"批次{batch}：{team or '未署名班组'}以「{method}」补交材料")

        if method == "现场复勘" and not receipt["复勘核销"]["已核销"]:
            receipt["复勘核销"] = {"已核销": True, "核销批次": batch}
            _trail(receipt, "复勘核销", f"批次{batch}完成现场复勘，原复勘核销一次")

        adjusted = False
        if receipt["当前结论"] == "无威胁":
            _trail(receipt, "维持结论", "发现已确认为无威胁，补录仅留存材料，不建案")
        elif threat_type and not _is_no_threat(threat_type):
            if receipt["核准威胁类型"] != threat_type:
                adjusted = bool(receipt["核准威胁类型"])
                receipt["核准威胁类型"] = threat_type
                receipt["当前结论"] = "可接办"
                filed = _filed_assessment(receipt)
                if filed is not None:
                    receipt["处置回执"] = {
                        "状态": "案件",
                        "理由": (
                            f"已立案评估#{filed['id']}，补录调整核准类型为「{threat_type}」，"
                            "既有评估维持原分类和原描述，可沿记录复核"
                        ),
                    }
                    _trail(receipt, "补录调整", "结论经补录调整，既有评估保持原分类原描述")
                else:
                    receipt["处置回执"] = {
                        "状态": "待复勘",
                        "理由": f"现场类型已核准为「{threat_type}」，待值班员接办立案",
                    }
                    _trail(receipt, "核准", f"补录核准现场类型为「{threat_type}」，结论转为可接办")
        _refresh_guidance(receipt)
        return {
            "registered": True,
            "deduplicated": False,
            "adjusted": adjusted,
            "batch": batch,
            "receipt": receipt,
        }


def accept_finding(finding_no: str, *, officer: str = "") -> dict[str, Any]:
    """值班员凭收件回执接办发现。

    接办结果按当前结论给出：
      - 无案：已确认无威胁，不予立案；
      - 待核：类型未确认，可接现场复勘，也可以先复核照片和来源，
        需持原材料的班组完成核实；
      - 实案：类型已核准，核实后立案评估；重复接办返回既有评估。
    """
    with _lock:
        receipt = get_receipt(finding_no)
        if receipt is None:
            return {"error": f"发现 {finding_no} 尚未收件，无法接办"}
        officer = _norm(officer)
        conclusion = receipt["当前结论"]

        if conclusion == "无威胁":
            _trail(receipt, "接办", f"{officer or '值班员'}接办：确认无威胁，无案")
            return {
                "accepted": True,
                "接办结果": "无案",
                "message": "发现已审阅确认无威胁，不予立案",
                "receipt": receipt,
                "处置回执": receipt["处置回执"],
            }

        if conclusion == "待证实":
            _trail(receipt, "接办", f"{officer or '值班员'}接办：类型未确认，待核")
            return {
                "accepted": True,
                "接办结果": "待核",
                "message": "现场类型未确认：可接现场复勘，也可以先复核照片和来源；需持原材料的班组完成核实后再立案",
                "可选方式": ["现场复勘", "复核照片和来源"],
                "receipt": receipt,
                "处置回执": receipt["处置回执"],
            }

        assessment = _filed_assessment(receipt)
        created = False
        if assessment is None:
            patrol = store.find("patrol_record", int(receipt["patrol_id"]))
            assessment = _create_assessment(receipt, patrol)
            receipt["评估编号"] = assessment["id"]
            created = True
        receipt["处置回执"] = {
            "状态": "案件",
            "理由": (
                f"现场类型已核准为「{receipt['核准威胁类型']}」，"
                f"{officer or '值班员'}接办立案评估#{assessment['id']}"
            ),
        }
        _trail(receipt, "接办", receipt["处置回执"]["理由"])
        _refresh_guidance(receipt)
        return {
            "accepted": True,
            "接办结果": "实案",
            "created": created,
            "assessment_id": assessment["id"],
            "assessment": assessment,
            "message": f"核实后实案：已立案评估#{assessment['id']}",
            "receipt": receipt,
            "处置回执": receipt["处置回执"],
        }


def review_list() -> list[dict[str, Any]]:
    """巡护复核清单：全部发现复核回执，按发现编号排序。"""
    with _lock:
        items = []
        for finding_no in sorted(_receipts):
            receipt = _receipts[finding_no]
            items.append({
                "发现编号": receipt["发现编号"],
                "巡护路线": receipt["巡护路线"],
                "巡护人员": receipt["巡护人员"],
                "当前结论": receipt["当前结论"],
                "核准威胁类型": receipt["核准威胁类型"],
                "处置状态": receipt["处置回执"]["状态"],
                "材料批次数": len(receipt["材料清单"]),
                "复勘已核销": receipt["复勘核销"]["已核销"],
                "评估编号": receipt["评估编号"],
            })
        return items


def assessment_todo() -> list[dict[str, Any]]:
    """评估待办：待评估/评估中的评估报告，附发现编号与巡护复核清单对齐。"""
    rows = [
        row for row in store.rows("threat_assessment")
        if row.get("status") in ("待评估", "评估中")
    ]
    return [
        {
            "评估编号": row["id"],
            "发现编号": row.get("发现编号"),
            "评估对象": row.get("评估对象"),
            "威胁类别": row.get("威胁类别"),
            "status": row.get("status"),
        }
        for row in rows
    ]


def _reset_for_tests() -> None:
    """清空回执登记簿，仅供测试隔离使用。"""
    with _lock:
        _receipts.clear()
