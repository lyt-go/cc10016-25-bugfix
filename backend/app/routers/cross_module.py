"""跨模块数据流API：暴露位置→迁徙、观测→分析、巡护→威胁等跨模块数据链路。"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.cross_module import (
    analyze_behavior_for_data_analysis,
    build_annual_summary,
    build_migration_from_locations,
    check_device_signal_for_locations,
    link_genetic_to_research,
    link_rescue_to_species,
    trigger_threat_from_patrol,
    update_species_population_from_census,
)
from app.finding_review import (
    accept_finding,
    assessment_todo,
    get_receipt,
    receipt_for_patrol,
    review_list,
    supplement_finding,
)
from app.schemas import AcceptPayload, SupplementPayload

router = APIRouter(prefix="/api/cross", tags=["跨模块数据流"])


@router.get("/migration/from-locations")
def get_migration_from_locations(track_individual: str):
    """将位置记录聚合为迁徙路线。"""
    result = build_migration_from_locations(track_individual)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.get("/analysis/from-behavior")
def get_analysis_from_behavior(species_name: str):
    """从行为观测数据生成行为模式分析。"""
    result = analyze_behavior_for_data_analysis(species_name)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.post("/threat/from-patrol/{patrol_id}")
def create_threat_from_patrol(patrol_id: int):
    """巡护发现进入评估入口：按发现复核回执裁决立案/无案/待复勘。"""
    result = trigger_threat_from_patrol(patrol_id)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.get("/threat/todo")
def get_threat_todo():
    """评估待办：待评估/评估中的评估报告，发现编号与巡护复核清单对齐。"""
    return {"items": assessment_todo()}


@router.get("/finding/review-list")
def get_finding_review_list():
    """巡护复核清单：全部发现复核回执，按发现编号排序。"""
    return {"items": review_list()}


@router.get("/finding/by-patrol/{patrol_id}")
def get_finding_receipt_by_patrol(patrol_id: int):
    """巡护详情查询同一份发现复核回执（无威胁/待证实/可接办）。"""
    receipt = receipt_for_patrol(patrol_id)
    if receipt is None:
        raise HTTPException(status_code=404, detail=f"巡护记录 {patrol_id} 的发现尚未收件")
    return receipt


@router.get("/finding/{finding_no}/receipt")
def get_finding_receipt(finding_no: str):
    """按发现编号查询发现复核回执。"""
    receipt = get_receipt(finding_no)
    if receipt is None:
        raise HTTPException(status_code=404, detail=f"发现 {finding_no} 尚未收件")
    return receipt


@router.post("/finding/{finding_no}/supplement")
def supplement_finding_materials(finding_no: str, payload: SupplementPayload):
    """班组补录发现的照片与分类；同一照片只登记一次，原复勘只核销一次。"""
    result = supplement_finding(
        finding_no,
        team=payload.team,
        threat_type=payload.threat_type,
        photo=payload.photo,
        note=payload.note,
        method=payload.method,
    )
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.post("/finding/{finding_no}/accept")
def accept_finding_receipt(finding_no: str, payload: AcceptPayload):
    """值班员凭收件回执接办，按结论返回无案/待核/实案结果。"""
    result = accept_finding(finding_no, officer=payload.officer)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.post("/species/from-census/{census_id}")
def update_species_from_census(census_id: int):
    """将普查数据同步更新到物种登记。"""
    result = update_species_population_from_census(census_id)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.post("/species/from-rescue/{rescue_id}")
def link_species_from_rescue(rescue_id: int):
    """将救护记录关联到物种档案。"""
    result = link_rescue_to_species(rescue_id)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.get("/locations/from-device")
def check_locations_by_device(device_code: str):
    """根据设备信号状态标注异常位置数据。"""
    result = check_device_signal_for_locations(device_code)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.post("/research/from-genetic/{sample_id}")
def create_research_from_genetic(sample_id: int):
    """将遗传样本送检结果创建为研究成果。"""
    result = link_genetic_to_research(sample_id)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result


@router.get("/annual-summary")
def get_annual_summary(year: int):
    """汇总全年多源数据生成年度总结。"""
    result = build_annual_summary(year)
    return result


@router.get("/overview/data-quality")
def get_data_quality_overview():
    """全系统数据质量概览：各模块异常率、完整性评估等。"""
    from app.services import service_for

    modules = [
        "species_register", "tracking_device", "location_record", "behavior_observe",
        "habitat_survey", "population_census", "migration_track", "rescue_record",
        "genetic_sample", "patrol_record", "photo_archive", "research_output",
        "threat_assessment", "equipment_mgmt", "public_education",
        "cooperation_project", "data_analysis", "annual_summary",
    ]
    quality = {}
    for mod in modules:
        svc = service_for(mod)
        if svc:
            snap = svc.domain_snapshot()
            total = snap["count"]
            abnormal = snap["abnormal"]
            quality[mod] = {
                "entity": snap["entity"],
                "total": total,
                "abnormal": abnormal,
                "quality": "正常" if total == 0 or abnormal / total < 0.3 else "需关注",
                "by_status": snap["by_status"],
            }

    total_all = sum(v["total"] for v in quality.values())
    total_abnormal = sum(v["abnormal"] for v in quality.values())

    return {
        "overall_quality": "正常" if total_all == 0 or total_abnormal / total_all < 0.2 else "需关注",
        "total_records": total_all,
        "total_abnormal": total_abnormal,
        "modules": quality,
    }