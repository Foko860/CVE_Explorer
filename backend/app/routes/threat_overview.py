"""
Routes Threat Overview - Version 2.0
=====================================
Endpoint pour générer un aperçu des menaces par vendor/produit.

Optimisations:
- Filtrage par période (vraie requête NVD avec dates)
- Batch EPSS (une seule requête pour tous les CVE)
- Cache KEV (chargé une fois)
- Statistiques complètes
"""

from fastapi import APIRouter, HTTPException
from typing import Optional, List, Dict
from collections import Counter
import asyncio

from app.schemas.threat_overview import (
    ThreatOverviewInput, 
    ThreatOverviewResponse,
    TopCVE,
    CWEDistribution,
    ChartData
)
from app.services.fetcher import CVEFetcher
from app.services.parser import parse_cvss

router = APIRouter()


@router.post("/overview", response_model=ThreatOverviewResponse)
async def get_threat_overview(input_data: ThreatOverviewInput):
    """
    Génère un aperçu complet des menaces pour un vendor/produit.
    
    Retourne:
    - Statistiques: total CVE, CVSS moyen, EPSS moyen, exploités
    - Top 10 par CVSS et EPSS
    - Distribution des CWE
    - Données formatées pour Chart.js
    """
    vendor = input_data.vendor
    period = input_data.period
    
    if not vendor:
        raise HTTPException(status_code=400, detail="Le vendor est requis")
    
    # Créer le fetcher
    fetcher = CVEFetcher()
    
    # 1. Charger le catalogue KEV en cache (une seule fois)
    await fetcher.load_kev_catalog()
    kev_set = fetcher.get_kev_set()
    
    # 2. Rechercher les CVE avec filtrage par période
    print(f"[OVERVIEW] Recherche '{vendor}' période={period}")
    cves = await fetcher.search_cves_by_keyword(vendor, period=period, limit=100)
    
    if not cves:
        return ThreatOverviewResponse(
            success=True,
            vendor=vendor,
            period=period,
            total_cves=0,
            message=f"Aucun CVE trouvé pour '{vendor}' sur la période {period}"
        )
    
    print(f"[OVERVIEW] {len(cves)} CVE trouvés")
    
    # 3. Récupérer les scores EPSS en batch
    cve_ids = [c["cve_id"] for c in cves if c.get("cve_id")]
    epss_data = await fetcher.fetch_epss_batch(cve_ids)
    
    # 4. Calculer les statistiques
    stats = calculate_statistics(cves, epss_data, kev_set)
    
    # 5. Construire la réponse avec objets Pydantic
    top_cvss_list = [TopCVE(**item) for item in stats["top_10_cvss"]]
    top_epss_list = [TopCVE(**item) for item in stats["top_10_epss"]]
    cwe_dist_list = [CWEDistribution(**item) for item in stats["cwe_distribution"]]
    chart = ChartData(**stats["chart_data"]) if stats.get("chart_data") else None
    
    return ThreatOverviewResponse(
        success=True,
        vendor=vendor,
        period=period,
        total_cves=stats["total_cves"],
        average_cvss=stats["average_cvss"],
        average_epss=stats["average_epss"],
        exploited_count=stats["exploited_count"],
        exploited_percentage=stats["exploited_percentage"],
        most_common_cwe=stats["most_common_cwe"],
        severity_distribution=stats["severity_distribution"],
        top_10_cvss=top_cvss_list,
        top_10_epss=top_epss_list,
        cwe_distribution=cwe_dist_list,
        chart_data=chart
    )


def calculate_statistics(
    cves: List[Dict], 
    epss_data: Dict[str, Dict],
    kev_set: set
) -> Dict:
    """
    Calcule toutes les statistiques à partir des données CVE.
    
    Args:
        cves: Liste des CVE depuis NVD
        epss_data: Dict des scores EPSS {cve_id: {score, percentile}}
        kev_set: Set des CVE dans le KEV
        
    Returns:
        Dict avec toutes les statistiques
    """
    # Initialisation
    cvss_scores = []
    epss_scores = []
    all_cwes = []
    exploited_count = 0
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0}
    
    top_cvss = []
    top_epss = []
    
    for cve in cves:
        cve_id = cve.get("cve_id", "")
        
        # CVSS
        cvss = cve.get("cvss_v3", {})
        score = cvss.get("score")
        
        if score is not None:
            cvss_scores.append(score)
            
            # Utiliser parse_cvss pour garantir une sévérité valide
            _, calculated_severity = parse_cvss(score)
            api_severity = cvss.get("severity", "")
            
            # Si l'API a une sévérité valide, l'utiliser; sinon utiliser la calculée
            if api_severity and api_severity.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"):
                final_severity = api_severity.upper()
            else:
                final_severity = calculated_severity
            
            top_cvss.append({
                "cve_id": cve_id,
                "cvss_score": score,
                "severity": final_severity,
                "description": (cve.get("description", "") or "")[:150]
            })
            
            # Sévérité
            if final_severity in severity_counts:
                severity_counts[final_severity] += 1
        
        # CWE
        for cwe in cve.get("cwes", []):
            cwe_id = cwe.get("id")
            if cwe_id and cwe_id not in ["Unknown", "NVD-CWE-Other", "NVD-CWE-noinfo"]:
                all_cwes.append(cwe_id)
        
        # EPSS
        if cve_id in epss_data:
            epss = epss_data[cve_id]
            epss_score = epss.get("score", 0)
            if epss_score > 0:
                epss_scores.append(epss_score)
                top_epss.append({
                    "cve_id": cve_id,
                    "epss_score": epss_score
                })
        
        # KEV
        if cve_id.upper() in kev_set:
            exploited_count += 1
    
    # Trier et limiter les tops
    top_cvss.sort(key=lambda x: x.get("cvss_score", 0), reverse=True)
    top_cvss = top_cvss[:10]
    
    top_epss.sort(key=lambda x: x.get("epss_score", 0), reverse=True)
    top_epss = top_epss[:10]
    
    # CWE distribution
    cwe_counter = Counter(all_cwes)
    cwe_distribution = [
        {"cwe_id": cwe, "count": count}
        for cwe, count in cwe_counter.most_common(10)
    ]
    
    # Moyennes
    total_cves = len(cves)
    avg_cvss = round(sum(cvss_scores) / len(cvss_scores), 2) if cvss_scores else None
    avg_epss = round(sum(epss_scores) / len(epss_scores), 4) if epss_scores else None
    
    # % exploités
    exploited_pct = round((exploited_count / total_cves) * 100, 2) if total_cves > 0 else 0
    
    # CWE le plus fréquent
    most_common_cwe = cwe_counter.most_common(1)[0][0] if cwe_counter else None
    
    # Données pour Chart.js
    chart_data = build_chart_data(top_cvss, cwe_distribution, severity_counts)
    
    return {
        "total_cves": total_cves,
        "average_cvss": avg_cvss,
        "average_epss": avg_epss,
        "exploited_count": exploited_count,
        "exploited_percentage": exploited_pct,
        "most_common_cwe": most_common_cwe,
        "severity_distribution": severity_counts,
        "top_10_cvss": top_cvss,
        "top_10_epss": top_epss,
        "cwe_distribution": cwe_distribution,
        "chart_data": chart_data
    }


def build_chart_data(
    top_cvss: List[Dict],
    cwe_distribution: List[Dict],
    severity_counts: Dict[str, int]
) -> Dict:
    """Construit les données formatées pour Chart.js."""
    
    return {
        "cvss_bar": {
            "labels": [c["cve_id"] for c in top_cvss],
            "data": [c["cvss_score"] for c in top_cvss],
            "colors": [get_cvss_color(c["cvss_score"]) for c in top_cvss]
        },
        "cwe_pie": {
            "labels": [c["cwe_id"] for c in cwe_distribution],
            "data": [c["count"] for c in cwe_distribution]
        },
        "severity_doughnut": {
            "labels": list(severity_counts.keys()),
            "data": list(severity_counts.values()),
            "colors": ["#dc2626", "#f97316", "#eab308", "#22c55e", "#6b7280"]
        }
    }


def get_cvss_color(score: float) -> str:
    """Retourne la couleur selon le score CVSS."""
    if score is None:
        return "rgba(107, 114, 128, 0.8)"
    if score >= 9.0:
        return "rgba(220, 38, 38, 0.9)"
    elif score >= 7.0:
        return "rgba(249, 115, 22, 0.9)"
    elif score >= 4.0:
        return "rgba(234, 179, 8, 0.9)"
    else:
        return "rgba(34, 197, 94, 0.9)"
