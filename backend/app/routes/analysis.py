"""
Routes CVE Analysis (ML) - Version 2.0
=======================================

Utilise le pipeline ML unifié pour:
- Clustering sémantique
- Détection d'anomalies
- Scoring de menaces personnalisé
- Extraction de mots-clés NLP
"""

from fastapi import APIRouter, HTTPException
from typing import List

from app.schemas.cve_input import CVEListInput
from app.schemas.cve_output import CVEAnalysisResponse, CVEAnalysisResult
from app.services.fetcher import CVEFetcher
from app.services.parser import CVEParser
from app.ml.pipeline import get_ml_pipeline

router = APIRouter()


@router.post("/analysis", response_model=CVEAnalysisResponse)
async def analyze_cves(input_data: CVEListInput):
    """
    Analyse des CVE avec Machine Learning.
    
    Pipeline unifié:
    1. Récupération des données (NVD, EPSS, KEV)
    2. Extraction de features (numériques + texte)
    3. Clustering KMeans (8 clusters sémantiques)
    4. Détection d'anomalies (Isolation Forest)
    5. Calcul du ThreatScore personnalisé
    6. Extraction de mots-clés NLP
    
    Returns:
        CVEAnalysisResponse avec résultats ML pour chaque CVE
    """
    cve_ids = input_data.cve_ids
    results = []
    errors = []
    
    # Initialiser les services
    fetcher = CVEFetcher()
    parser = CVEParser()
    ml_pipeline = get_ml_pipeline()
    
    # Pré-charger le cache KEV
    await fetcher.load_kev_catalog()
    
    for cve_id in cve_ids:
        try:
            # 1. Récupérer les données
            nvd_data = await fetcher.fetch_nvd(cve_id)
            
            if not nvd_data:
                errors.append({"cve_id": cve_id, "error": "CVE non trouvé dans NVD"})
                continue
            
            epss_data = await fetcher.fetch_epss(cve_id)
            kev_status = await fetcher.check_kev(cve_id)
            
            # 2. Parser les données
            parsed = parser.parse_nvd_response(nvd_data)
            parsed["epss"] = epss_data
            parsed["kev"] = kev_status
            
            # 3. Analyse ML
            ml_result = ml_pipeline.analyze(parsed)
            
            # 4. Construire le résultat
            cvss_v3 = parsed.get("cvss_v3", {}) or {}
            
            results.append(CVEAnalysisResult(
                cve_id=cve_id,
                description=parsed.get("description"),
                cvss_score=cvss_v3.get("score"),
                impact_score=cvss_v3.get("impact_score"),
                exploitability_score=cvss_v3.get("exploitability_score"),
                epss_score=epss_data.get("score") if epss_data else None,
                epss_percentile=epss_data.get("percentile") if epss_data else None,
                is_exploited=kev_status.get("is_in_kev", False),
                cluster=ml_result.cluster,
                cluster_name=ml_result.cluster_name,
                anomaly_score=ml_result.anomaly_score,
                is_anomaly=ml_result.is_anomaly,
                threat_score=ml_result.threat_score,
                risk_level=ml_result.risk_level,
                keywords=ml_result.keywords,
                cwes=[cwe.get("id") for cwe in parsed.get("cwes", [])],
                justification=ml_result.justification
            ))
            
        except Exception as e:
            print(f"[Analysis] Erreur {cve_id}: {e}")
            errors.append({"cve_id": cve_id, "error": str(e)})
    
    return CVEAnalysisResponse(
        success=True,
        total_analyzed=len(results),
        results=results,
        errors=errors if errors else None
    )
