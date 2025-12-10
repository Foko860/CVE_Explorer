"""
Routes CVE Details
==================
Endpoints pour récupérer les détails de CVE depuis NVD, EPSS et KEV.
"""

from fastapi import APIRouter, HTTPException
from typing import List
import asyncio

from app.schemas.cve_input import CVEListInput
from app.schemas.cve_output import CVEDetailsResponse, CVEDetail
from app.services.fetcher import CVEFetcher
from app.services.parser import CVEParser
from app.config import APIConfig

router = APIRouter()
fetcher = CVEFetcher()
parser = CVEParser()


@router.post("/details", response_model=CVEDetailsResponse)
async def get_cve_details(input_data: CVEListInput):
    """
    Récupère les détails complets de plusieurs CVE.
    
    Args:
        input_data: Liste de CVE IDs à analyser
        
    Returns:
        CVEDetailsResponse: Détails de chaque CVE incluant:
            - Informations NVD (description, CVSS, CWE)
            - Score EPSS
            - Statut KEV (exploité activement)
            - Produits impactés
    """
    cve_ids = input_data.cve_ids
    
    # Validation
    if len(cve_ids) > APIConfig.MAX_CVES_PER_REQUEST:
        raise HTTPException(
            status_code=400,
            detail=f"Maximum {APIConfig.MAX_CVES_PER_REQUEST} CVE par requête"
        )
    
    results = []
    errors = []
    
    for cve_id in cve_ids:
        try:
            # Récupérer les données de toutes les sources
            nvd_data = await fetcher.fetch_nvd(cve_id)
            epss_data = await fetcher.fetch_epss(cve_id)
            kev_status = await fetcher.check_kev(cve_id)
            
            if nvd_data:
                # Parser les données
                parsed = parser.parse_nvd_response(nvd_data)
                parsed["epss"] = epss_data
                parsed["kev"] = kev_status
                
                results.append(CVEDetail(**parsed))
            else:
                errors.append({
                    "cve_id": cve_id,
                    "error": "CVE non trouvé dans NVD"
                })
                
        except Exception as e:
            errors.append({
                "cve_id": cve_id,
                "error": str(e)
            })
    
    return CVEDetailsResponse(
        success=True,
        total_requested=len(cve_ids),
        total_found=len(results),
        total_errors=len(errors),
        results=results,
        errors=errors if errors else None
    )

