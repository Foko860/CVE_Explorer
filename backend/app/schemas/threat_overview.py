"""
Schemas Threat Overview
=======================
Modèles pour l'aperçu des menaces.
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any


class ThreatOverviewInput(BaseModel):
    """
    Input pour l'endpoint /overview.
    """
    vendor: str = Field(..., description="Vendor ou produit à analyser")
    period: str = Field(
        default="3m",
        description="Période: 1m, 3m, 6m, 1y, 5y, all"
    )
    
    class Config:
        json_schema_extra = {
            "example": {
                "vendor": "Microsoft",
                "period": "6m"
            }
        }


class TopCVE(BaseModel):
    """CVE dans le top."""
    cve_id: str
    cvss_score: Optional[float] = None
    epss_score: Optional[float] = None
    severity: Optional[str] = None
    description: Optional[str] = None


class CWEDistribution(BaseModel):
    """Distribution d'un CWE."""
    cwe_id: str
    count: int


class ChartData(BaseModel):
    """Données formatées pour Chart.js."""
    cvss_bar: Optional[Dict[str, Any]] = None
    cwe_pie: Optional[Dict[str, Any]] = None
    severity_doughnut: Optional[Dict[str, Any]] = None
    epss_bar: Optional[Dict[str, Any]] = None


class ThreatOverviewResponse(BaseModel):
    """
    Réponse de l'endpoint /overview.
    Optimisée pour Chart.js.
    """
    success: bool
    vendor: str
    period: str
    total_cves: int = 0
    message: Optional[str] = None
    
    # Statistiques
    average_cvss: Optional[float] = None
    average_epss: Optional[float] = None
    exploited_count: int = 0
    exploited_percentage: float = 0.0
    most_common_cwe: Optional[str] = None
    
    # Distribution
    severity_distribution: Optional[Dict[str, int]] = None
    
    # Top 10
    top_10_cvss: List[TopCVE] = []
    top_10_epss: List[TopCVE] = []
    
    # CWE
    cwe_distribution: List[CWEDistribution] = []
    
    # Données Chart.js
    chart_data: Optional[ChartData] = None

