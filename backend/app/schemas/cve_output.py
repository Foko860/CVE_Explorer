"""
Schemas de sortie CVE
=====================
Modèles Pydantic pour les réponses de l'API.
"""

from pydantic import BaseModel
from typing import Optional, List, Dict, Any

from .common import CVSSMetrics, EPSSData, KEVStatus, CWEInfo


class CVEDetail(BaseModel):
    """
    Détails complets d'un CVE.
    """
    cve_id: str
    description: Optional[str] = None
    published: Optional[str] = None
    last_modified: Optional[str] = None
    cvss_v3: Optional[CVSSMetrics] = None
    cwes: List[CWEInfo] = []
    epss: Optional[EPSSData] = None
    kev: Optional[KEVStatus] = None
    references: List[str] = []
    affected_products: List[str] = []


class CVEDetailsResponse(BaseModel):
    """
    Réponse de l'endpoint /cve/details.
    """
    success: bool
    total_requested: int
    total_found: int
    total_errors: int = 0
    results: List[CVEDetail] = []
    errors: Optional[List[Dict[str, str]]] = None


class CVEAnalysisResult(BaseModel):
    """
    Résultat d'analyse ML pour un CVE.
    """
    cve_id: str
    description: Optional[str] = None
    
    # Scores de base
    cvss_score: Optional[float] = None
    impact_score: Optional[float] = None
    exploitability_score: Optional[float] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    is_exploited: bool = False
    
    # Résultats ML
    cluster: Optional[int] = None
    cluster_name: Optional[str] = None
    anomaly_score: Optional[float] = None
    is_anomaly: bool = False
    threat_score: float
    risk_level: str
    
    # NLP
    keywords: List[str] = []
    cwes: List[str] = []
    
    # Justification
    justification: str


class CVEAnalysisResponse(BaseModel):
    """
    Réponse de l'endpoint /cve/analysis.
    """
    success: bool
    total_analyzed: int
    results: List[CVEAnalysisResult] = []
    errors: Optional[List[Dict[str, str]]] = None

