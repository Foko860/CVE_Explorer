"""
Schemas communs
===============
Types et modèles réutilisables.
"""

from pydantic import BaseModel
from typing import Optional, List, Dict, Any


class CVSSMetrics(BaseModel):
    """Métriques CVSS v3."""
    score: Optional[float] = None
    severity: Optional[str] = None
    impact_score: Optional[float] = None
    exploitability_score: Optional[float] = None
    vector_string: Optional[str] = None


class EPSSData(BaseModel):
    """Données EPSS."""
    score: Optional[float] = None
    percentile: Optional[float] = None


class KEVStatus(BaseModel):
    """Statut KEV (Known Exploited Vulnerabilities)."""
    is_in_kev: bool = False
    date_added: Optional[str] = None
    due_date: Optional[str] = None
    known_ransomware_use: Optional[str] = None


class CWEInfo(BaseModel):
    """Information sur un CWE."""
    id: str
    description: Optional[str] = None


class APIResponse(BaseModel):
    """Réponse API standard."""
    success: bool
    message: Optional[str] = None

