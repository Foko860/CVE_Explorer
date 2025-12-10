"""
Schemas d'entrée CVE
====================
Modèles Pydantic pour les requêtes d'entrée.
"""

from pydantic import BaseModel, Field, validator
from typing import List
import re


class CVEListInput(BaseModel):
    """
    Input pour les endpoints CVE.
    
    Attributes:
        cve_ids: Liste des identifiants CVE à analyser
    """
    cve_ids: List[str] = Field(
        ...,
        min_items=1,
        max_items=50,
        description="Liste des CVE IDs (ex: ['CVE-2021-44228'])"
    )
    
    @validator('cve_ids', each_item=True)
    def validate_cve_format(cls, v):
        """Valide le format CVE-YYYY-NNNNN."""
        pattern = r'^CVE-\d{4}-\d{4,}$'
        if not re.match(pattern, v.upper()):
            raise ValueError(f"Format CVE invalide: {v}")
        return v.upper()
    
    class Config:
        json_schema_extra = {
            "example": {
                "cve_ids": ["CVE-2021-44228", "CVE-2020-0601"]
            }
        }

