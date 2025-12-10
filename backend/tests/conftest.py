"""
Configuration pytest pour CVE Explorer
=======================================
"""

import pytest
import sys
from pathlib import Path

# Ajouter le dossier app au path pour les imports
backend_dir = Path(__file__).parent.parent
sys.path.insert(0, str(backend_dir))


@pytest.fixture(scope="session")
def app():
    """Fixture pour l'application FastAPI."""
    from app.main import app
    return app


@pytest.fixture
def mock_nvd_response():
    """Réponse NVD type pour les tests."""
    return {
        "id": "CVE-2021-44228",
        "descriptions": [
            {"lang": "en", "value": "Apache Log4j2 RCE vulnerability"}
        ],
        "published": "2021-12-10T00:00:00",
        "lastModified": "2021-12-14T00:00:00",
        "metrics": {
            "cvssMetricV31": [{
                "cvssData": {
                    "baseScore": 10.0,
                    "baseSeverity": "CRITICAL",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "attackVector": "NETWORK",
                    "attackComplexity": "LOW"
                },
                "impactScore": 6.0,
                "exploitabilityScore": 3.9
            }]
        },
        "weaknesses": [{
            "description": [{"lang": "en", "value": "CWE-502"}]
        }],
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}
        ]
    }


@pytest.fixture
def mock_epss_response():
    """Réponse EPSS type."""
    return {
        "score": 0.975,
        "percentile": 0.999
    }


@pytest.fixture
def mock_kev_response():
    """Réponse KEV type."""
    return {
        "is_in_kev": True,
        "date_added": "2021-12-10"
    }

