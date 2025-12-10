"""
Configuration centrale du backend CVE Explorer
===============================================
Contient toutes les constantes, URLs d'API et paramètres ML.
"""

import os
from pathlib import Path

# =============================================================================
# CHEMINS
# =============================================================================

BASE_DIR = Path(__file__).resolve().parent.parent
APP_DIR = BASE_DIR / "app"
MODELS_DIR = APP_DIR / "models"
DATA_DIR = APP_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"

# Créer les dossiers s'ils n'existent pas
for directory in [MODELS_DIR, RAW_DATA_DIR, PROCESSED_DATA_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# =============================================================================
# APIs EXTERNES
# =============================================================================

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")

KEV_API_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

EPSS_API_BASE = "https://api.first.org/data/v1/epss"

# =============================================================================
# PARAMÈTRES ML
# =============================================================================

class MLConfig:
    """Configuration des modèles Machine Learning."""
    
    # Dossier des modèles
    MODELS_DIR = APP_DIR / "models"
    
    # KMeans Clustering
    KMEANS_N_CLUSTERS = 8
    KMEANS_MODEL_PATH = MODELS_DIR / "kmeans_model.pkl"
    
    # Isolation Forest (Anomaly Detection)
    ISOLATION_CONTAMINATION = 0.1
    ISOLATION_N_ESTIMATORS = 100
    ANOMALY_MODEL_PATH = MODELS_DIR / "anomaly_model.pkl"
    
    # TF-IDF Vectorizer
    TFIDF_MAX_FEATURES = 500
    TFIDF_MODEL_PATH = MODELS_DIR / "tfidf_vectorizer.pkl"
    
    # Scaler
    SCALER_MODEL_PATH = MODELS_DIR / "scaler.pkl"

# =============================================================================
# PARAMÈTRES SCORING
# =============================================================================

class ScoringConfig:
    """Poids pour le calcul du ThreatScore."""
    
    WEIGHT_CVSS = 0.4
    WEIGHT_EPSS = 0.3
    WEIGHT_EXPLOIT = 0.2
    WEIGHT_ANOMALY = 0.1
    
    # Seuils de risque
    THRESHOLD_CRITICAL = 0.85
    THRESHOLD_HIGH = 0.65
    THRESHOLD_MEDIUM = 0.40
    THRESHOLD_LOW = 0.20

# =============================================================================
# PARAMÈTRES API
# =============================================================================

class APIConfig:
    """Configuration de l'API FastAPI."""
    
    TITLE = "CVE Explorer API"
    DESCRIPTION = "API d'analyse de vulnérabilités avec ML"
    VERSION = "2.0.0"
    
    # CORS
    CORS_ORIGINS = ["*"]
    
    # Rate limiting
    MAX_CVES_PER_REQUEST = 50
    REQUEST_TIMEOUT = 60

# =============================================================================
# MAPPING CVSS VECTOR
# =============================================================================

CVSS_VECTOR_MAPPING = {
    # Attack Vector
    "AV:N": 1.0,  # Network
    "AV:A": 0.75, # Adjacent
    "AV:L": 0.5,  # Local
    "AV:P": 0.25, # Physical
    
    # Attack Complexity
    "AC:L": 1.0,  # Low
    "AC:H": 0.5,  # High
    
    # Privileges Required
    "PR:N": 1.0,  # None
    "PR:L": 0.65, # Low
    "PR:H": 0.3,  # High
    
    # User Interaction
    "UI:N": 1.0,  # None
    "UI:R": 0.5,  # Required
    
    # Scope
    "S:U": 0.5,   # Unchanged
    "S:C": 1.0,   # Changed
    
    # Confidentiality Impact
    "C:N": 0.0,   # None
    "C:L": 0.5,   # Low
    "C:H": 1.0,   # High
    
    # Integrity Impact
    "I:N": 0.0,
    "I:L": 0.5,
    "I:H": 1.0,
    
    # Availability Impact
    "A:N": 0.0,
    "A:L": 0.5,
    "A:H": 1.0,
}

# =============================================================================
# CWE CATEGORIES
# =============================================================================

CWE_CATEGORIES = {
    "injection": ["CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-79"],
    "authentication": ["CWE-287", "CWE-306", "CWE-798", "CWE-259"],
    "authorization": ["CWE-863", "CWE-862", "CWE-269"],
    "memory": ["CWE-119", "CWE-125", "CWE-787", "CWE-416", "CWE-190"],
    "crypto": ["CWE-327", "CWE-328", "CWE-330", "CWE-326"],
    "file": ["CWE-22", "CWE-434", "CWE-59"],
    "network": ["CWE-918", "CWE-352", "CWE-611"],
}

