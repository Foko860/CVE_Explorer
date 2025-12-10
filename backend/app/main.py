"""
CVE Explorer Backend - FastAPI
==============================
Point d'entrée principal de l'API.

Ce backend fournit:
- Récupération de détails CVE (NVD, EPSS, KEV)
- Analyse ML (clustering, anomaly detection)
- Scoring de menaces personnalisé
- Aperçu des menaces par vendor

Author: Équipe Neo237
Version: 2.0.0
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import uvicorn

from app.config import APIConfig
from app.routes import cve, analysis, threat_overview, health
from app.ml.pipeline import get_ml_pipeline
from app.services.fetcher import CVEFetcher


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Événements de démarrage et arrêt de l'application.
    """
    # === STARTUP ===
    print("\n🚀 Initialisation des services...")
    
    # Initialiser le pipeline ML
    print("   📊 Chargement du pipeline ML...")
    ml = get_ml_pipeline()
    print(f"   ✅ Pipeline ML prêt (fitted={ml.is_fitted})")
    
    # Pré-charger le cache KEV
    print("   🔐 Chargement du catalogue KEV...")
    fetcher = CVEFetcher()
    await fetcher.load_kev_catalog()
    print(f"   ✅ Cache KEV chargé ({len(fetcher.get_kev_set())} CVE)")
    
    print("✅ Tous les services sont prêts!\n")
    
    yield  # L'application tourne
    
    # === SHUTDOWN ===
    print("\n👋 Arrêt de l'application...")

# =============================================================================
# CRÉATION DE L'APPLICATION
# =============================================================================

app = FastAPI(
    title=APIConfig.TITLE,
    description=APIConfig.DESCRIPTION,
    version=APIConfig.VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# =============================================================================
# MIDDLEWARE CORS
# =============================================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=APIConfig.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# =============================================================================
# INCLUSION DES ROUTES
# =============================================================================

app.include_router(health.router, tags=["Health"])
app.include_router(cve.router, prefix="/cve", tags=["CVE"])
app.include_router(analysis.router, prefix="/cve", tags=["Analysis"])
app.include_router(threat_overview.router, tags=["Threat Overview"])

# =============================================================================
# ROUTE RACINE
# =============================================================================

@app.get("/", tags=["Root"])
async def root():
    """
    Route racine - Documentation de l'API.
    """
    return {
        "name": APIConfig.TITLE,
        "version": APIConfig.VERSION,
        "description": APIConfig.DESCRIPTION,
        "endpoints": {
            "GET /health": "Vérifier le statut de l'API",
            "POST /cve/details": "Récupérer les détails de CVE",
            "POST /cve/analysis": "Analyser des CVE avec ML",
            "POST /overview": "Aperçu des menaces par vendor"
        },
        "docs": "/docs",
        "redoc": "/redoc"
    }

# =============================================================================
# POINT D'ENTRÉE
# =============================================================================

if __name__ == "__main__":
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║                                                               ║
    ║   🔍 CVE Explorer API v2.0 (FastAPI + ML)                     ║
    ║   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━                   ║
    ║   Analyse de vulnérabilités avec Machine Learning             ║
    ║                                                               ║
    ║   API: http://localhost:8000                                  ║
    ║   Docs: http://localhost:8000/docs                            ║
    ║                                                               ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )

