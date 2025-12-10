"""
Route Health Check
==================
Endpoint pour vérifier le statut de l'API et des services.
"""

from fastapi import APIRouter
from datetime import datetime
import os

from app.config import MLConfig

router = APIRouter()


@router.get("/health")
async def health_check():
    """
    Vérifie le statut de l'API et des composants.
    
    Returns:
        dict: Statut de l'API et des modèles ML
    """
    # Vérifier les modèles ML
    kmeans_ready = os.path.exists(MLConfig.KMEANS_MODEL_PATH)
    anomaly_ready = os.path.exists(MLConfig.ANOMALY_MODEL_PATH)
    tfidf_ready = os.path.exists(MLConfig.TFIDF_MODEL_PATH)
    
    return {
        "status": "ok",
        "timestamp": datetime.utcnow().isoformat(),
        "version": "2.0.0",
        "components": {
            "api": "healthy",
            "ml_models": {
                "kmeans": "ready" if kmeans_ready else "not_trained",
                "anomaly_detection": "ready" if anomaly_ready else "not_trained",
                "tfidf_vectorizer": "ready" if tfidf_ready else "not_trained"
            }
        }
    }

