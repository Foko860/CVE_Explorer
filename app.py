"""
CVE Explorer - Backend Flask
============================
API REST pour explorer les vulnérabilités CVE.

Endpoints:
- POST /cve : Récupérer les détails de plusieurs CVE
- GET /overview : Résumé des menaces par vendor/product

Auteur: Équipe Neo237
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
from typing import List
import time

# Import du module de traitement
from cve_processing import (
    get_full_cve_info,
    generate_threat_overview,
    validate_cve_id
)

# =============================================================================
# INITIALISATION FLASK
# =============================================================================

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})  # Activer CORS pour le frontend

# =============================================================================
# ENDPOINT: POST /cve
# =============================================================================

@app.route("/cve", methods=["POST"])
def get_cve_details():
    """
    Récupère les détails de plusieurs CVE.
    
    Body JSON:
        {
            "cves": ["CVE-2021-44228", "CVE-2020-0601", ...]
        }
    
    Returns:
        JSON avec les détails de chaque CVE:
        - CVSS v3 score, impact, exploitability
        - CWE(s) associés
        - Score EPSS
        - Statut KEV (exploité ou non)
    """
    # Valider la requête
    data = request.get_json()
    
    if not data:
        return jsonify({
            "success": False,
            "error": "Corps JSON requis",
            "message": "Envoyez un JSON avec une liste de CVE IDs"
        }), 400
    
    cve_list = data.get("cves", [])
    
    if not cve_list:
        return jsonify({
            "success": False,
            "error": "Liste de CVE vide",
            "message": "Le champ 'cves' doit contenir au moins un CVE ID"
        }), 400
    
    if not isinstance(cve_list, list):
        return jsonify({
            "success": False,
            "error": "Format invalide",
            "message": "Le champ 'cves' doit être une liste"
        }), 400
    
    # Limiter le nombre de CVE par requête
    MAX_CVES = 20
    if len(cve_list) > MAX_CVES:
        return jsonify({
            "success": False,
            "error": "Trop de CVE",
            "message": f"Maximum {MAX_CVES} CVE par requête"
        }), 400
    
    # Traiter chaque CVE
    results = []
    errors = []
    
    for cve_id in cve_list:
        # Valider le format
        if not validate_cve_id(cve_id):
            errors.append({
                "cve_id": cve_id,
                "error": f"Format CVE invalide: {cve_id}"
            })
            continue
        
        # Récupérer les informations
        try:
            cve_info = get_full_cve_info(cve_id)
            
            if cve_info.get("valid"):
                results.append({
                    "cve_id": cve_info["cve_id"],
                    "description": cve_info["description"],
                    "published": cve_info["published"],
                    "cvss_v3": {
                        "score": cve_info["cvss_v3"]["score"],
                        "severity": cve_info["cvss_v3"]["severity"],
                        "impact_score": cve_info["cvss_v3"]["impact_score"],
                        "exploitability_score": cve_info["cvss_v3"]["exploitability_score"],
                        "vector_string": cve_info["cvss_v3"]["vector_string"]
                    },
                    "cwes": cve_info["cwes"],
                    "epss": cve_info["epss"],
                    "kev": cve_info["kev"],
                    "references": cve_info["references"]
                })
            else:
                errors.append({
                    "cve_id": cve_id,
                    "error": cve_info.get("error", "Unknown error")
                })
        
        except Exception as e:
            errors.append({
                "cve_id": cve_id,
                "error": f"Erreur inattendue: {str(e)}"
            })
        
        # Rate limiting pour éviter de surcharger les APIs
        time.sleep(0.2)
    
    # Construire la réponse
    return jsonify({
        "success": True,
        "total_requested": len(cve_list),
        "total_found": len(results),
        "total_errors": len(errors),
        "results": results,
        "errors": errors if errors else None
    }), 200


# =============================================================================
# ENDPOINT: GET /overview
# =============================================================================

@app.route("/overview", methods=["GET"])
def get_threat_overview():
    """
    Génère un résumé des menaces pour un vendor/product.
    
    Query Parameters:
        - keyword (str, requis): Vendor ou product (ex: "apache", "microsoft")
        - period (str, optionnel): Période - "1m", "3m", "6m", "1y" (défaut: "3m")
    
    Returns:
        JSON avec:
        - Top 10 CVE par score CVSS
        - Score CVSS moyen
        - CWE les plus fréquents
        - Nombre de CVE exploités (KEV)
        - Score EPSS moyen
    """
    # Récupérer les paramètres
    keyword = request.args.get("keyword", "").strip()
    period = request.args.get("period", "3m").strip().lower()
    
    # Valider les paramètres
    if not keyword:
        return jsonify({
            "success": False,
            "error": "Paramètre 'keyword' requis",
            "message": "Spécifiez un vendor ou product (ex: ?keyword=apache)"
        }), 400
    
    # Accepter plusieurs formats de période (note: le filtrage par date est désactivé)
    valid_periods = [
        "1m", "3m", "6m", "1y", "2y", "5y", "10y", "all",
        "1 mois", "3 mois", "6 mois", "1 an", "2 ans", "5 ans", "10 ans", "tout",
        "1 month", "3 months", "6 months", "1 year", "2 years", "5 years", "10 years",
        "month", "mois", "year", "an"
    ]
    if period.lower() not in valid_periods:
        return jsonify({
            "success": False,
            "error": "Période invalide",
            "message": "Exemples valides: 1m, 3m, 6m, 1y, 1 mois, 6 months, 1 year"
        }), 400
    
    # Générer le résumé
    try:
        overview = generate_threat_overview(keyword, period)
        
        return jsonify({
            "success": True,
            "overview": overview
        }), 200
        
    except Exception as e:
        return jsonify({
            "success": False,
            "error": "Erreur lors de la génération du résumé",
            "message": str(e)
        }), 500


# =============================================================================
# ENDPOINT: GET /health
# =============================================================================

@app.route("/health", methods=["GET"])
def health_check():
    """
    Vérifie que l'API est opérationnelle.
    """
    return jsonify({
        "status": "healthy",
        "service": "CVE Explorer API",
        "version": "1.0.0"
    }), 200


# =============================================================================
# ENDPOINT: GET / (Documentation)
# =============================================================================

@app.route("/", methods=["GET"])
def index():
    """
    Page d'accueil avec documentation de l'API.
    """
    return jsonify({
        "name": "CVE Explorer API",
        "version": "1.0.0",
        "description": "API REST pour explorer les vulnérabilités CVE",
        "endpoints": {
            "POST /cve": {
                "description": "Récupérer les détails de plusieurs CVE",
                "body": {
                    "cves": ["CVE-2021-44228", "CVE-2020-0601"]
                },
                "returns": "CVSS, CWE, EPSS, KEV status pour chaque CVE"
            },
            "GET /overview": {
                "description": "Résumé des menaces par vendor/product",
                "params": {
                    "keyword": "Vendor ou product (requis)",
                    "period": "1m, 3m, 6m, 1y (optionnel, défaut: 3m)"
                },
                "example": "/overview?keyword=apache&period=6m",
                "returns": "Top 10 CVE, moyenne CVSS, CWE fréquents, stats"
            },
            "GET /health": {
                "description": "Vérifier le statut de l'API"
            }
        },
        "data_sources": {
            "NVD": "National Vulnerability Database (NIST)",
            "KEV": "CISA Known Exploited Vulnerabilities",
            "EPSS": "Exploit Prediction Scoring System (FIRST)"
        }
    }), 200


# =============================================================================
# GESTION DES ERREURS
# =============================================================================

@app.errorhandler(404)
def not_found(error):
    """Gère les erreurs 404."""
    return jsonify({
        "success": False,
        "error": "Endpoint non trouvé",
        "message": "Consultez GET / pour la documentation"
    }), 404


@app.errorhandler(500)
def internal_error(error):
    """Gère les erreurs 500."""
    return jsonify({
        "success": False,
        "error": "Erreur interne du serveur",
        "message": "Veuillez réessayer plus tard"
    }), 500


@app.errorhandler(405)
def method_not_allowed(error):
    """Gère les erreurs 405."""
    return jsonify({
        "success": False,
        "error": "Méthode non autorisée",
        "message": "Vérifiez la méthode HTTP (GET/POST)"
    }), 405


# =============================================================================
# POINT D'ENTRÉE
# =============================================================================

if __name__ == "__main__":
    
    # Lancer sur le port 5001 pour éviter le conflit avec Chat'bruti
    app.run(host="0.0.0.0", port=5001, debug=True)

