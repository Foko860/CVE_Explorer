"""
Module de traitement des données CVE
====================================
Ce module contient les fonctions pour :
- Récupérer les détails CVE depuis l'API NVD
- Vérifier si un CVE est dans le catalogue KEV de CISA
- Récupérer le score EPSS depuis first.org
- Générer un résumé des menaces
"""

import requests
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from collections import Counter
import time

# =============================================================================
# CONFIGURATION DES APIs
# =============================================================================

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_API_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_BASE = "https://api.first.org/data/v1/epss"

# Cache pour le catalogue KEV (éviter de le recharger à chaque requête)
_kev_cache = None
_kev_cache_time = None
KEV_CACHE_DURATION = 3600  # 1 heure


# =============================================================================
# FONCTIONS UTILITAIRES
# =============================================================================

def parse_period(period: str) -> datetime:
    """
    Convertit une période en date de début.
    Accepte plusieurs formats : '1m', '1 mois', '1 month', '6 months', '1 year', etc.
    
    Args:
        period: La période sous différents formats
        
    Returns:
        datetime correspondant au début de la période
    """
    now = datetime.utcnow()
    period_lower = period.lower().strip()
    
    # Mapping étendu pour accepter plusieurs formats
    period_mapping = {
        # Format court
        '1m': 30,
        '3m': 90,
        '6m': 180,
        '1y': 365,
        '2y': 730,
        
        # Format français
        '1 mois': 30,
        '1mois': 30,
        '3 mois': 90,
        '3mois': 90,
        '6 mois': 180,
        '6mois': 180,
        '1 an': 365,
        '1an': 365,
        '2 ans': 730,
        '2ans': 730,
        
        # Format anglais
        '1 month': 30,
        '1month': 30,
        '3 months': 90,
        '3months': 90,
        '6 months': 180,
        '6months': 180,
        '1 year': 365,
        '1year': 365,
        '2 years': 730,
        '2years': 730,
        
        # Variantes
        'month': 30,
        'mois': 30,
        'year': 365,
        'an': 365,
    }
    
    days = period_mapping.get(period_lower, 90)  # Défaut: 3 mois
    return now - timedelta(days=days)


def validate_cve_id(cve_id: str) -> bool:
    """
    Valide le format d'un identifiant CVE.
    
    Args:
        cve_id: L'identifiant CVE à valider
        
    Returns:
        True si le format est valide (CVE-YYYY-NNNNN)
    """
    import re
    pattern = r'^CVE-\d{4}-\d{4,}$'
    return bool(re.match(pattern, cve_id.upper()))


# =============================================================================
# FONCTIONS API NVD
# =============================================================================

def fetch_cve_details(cve_id: str) -> Dict[str, Any]:
    """
    Récupère les détails d'un CVE depuis l'API NVD.
    
    Args:
        cve_id: L'identifiant CVE (ex: CVE-2021-44228)
        
    Returns:
        Dictionnaire avec les détails du CVE ou erreur
    """
    if not validate_cve_id(cve_id):
        return {"error": f"Format CVE invalide: {cve_id}"}
    
    try:
        url = f"{NVD_API_BASE}?cveId={cve_id.upper()}"
        response = requests.get(url, timeout=30)
        response.raise_for_status()
        
        data = response.json()
        
        if data.get("totalResults", 0) == 0:
            return {"error": f"CVE non trouvé: {cve_id}"}
        
        # Extraire les informations du CVE
        cve_data = data["vulnerabilities"][0]["cve"]
        return parse_nvd_cve_data(cve_data)
        
    except requests.exceptions.Timeout:
        return {"error": f"Timeout lors de la requête NVD pour {cve_id}"}
    except requests.exceptions.RequestException as e:
        return {"error": f"Erreur API NVD: {str(e)}"}
    except (KeyError, IndexError) as e:
        return {"error": f"Erreur parsing données NVD: {str(e)}"}


def parse_nvd_cve_data(cve_data: Dict) -> Dict[str, Any]:
    """
    Parse les données brutes NVD pour extraire les informations utiles.
    
    Args:
        cve_data: Données brutes du CVE depuis NVD
        
    Returns:
        Dictionnaire structuré avec les informations du CVE
    """
    cve_id = cve_data.get("id", "Unknown")
    
    # Extraire la description
    descriptions = cve_data.get("descriptions", [])
    description = next(
        (d["value"] for d in descriptions if d.get("lang") == "en"),
        "No description available"
    )
    
    # Extraire les métriques CVSS v3
    cvss_v3 = extract_cvss_v3(cve_data)
    
    # Extraire les CWE
    cwes = extract_cwes(cve_data)
    
    # Extraire les références
    references = [
        ref.get("url") for ref in cve_data.get("references", [])[:5]
    ]
    
    # Date de publication
    published = cve_data.get("published", "Unknown")
    
    return {
        "cve_id": cve_id,
        "description": description,
        "published": published,
        "cvss_v3": cvss_v3,
        "cwes": cwes,
        "references": references
    }


def extract_cvss_v3(cve_data: Dict) -> Dict[str, Any]:
    """
    Extrait les métriques CVSS v3 des données CVE.
    
    Args:
        cve_data: Données du CVE
        
    Returns:
        Dictionnaire avec score, impact, exploitability, severity
    """
    metrics = cve_data.get("metrics", {})
    
    # Chercher CVSS v3.1 puis v3.0
    cvss_data = None
    for version in ["cvssMetricV31", "cvssMetricV30"]:
        if version in metrics and metrics[version]:
            cvss_data = metrics[version][0]
            break
    
    if not cvss_data:
        return {
            "score": None,
            "severity": "Unknown",
            "impact_score": None,
            "exploitability_score": None,
            "vector_string": None
        }
    
    cvss_info = cvss_data.get("cvssData", {})
    
    return {
        "score": cvss_info.get("baseScore"),
        "severity": cvss_info.get("baseSeverity", "Unknown"),
        "impact_score": cvss_data.get("impactScore"),
        "exploitability_score": cvss_data.get("exploitabilityScore"),
        "vector_string": cvss_info.get("vectorString")
    }


def extract_cwes(cve_data: Dict) -> List[Dict[str, str]]:
    """
    Extrait les CWE associés au CVE.
    
    Args:
        cve_data: Données du CVE
        
    Returns:
        Liste des CWE avec ID et description
    """
    cwes = []
    weaknesses = cve_data.get("weaknesses", [])
    
    for weakness in weaknesses:
        for desc in weakness.get("description", []):
            if desc.get("lang") == "en":
                cwe_value = desc.get("value", "")
                if cwe_value.startswith("CWE-"):
                    cwes.append({
                        "id": cwe_value,
                        "description": get_cwe_description(cwe_value)
                    })
    
    return cwes if cwes else [{"id": "Unknown", "description": "No CWE assigned"}]


def get_cwe_description(cwe_id: str) -> str:
    """
    Retourne une description basique pour les CWE courants.
    
    Args:
        cwe_id: L'identifiant CWE (ex: CWE-79)
        
    Returns:
        Description du CWE
    """
    common_cwes = {
        "CWE-79": "Cross-site Scripting (XSS)",
        "CWE-89": "SQL Injection",
        "CWE-94": "Code Injection",
        "CWE-78": "OS Command Injection",
        "CWE-20": "Improper Input Validation",
        "CWE-22": "Path Traversal",
        "CWE-352": "Cross-Site Request Forgery (CSRF)",
        "CWE-287": "Improper Authentication",
        "CWE-306": "Missing Authentication",
        "CWE-502": "Deserialization of Untrusted Data",
        "CWE-611": "XML External Entity (XXE)",
        "CWE-918": "Server-Side Request Forgery (SSRF)",
        "CWE-434": "Unrestricted File Upload",
        "CWE-119": "Buffer Overflow",
        "CWE-125": "Out-of-bounds Read",
        "CWE-787": "Out-of-bounds Write",
        "CWE-416": "Use After Free",
        "CWE-190": "Integer Overflow",
        "CWE-200": "Information Disclosure",
        "CWE-269": "Improper Privilege Management",
        "CWE-400": "Resource Exhaustion (DoS)",
        "CWE-863": "Incorrect Authorization",
    }
    
    return common_cwes.get(cwe_id, "See MITRE CWE database for details")


# =============================================================================
# FONCTIONS API KEV (CISA Known Exploited Vulnerabilities)
# =============================================================================

def fetch_kev_catalog() -> List[str]:
    """
    Récupère le catalogue KEV de CISA avec mise en cache.
    
    Returns:
        Liste des CVE IDs présents dans le KEV
    """
    global _kev_cache, _kev_cache_time
    
    # Vérifier le cache
    if _kev_cache and _kev_cache_time:
        if (datetime.utcnow() - _kev_cache_time).seconds < KEV_CACHE_DURATION:
            return _kev_cache
    
    try:
        response = requests.get(KEV_API_URL, timeout=30)
        response.raise_for_status()
        
        data = response.json()
        vulnerabilities = data.get("vulnerabilities", [])
        
        # Extraire tous les CVE IDs
        kev_list = [v.get("cveID") for v in vulnerabilities if v.get("cveID")]
        
        # Mettre en cache
        _kev_cache = kev_list
        _kev_cache_time = datetime.utcnow()
        
        return kev_list
        
    except requests.exceptions.RequestException as e:
        print(f"[KEV] Erreur lors de la récupération du catalogue: {e}")
        return _kev_cache if _kev_cache else []


def is_in_kev(cve_id: str) -> bool:
    """
    Vérifie si un CVE est dans le catalogue KEV de CISA.
    
    Args:
        cve_id: L'identifiant CVE
        
    Returns:
        True si le CVE est dans le KEV (exploité activement)
    """
    kev_catalog = fetch_kev_catalog()
    return cve_id.upper() in kev_catalog


def get_kev_details(cve_id: str) -> Optional[Dict]:
    """
    Récupère les détails KEV pour un CVE spécifique.
    
    Args:
        cve_id: L'identifiant CVE
        
    Returns:
        Détails KEV ou None
    """
    try:
        response = requests.get(KEV_API_URL, timeout=30)
        response.raise_for_status()
        
        data = response.json()
        vulnerabilities = data.get("vulnerabilities", [])
        
        for vuln in vulnerabilities:
            if vuln.get("cveID", "").upper() == cve_id.upper():
                return {
                    "vendor": vuln.get("vendorProject"),
                    "product": vuln.get("product"),
                    "vulnerability_name": vuln.get("vulnerabilityName"),
                    "date_added": vuln.get("dateAdded"),
                    "due_date": vuln.get("dueDate"),
                    "known_ransomware_use": vuln.get("knownRansomwareCampaignUse", "Unknown")
                }
        
        return None
        
    except requests.exceptions.RequestException:
        return None


# =============================================================================
# FONCTIONS API EPSS (Exploit Prediction Scoring System)
# =============================================================================

def fetch_epss_score(cve_id: str) -> Dict[str, Any]:
    """
    Récupère le score EPSS depuis l'API first.org.
    
    Args:
        cve_id: L'identifiant CVE
        
    Returns:
        Dictionnaire avec score EPSS et percentile
    """
    try:
        url = f"{EPSS_API_BASE}?cve={cve_id.upper()}"
        response = requests.get(url, timeout=15)
        response.raise_for_status()
        
        data = response.json()
        
        if data.get("total", 0) == 0:
            return {
                "epss_score": None,
                "epss_percentile": None,
                "message": "EPSS score not available for this CVE"
            }
        
        epss_data = data["data"][0]
        
        return {
            "epss_score": float(epss_data.get("epss", 0)),
            "epss_percentile": float(epss_data.get("percentile", 0)),
            "date": epss_data.get("date")
        }
        
    except requests.exceptions.RequestException as e:
        return {
            "epss_score": None,
            "epss_percentile": None,
            "error": f"EPSS API error: {str(e)}"
        }
    except (KeyError, IndexError, ValueError) as e:
        return {
            "epss_score": None,
            "epss_percentile": None,
            "error": f"EPSS parsing error: {str(e)}"
        }


# =============================================================================
# FONCTION PRINCIPALE : RÉCUPÉRER TOUTES LES INFOS D'UN CVE
# =============================================================================

def get_full_cve_info(cve_id: str) -> Dict[str, Any]:
    """
    Récupère toutes les informations d'un CVE (NVD + KEV + EPSS).
    
    Args:
        cve_id: L'identifiant CVE
        
    Returns:
        Dictionnaire complet avec toutes les informations
    """
    # Valider le format
    if not validate_cve_id(cve_id):
        return {
            "cve_id": cve_id,
            "error": f"Format CVE invalide: {cve_id}",
            "valid": False
        }
    
    # Récupérer les détails NVD
    nvd_data = fetch_cve_details(cve_id)
    
    if "error" in nvd_data:
        return {
            "cve_id": cve_id,
            "error": nvd_data["error"],
            "valid": False
        }
    
    # Récupérer le score EPSS
    epss_data = fetch_epss_score(cve_id)
    
    # Vérifier le statut KEV
    in_kev = is_in_kev(cve_id)
    kev_details = get_kev_details(cve_id) if in_kev else None
    
    # Assembler toutes les informations
    return {
        "cve_id": nvd_data["cve_id"],
        "description": nvd_data["description"],
        "published": nvd_data["published"],
        "cvss_v3": nvd_data["cvss_v3"],
        "cwes": nvd_data["cwes"],
        "epss": {
            "score": epss_data.get("epss_score"),
            "percentile": epss_data.get("epss_percentile")
        },
        "kev": {
            "is_in_kev": in_kev,
            "details": kev_details
        },
        "references": nvd_data["references"],
        "valid": True
    }


# =============================================================================
# FONCTION OVERVIEW : RÉSUMÉ DES MENACES
# =============================================================================

def search_cves_by_keyword(keyword: str, period: str) -> List[Dict]:
    """
    Recherche des CVE par mot-clé (vendor/product) sur une période donnée.
    
    Args:
        keyword: Mot-clé de recherche (ex: "apache", "microsoft")
        period: Période ('1m', '3m', '6m', '1y')
        
    Returns:
        Liste des CVE trouvés
    """
    try:
        # Requête simple sans dates (l'API NVD 2.0 a des problèmes avec les dates)
        url = f"{NVD_API_BASE}?keywordSearch={keyword}&resultsPerPage=50"
        
        print(f"[NVD] Recherche: {url}")
        
        # Headers requis par NVD
        headers = {
            "User-Agent": "CVE-Explorer/1.0",
            "Accept": "application/json"
        }
        
        response = requests.get(url, headers=headers, timeout=60)
        
        print(f"[NVD] Status: {response.status_code}")
        
        if response.status_code == 403:
            print("[NVD] Rate limited - attendez 30 secondes")
            time.sleep(6)
            response = requests.get(url, headers=headers, timeout=60)
        
        if response.status_code != 200:
            print(f"[NVD] Erreur: {response.text[:200]}")
            return []
        
        data = response.json()
        vulnerabilities = data.get("vulnerabilities", [])
        
        print(f"[NVD] {len(vulnerabilities)} CVE trouvés")
        
        # Parser les résultats
        all_results = []
        for vuln in vulnerabilities:
            cve_data = vuln.get("cve", {})
            parsed = parse_nvd_cve_data(cve_data)
            all_results.append(parsed)
        
        # Filtrer par période (sauf si "all" ou "tout")
        if period.lower() in ["all", "tout"]:
            print(f"[NVD] Pas de filtre période (all)")
            return all_results
        
        start_date = parse_period(period)
        filtered_results = []
        
        for cve in all_results:
            try:
                pub_date_str = cve.get("published", "")[:10]
                if pub_date_str:
                    pub_date = datetime.strptime(pub_date_str, "%Y-%m-%d")
                    if pub_date >= start_date:
                        filtered_results.append(cve)
            except:
                pass  # Ignorer les CVE sans date valide
        
        print(f"[NVD] {len(filtered_results)} CVE après filtre période ({period})")
        
        # Si le filtre élimine tout, retourner tous les résultats avec un avertissement
        if len(filtered_results) == 0 and len(all_results) > 0:
            print(f"[NVD] Filtre trop restrictif, retour de tous les résultats")
            return all_results
        
        return filtered_results
        
    except requests.exceptions.RequestException as e:
        print(f"[NVD] Erreur recherche: {e}")
        return []


def generate_threat_overview(keyword: str, period: str) -> Dict[str, Any]:
    """
    Génère un résumé des menaces pour un vendor/product sur une période.
    
    Args:
        keyword: Mot-clé de recherche
        period: Période ('1m', '3m', '6m', '1y')
        
    Returns:
        Résumé structuré des menaces
    """
    # Rechercher les CVE
    cves = search_cves_by_keyword(keyword, period)
    
    if not cves:
        return {
            "keyword": keyword,
            "period": period,
            "total_cves": 0,
            "message": "No CVEs found for this keyword and period",
            "top_10_by_cvss": [],
            "average_cvss": None,
            "most_frequent_cwes": [],
            "exploited_count": 0,
            "average_epss": None
        }
    
    # Calculer les statistiques
    cvss_scores = []
    all_cwes = []
    epss_scores = []
    exploited_count = 0
    
    # Récupérer le catalogue KEV une fois
    kev_catalog = fetch_kev_catalog()
    
    for cve in cves:
        # CVSS
        score = cve.get("cvss_v3", {}).get("score")
        if score:
            cvss_scores.append((cve["cve_id"], score, cve))
        
        # CWE
        for cwe in cve.get("cwes", []):
            if cwe.get("id") != "Unknown":
                all_cwes.append(cwe["id"])
        
        # KEV check
        if cve["cve_id"] in kev_catalog:
            exploited_count += 1
    
    # Trier par CVSS et prendre le top 10
    cvss_scores.sort(key=lambda x: x[1], reverse=True)
    top_10 = [
        {
            "cve_id": cve_id,
            "cvss_score": score,
            "severity": cve_data.get("cvss_v3", {}).get("severity", "Unknown"),
            "description": cve_data.get("description", "")[:200] + "..."
        }
        for cve_id, score, cve_data in cvss_scores[:10]
    ]
    
    # Calculer la moyenne CVSS
    avg_cvss = round(sum(s[1] for s in cvss_scores) / len(cvss_scores), 2) if cvss_scores else None
    
    # CWE les plus fréquents
    cwe_counter = Counter(all_cwes)
    most_frequent_cwes = [
        {"cwe_id": cwe, "count": count, "description": get_cwe_description(cwe)}
        for cwe, count in cwe_counter.most_common(5)
    ]
    
    # Récupérer EPSS pour le top 10 (limiter les appels API)
    for item in top_10[:5]:
        epss_data = fetch_epss_score(item["cve_id"])
        if epss_data.get("epss_score"):
            epss_scores.append(epss_data["epss_score"])
            item["epss_score"] = epss_data["epss_score"]
        time.sleep(0.1)  # Rate limiting
    
    avg_epss = round(sum(epss_scores) / len(epss_scores), 4) if epss_scores else None
    
    return {
        "keyword": keyword,
        "period": period,
        "period_start": parse_period(period).isoformat(),
        "total_cves": len(cves),
        "top_10_by_cvss": top_10,
        "average_cvss": avg_cvss,
        "most_frequent_cwes": most_frequent_cwes,
        "exploited_count": exploited_count,
        "exploited_percentage": round((exploited_count / len(cves)) * 100, 2) if cves else 0,
        "average_epss": avg_epss
    }

