# 🔍 CVE Explorer Backend - FastAPI + ML

> Backend d'analyse de vulnérabilités avec Machine Learning

![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.109-green.svg)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.4-orange.svg)

---

## 📋 Table des matières

- [Architecture](#-architecture)
- [Installation](#-installation)
- [Lancement](#-lancement)
- [Tests](#-tests)
- [API Endpoints](#-api-endpoints)
- [Parsing CVSS](#-parsing-cvss)
- [Notes Data Science](#-notes-data-science)

---

## 🏗 Architecture

Architecture minimale et modulaire après refactoring:

```
backend/
├── app/
│   ├── main.py              # Point d'entrée FastAPI
│   ├── config.py            # Configuration centralisée
│   │
│   ├── routes/              # Endpoints API
│   │   ├── health.py        # GET /health
│   │   ├── cve.py           # POST /cve/details
│   │   ├── analysis.py      # POST /cve/analysis (ML)
│   │   └── threat_overview.py  # POST /overview
│   │
│   ├── services/            # Logique métier
│   │   ├── fetcher.py       # Récupération données (NVD, EPSS, KEV)
│   │   ├── parser.py        # Parsing + parse_cvss() helper
│   │   ├── scorer.py        # Calcul ThreatScore
│   │   └── utils.py         # Utilitaires
│   │
│   ├── schemas/             # Modèles Pydantic
│   │   ├── cve_input.py
│   │   ├── cve_output.py
│   │   ├── threat_overview.py
│   │   └── common.py
│   │
│   ├── ml/                  # Machine Learning
│   │   └── pipeline.py      # Pipeline ML unifié (auto-training)
│   │
│   └── models/              # Modèles .pkl (générés auto)
│       └── ml_pipeline.pkl
│
├── tests/                   # Tests unitaires
│   ├── conftest.py
│   ├── test_parser.py
│   └── test_endpoints.py
│
├── requirements.txt
├── pyproject.toml
└── README.md
```

---

## 🚀 Installation

### 1. Créer l'environnement virtuel

```bash
cd backend
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/Mac
source venv/bin/activate
```

### 2. Installer les dépendances

```bash
pip install -r requirements.txt
```

### 3. Télécharger les données NLTK (optionnel)

```bash
python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords'); nltk.download('wordnet')"
```

---

## ▶️ Lancement

```bash
# Option 1: Avec le script run.py
python run.py

# Option 2: Avec uvicorn
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

L'API est disponible sur:
- **API**: http://localhost:8000
- **Docs Swagger**: http://localhost:8000/docs
- **Docs ReDoc**: http://localhost:8000/redoc

---

## 🧪 Tests

### Lancer tous les tests

```bash
# Depuis backend/
pytest

# Avec verbose
pytest -v

# Un fichier spécifique
pytest tests/test_parser.py -v
```

### Tests du parsing CVSS

```bash
pytest tests/test_parser.py -v -k "cvss"
```

### Vérifier le fix du bug "10.0 Unknown"

```bash
pytest tests/test_parser.py::TestParseCvss::test_bug_fix_10_unknown -v
```

---

## 🔧 Parsing CVSS

### Le helper `parse_cvss()`

Corrige le bug où CVSS 10.0 affichait "Unknown" comme sévérité.

```python
from app.services.parser import parse_cvss

# Usage
score, severity = parse_cvss(10.0)
# → (10.0, "CRITICAL")

score, severity = parse_cvss("7.5")
# → (7.5, "HIGH")

score, severity = parse_cvss("Unknown")
# → (None, "UNKNOWN")

score, severity = parse_cvss(None)
# → (None, "UNKNOWN")
```

### Seuils de sévérité (NVD standard)

| Score CVSS | Sévérité |
|------------|----------|
| ≥ 9.0 | CRITICAL |
| 7.0 - 8.9 | HIGH |
| 4.0 - 6.9 | MEDIUM |
| 0.1 - 3.9 | LOW |
| 0 | NONE |
| null/invalid | UNKNOWN |

---

## 🔌 API Endpoints

### `GET /health`

```bash
curl http://localhost:8000/health
```

**Response:**
```json
{"status": "ok", "timestamp": "..."}
```

---

### `POST /cve/details`

```bash
curl -X POST http://localhost:8000/cve/details \
  -H "Content-Type: application/json" \
  -d '{"cve_ids": ["CVE-2021-44228"]}'
```

**Response:**
```json
{
  "success": true,
  "results": [{
    "cve_id": "CVE-2021-44228",
    "cvss_v3": {
      "score": 10.0,
      "severity": "CRITICAL"
    },
    "epss": {"score": 0.975},
    "kev": {"is_in_kev": true}
  }]
}
```

---

### `POST /cve/analysis`

Analyse ML complète.

```bash
curl -X POST http://localhost:8000/cve/analysis \
  -H "Content-Type: application/json" \
  -d '{"cve_ids": ["CVE-2021-44228"]}'
```

**Response:**
```json
{
  "success": true,
  "results": [{
    "cve_id": "CVE-2021-44228",
    "cvss_score": 10.0,
    "cluster": 0,
    "cluster_name": "Critical RCE",
    "anomaly_score": 0.8,
    "is_anomaly": true,
    "threat_score": 0.95,
    "risk_level": "CRITICAL",
    "keywords": ["RCE"],
    "is_exploited": true,
    "justification": "[CRITICAL] CVSS critique (10.0) | 🔥 Exploitation active (KEV)"
  }]
}
```

---

### `POST /overview`

Aperçu des menaces par vendor.

```bash
curl -X POST http://localhost:8000/overview \
  -H "Content-Type: application/json" \
  -d '{"vendor": "Microsoft", "period": "6m"}'
```

---

## 📊 Notes Data Science

### ThreatScore

```
ThreatScore = 0.4 × CVSS + 0.3 × EPSS + 0.2 × KEV + 0.1 × Anomaly
```

| Composant | Poids | Description |
|-----------|-------|-------------|
| CVSS | 40% | Sévérité technique (0-10 normalisé) |
| EPSS | 30% | Probabilité d'exploitation (0-1) |
| KEV | 20% | Exploitation active confirmée (0/1) |
| Anomalie | 10% | Caractère atypique ML (0-1) |

### Niveaux de risque

| Score | Niveau |
|-------|--------|
| ≥ 0.85 | CRITICAL |
| ≥ 0.65 | HIGH |
| ≥ 0.40 | MEDIUM |
| ≥ 0.20 | LOW |
| < 0.20 | INFORMATIONAL |

### Pipeline ML

Le pipeline est unifié dans `app/ml/pipeline.py`:
- **Auto-training**: Génère des modèles avec données synthétiques si absents
- **KMeans**: 8 clusters sémantiques (RCE, Web, Auth, Memory, etc.)
- **Isolation Forest**: Détection d'anomalies
- **Fallback intelligent**: Si ML échoue, utilise des règles métier

---

## 🐛 Bug Fix: CVSS 10.0 → "Unknown"

### Cause racine

L'API NVD retournait parfois `baseSeverity: null` ou `baseSeverity: "Unknown"` pour des CVE anciens ou mal formatés, même avec un `baseScore: 10.0`.

### Solution

La fonction `parse_cvss()` dans `app/services/parser.py` calcule maintenant la sévérité à partir du score si la valeur de l'API est invalide:

```python
def _extract_cvss_v3(self, cve_data):
    # ...
    raw_score = cvss_data.get("baseScore")
    cvss_score, calculated_severity = parse_cvss(raw_score)
    
    # Utiliser la sévérité API si valide, sinon calculée
    api_severity = cvss_data.get("baseSeverity", "")
    if api_severity.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"):
        severity = api_severity.upper()
    else:
        severity = calculated_severity  # ← Fallback calculé
```

### Validation

```bash
# Vérifier le fix
pytest tests/test_parser.py::TestParseCvss::test_bug_fix_10_unknown -v
pytest tests/test_parser.py::TestCVEParser::test_extract_cvss_v3_unknown_severity_replaced -v
```

---

## 📝 Auteurs

Équipe Neo237 - Nuit de l'Info 2024

---

## 📄 Licence

MIT License
