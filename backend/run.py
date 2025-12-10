"""
Script de lancement du backend CVE Explorer.
Usage: python run.py
"""

import uvicorn
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    print("\n=== CVE Explorer API v2.0 ===")
    print("API:  http://localhost:8000")
    print("Docs: http://localhost:8000/docs\n")
    
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )

