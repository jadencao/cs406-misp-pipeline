"""
PyMISP connection configuration.
Reads credentials from environment variables — never hardcode keys here.
"""

import os
from dotenv import load_dotenv

load_dotenv()

MISP_URL = os.getenv("MISP_URL", "http://localhost:8080")
MISP_KEY = os.getenv("MISP_KEY", "")
MISP_VERIFYCERT = os.getenv("MISP_VERIFYCERT", "False").lower() == "true"

if not MISP_KEY:
    raise EnvironmentError(
        "MISP_KEY not set. Copy .env.example to .env and add your API key."
    )
