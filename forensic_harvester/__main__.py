"""
Entry point for running ForensicHarvester as a module:
    python -m forensic_harvester [command] [options]
"""

import sys
from .main import main

if __name__ == "__main__":
    sys.exit(main())
