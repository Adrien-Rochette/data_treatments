"""Point d'entrée : lance tout le pipeline sur data_input (livrable 3).

    python main.py              # pipeline complet + rapport console/JSON/CSV
    python main.py --help       # toutes les sous-commandes
"""

import sys

from app_logengine.cli import main

if __name__ == "__main__":
    sys.exit(main())
