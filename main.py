"""Point d'entrée du projet (livrable 3).

    python main.py              # menu interactif : 1 = module 1, 2 = module 2...
    python main.py run          # pipeline complet + rapport console/JSON/CSV
    python main.py --help       # toutes les sous-commandes
"""

import sys

from app_logengine.cli import main
from app_logengine.menu import menu

if __name__ == "__main__":
    # Sans argument : le menu ; avec des arguments : la ligne de commande.
    sys.exit(menu() if len(sys.argv) == 1 else main())
