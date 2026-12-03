"""Fixtures partagées : petit fichier de log et projet temporaire complet."""

import json
from pathlib import Path

import pytest

# 5 échecs de connexion en 40 s depuis une IP blacklistée, une ligne invalide,
# un événement CRITICAL et une connexion réussie.
CONTENU_LOG = """\
IDENTIFIANT;adresse_ip_source;SEVERITE;DATE;PORT;PROTOCOLE;action;details
alice;192.168.1.10;INFO;2026-12-01T08:00:00;443;HTTPS;login_success;{"code": 200}
admin;203.0.113.7;ERROR;2026-12-01T08:01:00;22;SSH;connexion;{"resultat": "echec"}
admin;203.0.113.7;ERROR;2026-12-01T08:01:10;22;SSH;connexion;{"resultat": "echec"}
admin;203.0.113.7;ERROR;2026-12-01T08:01:20;22;SSH;connexion;{"resultat": "echec"}
admin;203.0.113.7;ERROR;2026-12-01T08:01:30;22;SSH;connexion;{"resultat": "echec"}
admin;203.0.113.7;ERROR;2026-12-01T08:01:40;22;SSH;connexion;{"resultat": "echec"}
bob;999.1.1.1;INFO;2026-12-01T08:02:00;80;HTTP;lecture;texte
root;10.0.0.5;CRITICAL;01/12/2026 08:03:00;22;SSH;sauvegarde;disque plein
"""


@pytest.fixture
def log_file(tmp_path: Path) -> Path:
    """Fichier CSV de 8 lignes : 7 valides, 1 invalide (IP)."""
    chemin = tmp_path / "logs.csv"
    chemin.write_text(CONTENU_LOG, encoding="utf-8")
    return chemin


@pytest.fixture
def projet(tmp_path: Path, log_file: Path) -> Path:
    """Projet temporaire : config/settings.json, blacklist, data_input, sortie.

    Renvoie le chemin de settings.json ; les chemins y sont relatifs à tmp_path.
    """
    (tmp_path / "config").mkdir()
    (tmp_path / "data_input").mkdir()
    log_file.replace(tmp_path / "data_input" / "logs.csv")
    (tmp_path / "config" / "blacklist.txt").write_text(
        "203.0.113.7\n198.51.100.23 # commentaire\n", encoding="utf-8"
    )
    settings = tmp_path / "config" / "settings.json"
    settings.write_text(
        json.dumps(
            {
                "bruteforce": {"max_failures": 5, "window_seconds": 60},
                "regles": {"seuil_erreurs": 3},
                "paths": {
                    "sources": ["data_input"],
                    "temp": "data_temp",
                    "output": "data_output",
                    "blacklist": "config/blacklist.txt",
                },
            }
        ),
        encoding="utf-8",
    )
    return settings
