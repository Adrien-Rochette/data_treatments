# Module 2 — Pipeline

Rôle du module : filtrer les logs vides ou non dictionnaires du module 1, normaliser les données, puis router les les logs selon leur format.


# Comment relier filters.py et normalizer.py/ transformers.py

from app_logengine.m1_ingestion import Bilan, list_input_files, read_sources, structure_stream

fichiers = list_input_files()
bilan = Bilan()

flux_m1 = structure_stream(read_sources(fichiers, bilan), bilan)
flux_filtre = valid_log_filter(flux_m1)
flux_normalise = normalize_data(flux_filtre)

for log in flux_normalise:
    print(log["resume"])