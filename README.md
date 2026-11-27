# log-engine

Moteur d'analyse de logs de sécurité (ingestion → pipeline → analyse → règles → audit → rapport).

## Installation

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate
pip install -r requirements.txt
```

## Lancement

```bash
python main.py                 # pipeline complet
python -m app_logengine run        # même chose via le package
python -m app_logengine generate   # génère un gros log de test dans data_input/generated/
python -m app_logengine audit      # instantané globals()/locals() exporté en JSON
```

## Tests et qualité

```bash
pytest
ruff check .
mypy app_logengine
```

## Qui a fait quoi

| Membre | Modules |
|--------|---------|
| …      | m1_ingestion |
| …      | m2_pipeline |
| …      | m3_analysis |
| …      | m4_rules / m4_audit |
