# RAMPART

> 🇬🇧 *English version: [`README.md`](README.md).*

**Plateforme de validation adversariale continue** — SIEM-aware, IA native, souverain EU.

> Le seul outil qui ne se contente pas d'attaquer une infra : il **prouve, attaque par attaque,
> ce que la défense voit ou laisse passer**, et **génère la règle manquante** — en boucle, en continu.

- Acheteur : RSSI / lead detection engineering.
- Wedge : SIEM-aware (gaps de détection) + IA native + souverain EU.
- Voir [`docs/architecture.md`](docs/architecture.md) pour l'architecture cible et le plan de tranche.

## État (session 1)

Cœur moteur « Cortex » de la **slice 1** (SSH brute force, `T1110.001`) :
synthèse d'attaque depuis une règle → exécution (lab) → mesure de détection →
analyse de gap → génération de la règle manquante → re-test → rapport de défendabilité.

Le cœur tourne **offline** (provider LLM déterministe, stand-in de Mistral) et est prouvé
de bout en bout sur des configs Wazuh simulées (A détecte, B a un trou → règle générée → re-test).

## Lancer les tests (cœur, offline)

```bash
pip install -U pytest
pytest
```

## Démo offline (génère un rapport __DEMO)

```bash
python scripts/run_slice1_demo.py
# -> écrit bench/scenarios/report__DEMO.md et .json
```

## Boucle live (sur votre hôte)

Le lab Wazuh tourne **sur votre machine** (Docker), pas dans le sandbox de build.

1. `export MISTRAL_API_KEY=...` (provider par défaut, EU)
2. `docker compose -f bench/wazuh/docker-compose.yml up -d` *(à venir — session lab)*
3. déclencher une validation depuis l'API / la console.

## Règles maison

- **Frameworks établis only** (Caldera, Atomic Red Team, TTPs ATT&CK connues). Jamais d'exploit / malware / évasion maison.
- **Lab only** : cibles dans un lab possédé ; aucune exfiltration hors lab.
- **Scope, autorisation, audit = features**, pas des options.
- Clean-room : reconstruit de zéro, sans ancien code propriétaire. Suffixes démo `__DEMO` / `__SAMPLE`.
