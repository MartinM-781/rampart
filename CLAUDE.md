# RAMPART — CLAUDE.md

## Ce que c'est (North Star)
RAMPART = plateforme de **validation adversariale continue** (purple-team automation). Entrée : l'infra (connecteurs AWS/GWS/AD/Azure) + le SIEM qui la surveille (accès lecture) + un scope défini. Sortie : un **rapport de défendabilité** (par TTP : percé ? × vu / partiel / raté ; chemins d'attaque sous le radar ; heatmap de couverture *prouvée* ; remédiation priorisée = règles + durcissement ; posture dans le temps). UX : un bouton « valider » dans le SOC.
Produit **enterprise** (échelle CAC40), **self-hosted** (le client l'opère, licence récurrente), **souverain EU**.

## Ce que ce N'EST PAS (Anti-Spec — refuser toute dérive vers ça)
- PAS un attack-runner / clone d'Atomic Red Team.
- PAS un pentest one-shot.
- PAS un wrapper Caldera avec un chatbot.
- PAS de la plomberie déguisée en IA.
- PAS mono-config / hardcodé pour un seul environnement.
Différenciateur : **SIEM-aware** (centré gap de détection) + **AI-native** + **souverain EU**.

## Principe AI-core
L'IA (Mistral, au cœur) est le **cerveau** : synthèse d'attaque depuis des règles jamais vues, planification de campagne, analyse de gap, génération de règle, grounding sur le schéma. Tout le reste (exécution, polling SIEM, connecteurs, scheduling, audit, UI) = plomberie déterministe.
Test pour chaque feature : « un script déterministe ferait-il aussi bien ? » Si oui, c'est de la plomberie — ne pas la déguiser en IA.
**Aucune règle "canned"/hardcodée** dans le Rule Generator : une règle générée vient d'une vraie génération.

## Politique LLM (souveraineté)
- **Mistral dans le chemin produit** (souverain EU, open-weight, self-hostable → la donnée client ne sort jamais de son infra). `LlmProvider` DOIT accepter un endpoint local (config-driven).
- Un modèle **frontier** (via `EVAL_FRONTIER_*`) sert UNIQUEMENT d'étalon d'éval — JAMAIS dans le chemin produit.
- Cache LLM : clé = SHA-256 de la requête.

## IP / clean-room
- Reconstruction **clean-room** : repo neuf, reconstruit de zéro. Ne PAS forker/lire/copier un ancien code propriétaire. Aucun artefact spécifique à un client → suffixes `__DEMO` / `__SAMPLE` uniquement.

## Pas de hardcoding (config over code) — NON NÉGOCIABLE
- Zéro host / IP / port / chemin / nom de modèle / credential / valeur spécifique à un déploiement dans le code. Tout via `.env` / config.
- Nouveau déploiement (autre client, autre Wazuh, autre cible) = nouveau `.env`, JAMAIS une modif de code.
- Secrets uniquement dans `.env` (gitignored). Jamais committés, jamais dans le code ni les logs.

## Architecture moteur (patterns éprouvés)
- LLM en **deux étages** + **couche intermédiaire déterministe** (regex).
- Un helper par famille, discriminé par `(platform, attack_type)`. LLM-first avec fallback déterministe.
- **Anti-hallucination** : valider contre les signatures de helpers ; si aucun helper audité pour une technique → lever `SynthesisError` et **refuser proprement**. JAMAIS substituer/improviser une attaque.
- Observabilité : traçage `_meta.source` ; stats LLM.
- Génération de règle **découplée de l'émetteur** : générer vers une **IR**, puis `emit_wazuh(ir)`. Rester **SIEM-agnostique** (Wazuh derrière `SiemConnector`).
- Interfaces : `SiemConnector`, `AttackFramework`, `InfraConnector`, `LlmProvider`, `Helper`, `Tenant` (multi-tenant via interfaces scopées par tenant).

## Boucle de validation (l'I/O)
Pour chaque TTP : synthétiser (depuis la règle) → **scope guard** → exécuter (framework établi) → poller le SIEM → corréler alerte ↔ TTP → verdict (vu / partiel / raté) → si gap, générer la règle (IR → emit) → (lab) auto-deploy + re-test → **« refermé » uniquement si `retest_verdict == SEEN`**.
Gérer `deploy.ok == False` : ne PAS revendiquer une fermeture sur un déploiement raté.

## Sécurité / scope (règles dures)
- Orchestrer **uniquement des frameworks établis** (Caldera / Atomic Red Team / TTPs MITRE connues). JAMAIS d'exploit, malware ou code d'évasion maison.
- **Scope guard déterministe AVANT tout execute.** Lab only / cibles possédées. Aucune exfiltration.
- Auto-deploy des règles : closed-loop en **LAB seulement** ; **human-in-the-loop en prod**.
- **Least privilege** : seulement les creds nécessaires à la tâche en cours.

## État & slice
- Moteur propre dans `engine/rampart_engine/`. Bench dans `bench/wazuh/` (docker-compose : Wazuh single-node + cible Linux/SSH enrôlée comme agent ; `LAB_CONFIG=A|B` sélectionne le `local_rules.xml`). Règles générées par RAMPART → **fichier SÉPARÉ** (`WAZUH_RULES_FILENAME`), jamais les configs du bench.
- Slice 1 = **T1110.001** brute-force SSH sur config A (baseline, règle présente) vs config B (gap, règle absente).
- 2e TTP non-câblée = **T1110.003** password-spraying → classification seule + **refus gracieux**.

## Le GATE & le séquençage (ne pas sauter)
1. Lab Wazuh réel A+B + adapter Wazuh réel + ART réel.
2. Câbler Mistral réel.
3. 1er run live sur A+B = **l'éval** : Mistral vs frontier sur la brute-force + la 2e TTP → produire `eval/out/report_B`. Mesurer : justesse de synthèse, % de règles qui firent au re-test, qualité d'explication du gap (proxy auto + brut sauvegardé pour revue humaine).
4. **STOP** et remonter le verdict (Mistral tient-il sur les tâches dures ?) — attendre le feu vert humain.
5. APRÈS feu vert seulement : console (FastAPI + React, bouton « valider »), configs C/D, largeur (autres TTPs, connecteurs AD/AWS/GWS, Sigma canonique, multi-tenant, posture dans le temps).
- Travailler sur une **BRANCHE**. Ne RIEN merger sur `main` et NE PAS bâtir la console avant le feu vert humain sur `report_B`. Configs C/D OK sur la branche (infra de test).

## Mode de travail
- Commencer chaque cycle en lisant le repo + résumé d'état en ~5 lignes + le plan.
- À la FIN de CHAQUE réponse : entrée datée dans `docs/WORKLOG.md` (quoi de neuf, ce qui a été fait, décisions, blocages, prochaine étape). Court, lisible.
- Environnement = **Windows + Git Bash** (PAS PowerShell — pas de cmdlets PowerShell dans bash).
- Vérifier la syntaxe Python (`ast.parse`) après edits ; tout reste config-driven.

## Pièges à surveiller
- LLM qui invente un `attack_type` → contraindre par mapping + prompts stricts.
- Seuils inversés dans les règles d'auth sur IP publique.
- Inliner AST : gérer les blocs `try` et les `assign` au niveau module.

## Definition of Done (niveau entreprise)
- Architecture **multi-tenant** et **SIEM-agnostique** dès le départ (même si la démo est Wazuh).
- Moteur IA **démontrable en live** : synthèse d'une attaque sur règle inédite, explication d'un gap, génération de la règle manquante.
- Bout-en-bout validé sur **≥ 3 configurations Wazuh** distinctes (la mesure de gap doit tenir sur des configs réelles différentes, pas un cas heureux).
- Observabilité (`_meta.source`), reproductibilité, **journal d'audit** complet.
- « Ça marche sur un cas » n'est PAS « c'est fini ».
  (Barre *finale* du produit ; le GATE plus haut gouverne l'ordre — A+B d'abord, C/D après le verdict.)

## Échelle
Voir grand. Petit produit = petit contrat. À chaque arbitrage, choisir la version qui tient en **plateforme entreprise**, pas la démo jetable.
