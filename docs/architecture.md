# RAMPART — Architecture cible & plan de première tranche

**Version :** v0 — document de revue
**Date :** 2026-06-05
**Statut :** ✅ Décisions session 1 validées — build slice 1 (cœur moteur « Cortex ») en cours.

> Ce document couvre les 4 livrables attendus de la première session : (a) l'architecture cible, (b) le plan de la première tranche verticale, (c) la structure du repo neuf, (d) le plan de banc Wazuh. Les arbitrages où j'ai un doute sont regroupés en §7. Décisions déjà prises : doc en **français** / code en **anglais** ; **abstraction multi-LLM, Mistral par défaut** ; console **FastAPI + React/Next**.

---

## ✅ Décisions validées — session 1

Les 6 arbitrages de §7 sont **validés**, refinements intégrés (à transcrire en ADRs dans `docs/decisions/`).

1. **Framework slice 1 = Atomic Red Team.** Atomique, rapide, auditable, zéro serveur à monter. Caldera plus tard, quand le Planner enchaînera des TTPs.
2. **Déploiement des règles : closed-loop auto en *lab uniquement* ; human-in-the-loop en prod.** On ne pousse **jamais** une règle auto chez le client (faux positifs / tempête d'alertes) — le RSSI valide. Sécurité **et** argument de vente.
3. **Génération via une représentation interne `RuleIR`, découplée de l'émetteur.** Émetteur slice 1 = **Wazuh natif** : le scénario est une règle de **corrélation/fréquence** (N events / fenêtre), pire cas pour Sigma→Wazuh (`count()` mappe mal vers `<frequency>` / `if_matched_sid` / `same_source_ip`). **Sigma reste la forme canonique cible**, insérée **plus tard** comme couche au-dessus de l'IR — sans réécrire le générateur. *Le Rule Generator produit de l'IR, pas du XML.*
4. **Mistral par défaut + frontier en éval, lancé tôt.** Si Mistral décroche sur la synthèse / génération de règles (raisonnement dur), c'est un risque pour l'histoire souveraine à quantifier vite — c'est précisément le rôle de l'abstraction.
5. **Schema Grounding minimal via la vraie interface.** Après A/B, **prioriser config D (schéma custom) avant C** — c'est elle qui démontre le plus fort le wedge IA.
6. **Mono-tenant data, interfaces tenant-scoped + audit dès J1.** `tenant_id` propagé partout, un seul tenant ; **pas** de machinerie RBAC/vault ce week-end (cut minimal, lié au point 1).

> **Impacts archi :** §2.4 gagne `RuleIR` + émetteurs (`emit_wazuh` en slice 1), le Rule Generator produit de l'IR ; §5 ordre de généralisation **A → B → D → C** ; environnement de build confirmé : **lab Wazuh sur la machine de l'utilisateur** (Docker), **cœur moteur testé offline** (provider LLM déterministe), `MistralProvider` exécuté sur l'hôte.

---

## 0. North Star (auto-contrôle d'ouverture)

> Le seul outil qui ne se contente pas d'attaquer une infra : il **prouve, attaque par attaque, ce que la défense voit ou laisse passer**, et **génère la règle manquante** — en boucle, en continu.
>
> **Acheteur :** RSSI / lead detection engineering. **Wedge :** SIEM-aware (centré gaps de détection) + IA native + souverain EU.

Tout choix ci-dessous est filtré par le test : *« un script déterministe ferait-il aussi bien ? »* Si oui, ce n'est pas de l'IA et on ne le déguise pas en IA. L'IA est concentrée là où le déterminisme échoue : synthèse d'attaque depuis une règle inédite, planification de campagne, analyse de gap, génération de règle, ancrage schéma.

---

## 1. Invariants d'architecture (non négociables)

Ces principes priment sur toute commodité d'implémentation.

- **AI-core, plomberie déterministe.** L'IA = le cerveau (raisonnement). Exécution des scripts, polling SIEM, connecteurs, scheduling, corrélation temporelle, audit, UI = **déterministes et fiables**.
- **SIEM-agnostique dès le départ.** Wazuh n'est qu'un *adapter* derrière une interface `SiemConnector`. Aucune logique métier ne dépend de Wazuh.
- **Multi-tenant dès le départ.** Isolation tenant au niveau données, secrets, scope, schéma et exécution. La démo est mono-tenant mais passe par les mêmes interfaces tenant-scoped.
- **Souveraineté = abstraction LLM.** Tout appel LLM passe par `LlmProvider`. Mistral (EU) par défaut ; provider swappable ; caching et traçage uniformes.
- **Frameworks établis only.** On orchestre Caldera, Atomic Red Team, TTPs MITRE ATT&CK connues. **Jamais** d'exploit, malware ou technique d'évasion maison. C'est à la fois la sécurité juridique, la crédibilité CAC 40 **et** la différenciation vs un attack-runner.
- **Scope, autorisation, audit = features produit**, pas des options. Toute action est vérifiée contre le scope et journalisée.
- **Lab only.** Cibles uniquement dans un lab qu'on possède. Aucune connexion sortante non autorisée, aucune exfiltration hors lab.
- **Clean-room IP.** Repo neuf, reconstruit de zéro. Aucune lecture ni fork d'un ancien code propriétaire — on réimplémente uniquement les *patterns* d'architecture. Artefacts de démo suffixés `__DEMO` / `__SAMPLE`. Aucun artefact spécifique à un client.

---

## 2. Architecture cible

### 2.1 Vue en plans

```mermaid
flowchart TB
  subgraph CP[Control plane]
    UI[Console web React/Next<br/>bouton « valider », scope, rapports, heatmap]
    API[API FastAPI<br/>authN/Z · isolation tenant · audit]
  end

  subgraph ORCH[Orchestration plane]
    ORC[Campaign Orchestrator<br/>state machine de la boucle]
    SCOPE[Scope & Authorization Guard<br/>déterministe]
    SCHED[Scheduler<br/>validation continue]
  end

  subgraph CORTEX[AI Engine — « Cortex » · le cerveau]
    SYN[Attack Synthesizer]
    PLAN[Campaign Planner]
    GAP[Gap Analyzer]
    RGEN[Rule Generator]
    GRND[Schema Grounding]
    PIPE[(Pipeline 2 étapes<br/>+ couche déterministe)]
    HREG[(Helper Registry<br/>discriminant platform × attack_type)]
    LLM[(LlmProvider abstraction<br/>Mistral défaut · cache SHA-256)]
  end

  subgraph EXEC[Execution plane]
    EX[Attack Executor]
    FA[Framework Adapters<br/>Caldera · Atomic Red Team]
  end

  subgraph MEAS[Measurement plane · SIEM-agnostique]
    SC[SiemConnector ABC]
    WZ[Wazuh adapter]
    COR[Detection Correlator<br/>seen / partial / missed]
  end

  subgraph REP[Reporting plane]
    RB[Defensibility Report Builder<br/>heatmap · posture dans le temps]
    REM[Remediation Engine]
  end

  subgraph X[Cross-cutting]
    TEN[Multi-tenancy]
    AUD[Audit log append-only]
    VAULT[Secrets vault / tenant]
  end

  LAB[(Lab containers<br/>cibles possédées)]

  UI-->API-->ORC
  ORC-->SCOPE
  ORC-->SYN & PLAN
  SYN & PLAN-->PIPE-->HREG
  PIPE-->LLM
  ORC-->EX-->FA-->LAB
  SC-->WZ-->LAB
  EX-->COR
  SC-->COR-->GAP-->RGEN-->GRND
  RGEN-->WZ
  COR-->RB-->REM-->UI
  X-.-CP & ORCH & CORTEX & EXEC & MEAS & REP
```

### 2.2 Composants (responsabilités)

**Control plane** — *Console* (React/Next) : déclenchement « valider » depuis le SOC, gestion du scope, lecture des rapports et heatmaps. *API* (FastAPI) : authentification, RBAC, isolation tenant, point d'entrée du journal d'audit.

**Orchestration plane** — *Campaign Orchestrator* : pilote la machine à états de la boucle (§2.5). *Scope & Authorization Guard* : **déterministe**, vérifie chaque action contre les assets autorisés, fenêtres horaires et actions interdites — refuse avant exécution. *Scheduler* : re-validation périodique/continue (le « en continu » de la North Star).

**AI Engine « Cortex »** — le cerveau, détaillé en §2.3. Cinq capacités IA (Synthesizer, Planner, Gap Analyzer, Rule Generator, Grounding) construites sur un **socle commun** : pipeline 2 étapes + couche déterministe, helper registry, abstraction+cache LLM.

**Execution plane** — *Attack Executor* : exécute la campagne synthétisée, bornée au scope. *Framework Adapters* : Caldera et Atomic Red Team derrière une interface `AttackFramework`. **Aucune** exécution hors des helpers audités.

**Measurement plane (SIEM-agnostique)** — *SiemConnector* (interface) + *Wazuh adapter* (démo) : accès **lecture** aux alertes, aux règles et au schéma de logs. *Detection Correlator* : corrèle TTPs exécutées (timestamp, host, technique) ↔ alertes SIEM → verdict par TTP : **seen / partial / missed**. Corrélation déterministe ; bascule sur le Gap Analyzer (IA) quand `partial`/`missed`.

**Reporting plane** — *Defensibility Report Builder* : matrice par TTP, **heatmap de couverture prouvée**, chemins passés sous le radar, remédiation priorisée, évolution de la posture dans le temps. *Remediation Engine* : règles générées + durcissement infra, suivi des re-tests.

**Cross-cutting** — *Multi-tenancy*, *Audit log* append-only (qui / quoi / quand / décision de scope / IA vs déterministe), *Secrets vault* par tenant.

### 2.3 Le moteur IA « Cortex » (réimplémentation du blueprint)

Chaque capacité IA suit le **même patron en deux étapes LLM avec couche déterministe intermédiaire** :

```mermaid
flowchart LR
  IN[Entrée<br/>ex. règle Wazuh/Sigma inédite] --> C{Étape 1 — LLM<br/>CLASSIFICATION}
  C --> M[Couche déterministe<br/>regex · force-mappings · normalisation<br/>→ ATT&CK ID, résolution helper]
  M --> G{Étape 2 — LLM<br/>GÉNÉRATION contrainte}
  G --> V[Validation signatures helper<br/>anti-hallucination]
  V -->|valide| OUT[Artefact<br/>invocation d'attaque OU règle de détection]
  V -->|invalide| FB[Repli déterministe / rejet]
  C -.->|_meta.source| TR[(Trace)]
  M -.->|_meta.source| TR
  G -.->|_meta.source| TR
```

Propriétés clés (toutes issues du blueprint à reproduire proprement) :

- **Pipeline 2 étapes (classification → génération)** avec **couche déterministe au milieu** (regex / force-mappings) qui normalise la classification, ancre sur les IDs ATT&CK et résout le bon helper. C'est la couche auditable entre deux appels LLM.
- **Un helper par famille technique** (pas un par règle). Chaque helper porte un **discriminant `(platform, attack_type)`** pour éviter les collisions de nommage. Les helpers encapsulent des capacités de frameworks établis (ability Caldera, test ART, TTP ATT&CK connue).
- **LLM-first avec branches de repli déterministes** : si le LLM échoue/hallucine, on retombe sur des règles déterministes ou un rejet explicite.
- **Anti-hallucination par vérification des signatures** : le LLM ne peut émettre que des appels vers des helpers **existants et audités** ; tout appel hors-registre est rejeté avant exécution.
- **Observabilité `_meta.source`** : chaque décision est estampillée `llm | deterministic | cache | fallback`. Trace complète par campagne.
- **Cache LLM keyé** par `SHA-256(prompt + model + params)` → reproductibilité, rejeu déterministe, contrôle des coûts.
- **Abstraction `LlmProvider`** : Mistral par défaut (EU) ; provider de frontier câblé derrière la même interface pour l'éval qualité ; caching et traçage centralisés.

> **Pourquoi c'est de l'IA et pas de la plomberie :** synthétiser l'attaque qui doit déclencher une règle *jamais vue*, expliquer *pourquoi* un SIEM n'a pas firé, et écrire la règle manquante *ancrée sur le schéma du client* — aucun de ces trois ne se réduit à un script déterministe. Le reste (exécution, polling, corrélation temporelle) reste déterministe par conception.

### 2.4 Contrats / interfaces clés

Ce sont ces interfaces qui rendent le produit **SIEM-agnostique** et **multi-tenant** par construction (signatures indicatives, à figer à l'implémentation) :

- **`SiemConnector`** (ABC) — `fetch_alerts(window, host_filter) -> list[Alert]` · `fetch_rules() -> list[DetectionRule]` · `fetch_schema() -> LogSchema` · `deploy_rule(rule) -> DeployResult`. → `WazuhConnector` en premier ; Splunk / Sentinel / Elastic ensuite.
- **`AttackFramework`** (ABC) — `list_abilities() -> list[Ability]` · `execute(ability, params, target, scope) -> ExecutionResult`. → adapters Caldera et ART.
- **`InfraConnector`** (ABC) — `enumerate_assets() -> InfraModel`. → cloud / AD en cible ; **inventaire de lab statique** pour la démo.
- **`LlmProvider`** (ABC) — `classify(prompt, schema) -> Structured` · `generate(prompt, constraints) -> Output`. → `MistralProvider` ; frontier en éval.
- **`Helper`** — entrée de registre : discriminant `(platform, attack_type)` + signature typée des paramètres. Une famille technique = un helper.
- **`Tenant` context** — propagé à chaque appel : isolation données/secrets/scope/schéma.

### 2.5 Machine à états de la boucle de validation

```mermaid
stateDiagram-v2
  [*] --> SCOPED: clic « valider » + scope validé
  SCOPED --> PLANNED: Campaign Planner (chaîne de TTPs)
  PLANNED --> SYNTHESIZED: Attack Synthesizer (par TTP)
  SYNTHESIZED --> EXECUTED: Executor (lab, borné au scope)
  EXECUTED --> MEASURED: Correlator (alertes SIEM)
  MEASURED --> REPORTED: si SEEN sur toutes les TTPs
  MEASURED --> GAP_ANALYZED: si MISSED / PARTIAL
  GAP_ANALYZED --> RULE_GENERATED: Rule Generator (ancré schéma)
  RULE_GENERATED --> RULE_DEPLOYED: deploy_rule() vers SIEM
  RULE_DEPLOYED --> RETESTED: re-exécution de la TTP
  RETESTED --> MEASURED: re-mesure (firé ?)
  REPORTED --> [*]
```

Chaque transition écrit dans le **journal d'audit** et estampille `_meta.source`. La boucle ne se termine (`REPORTED`) que lorsque chaque gap traité a été re-testé.

---

## 3. Première tranche verticale (slice 1)

**Objectif :** une tranche **fine mais de bout en bout** qui exerce *tous* les plans et le cœur IA, sur **1 config Wazuh**, avant de généraliser.

**Scénario retenu :** `T1110.001 — Brute Force: Password Guessing` contre un conteneur Linux/SSH du lab surveillé par Wazuh. Choisi car : TTP simple, sûre, bornable (N tentatives), couverte par le ruleset Wazuh par défaut (rules sshd 5710/5712/5760…), et permet de **fabriquer un gap propre** en neutralisant la règle.

**Déroulé end-to-end :**

1. **Input** : 1 règle Wazuh (corrélation brute-force sshd) + scope `{ host: lab-ssh-01, window, max_attempts }`.
2. **Synthèse** : Cortex classifie la règle → `(linux, credential_access/brute_force, T1110.001)` → couche déterministe → helper `linux.credential_access.ssh_password_guessing` (wrappe un test ART / ability Caldera), paramètres bornés.
3. **Exécution** : Executor lance le helper contre `lab-ssh-01`, dans le scope.
4. **Mesure** : `WazuhConnector.fetch_alerts(window, host)` → Correlator → verdict **seen** (config A).
5. **Gap** : sur la config B (règle neutralisée), verdict **missed** → Gap Analyzer explique *« règle de corrélation absente / niveau sous le seuil d'alerte »*.
6. **Règle générée** : Rule Generator produit la règle de détection **ancrée sur le format de log réel** du conteneur → `deploy_rule()` vers le manager Wazuh.
7. **Re-test** : re-exécution → re-mesure → **seen**.
8. **Mini-rapport** : carte de défendabilité 1-TTP (percé ? × seen/partial/missed), trace `_meta.source`, extrait du journal d'audit.

**Réel vs stubbé en slice 1 :**

| Plan | Slice 1 |
|---|---|
| Tenancy | mono-tenant, **mais via les interfaces tenant-scoped** |
| SIEM | Wazuh adapter réel (1 connecteur) |
| Framework | 1 adapter réel (ART **ou** Caldera — cf. §7) |
| Infra connector | inventaire de lab **statique** (cloud/AD stubbés) |
| Cortex | Synthesizer + Gap Analyzer + Rule Generator réels ; Planner minimal (1 TTP) |
| Console | un bouton « valider » + mini-rapport (JSON/HTML) |
| Audit / `_meta.source` / cache | **réels dès la slice 1** |

**Done de la slice :** la boucle `règle → synthèse → exécution → mesure → gap → règle → re-test → rapport` tourne en live sur config A **et** config B, avec audit complet et traçage source. (« Ça marche sur un cas » n'est pas « c'est fini » → on enchaîne sur le multi-config en §5.)

---

## 4. Structure du repo neuf

Mono-repo clean-room, reconstruit de zéro : aucun code/artefact client, aucun ancien code propriétaire. Conventions `__DEMO` / `__SAMPLE` uniquement.

```
rampart/
├── README.md
├── pyproject.toml
├── docker-compose.yml            # lab Wazuh + cibles + app
├── .env.example
├── docs/
│   ├── architecture.md           # CE document
│   ├── decisions/                # ADRs (1 fichier par décision)
│   └── bench/                    # matrice des configs Wazuh
├── engine/                       # le cerveau Python (package installable)
│   └── rampart_engine/
│       ├── core/                 # domain models, state machine, _meta tracing
│       ├── llm/                  # LlmProvider ABC, MistralProvider, cache SHA-256
│       ├── pipeline/             # pipeline 2 étapes + couche déterministe
│       ├── helpers/              # 1 helper / famille — discriminant (platform, attack_type)
│       │   └── registry.py
│       ├── synth/                # Attack Synthesizer
│       ├── planner/              # Campaign Planner
│       ├── gaps/                 # Gap Analyzer
│       ├── rulegen/              # Rule Generator
│       ├── grounding/            # ancrage schéma client
│       ├── siem/                 # SiemConnector ABC + wazuh/
│       ├── frameworks/           # AttackFramework ABC + caldera/ + atomic_red_team/
│       ├── infra/                # InfraConnector ABC + lab_inventory
│       ├── measure/              # Detection Correlator
│       ├── report/               # Defensibility Report Builder
│       ├── scope/                # Scope & Authorization Guard
│       └── audit/                # journal append-only
├── api/                          # control plane FastAPI
│   └── rampart_api/
│       ├── main.py
│       ├── routers/              # campaigns, scope, reports, tenants
│       └── auth/                 # RBAC, isolation tenant
├── console/                      # web console React/Next
├── bench/                        # banc d'essai (cf. §5)
│   ├── wazuh/
│   │   ├── config_A_baseline/
│   │   ├── config_B_missing_rule/
│   │   ├── config_C_high_threshold/
│   │   └── config_D_custom_schema/
│   ├── targets/                  # conteneurs cibles (Linux/SSH, AD plus tard)
│   └── scenarios/                # scénarios __DEMO / __SAMPLE
├── tests/
└── scripts/                      # lab up/down, seed, eval
```

**Conventions :** chaque décision d'archi = un ADR dans `docs/decisions/`. Tout artefact de démo est suffixé `__DEMO`/`__SAMPLE`. Frontière nette engine (domaine) / api (transport) / console (présentation).

---

## 5. Plan de banc Wazuh (≥ 3 configs distinctes)

Le produit doit prouver que la **mesure de gaps tient sur des configs réelles différentes** — pas sur un seul cas heureux. Chaque config doit produire un rapport **différent et correct**. Lab en conteneurs, possédé.

| Config | Nature du gap | Comportement attendu RAMPART | Ce que ça prouve |
|---|---|---|---|
| **A — Baseline** | aucune (ruleset par défaut, decoders standard) | majorité **seen** ; peu/pas de règles générées | la mesure ne crée pas de faux gaps |
| **B — Règle absente** | règle de corrélation retirée/désactivée | TTP **missed** → Gap = « règle absente » → règle générée → re-test **seen** | la boucle gap→règle→re-test ferme un trou réel |
| **C — Seuil trop haut** | règle présente mais fréquence/niveau relevé (attaque low-and-slow passe) | **partial/missed** → Gap = « seuil/fréquence » → remédiation = **tuning**, pas ajout | le diagnostic distingue *absence* vs *réglage* |
| **D — Decoder/schéma custom** | format de log custom + decoder maison, noms de champs différents | trous dus au mismatch → règles générées **ancrées sur le schéma client** | le **Schema Grounding** marche sur des conventions de logs réelles |

Trois configs suffisent pour la Definition of Done ; la quatrième (D) est ce qui démontre le plus fort le wedge IA (ancrage schéma). Cibles : conteneur Linux/SSH pour la slice 1 ; extension Windows/AD et mock cloud ensuite.

---

## 6. Couverture de la Definition of Done

| Exigence DoD | Où c'est traité |
|---|---|
| Multi-tenant & SIEM-agnostique dès le départ | §1, §2.4 (interfaces), §3 (slice via interfaces) |
| Moteur IA démontrable en live (synthèse / gap / règle) | §2.3, §3 (slice end-to-end) |
| Bout-en-bout sur ≥ 3 configs Wazuh distinctes | §5 (4 configs) |
| Observabilité `_meta.source`, reproductibilité, audit complet | §2.3, §2.5, §4 (`audit/`) |
| « Ça marche sur un cas » ≠ « fini » | §3 (slice puis généralisation §5) |

---

## 7. Décisions ouvertes (à valider avant d'aller en profondeur)

Mes choix par défaut sont indiqués ; je veux ton arbitrage avant d'implémenter.

1. **Framework primaire pour la slice 1** — *Défaut proposé :* **Atomic Red Team** (tests atomiques, rapides, parfaits pour 1 TTP et l'audit), puis **Caldera** quand le Campaign Planner enchaînera des TTPs. → OK pour démarrer ART ?
2. **Déploiement des règles générées en re-test** — *Défaut proposé :* **closed-loop auto** dans le lab (déploiement vers Wazuh + re-test automatique) pour démontrer la boucle ; en production, **gate human-in-the-loop** (validation RSSI). → OK pour l'auto-déploiement *en lab seulement* ?
3. **Format des règles générées** — *Défaut proposé :* générer en **Sigma** (forme canonique SIEM-agnostique) puis **compiler vers Wazuh**. Plus de travail, mais renforce le wedge « SIEM-agnostique » et évite de coupler la génération à Wazuh. Alternative : XML Wazuh natif direct (plus simple, moins stratégique). → on part sur Sigma→Wazuh ?
4. **Frontier LLM en éval** — *Défaut proposé :* Mistral par défaut (ton choix) **+** un provider frontier câblé derrière `LlmProvider` **pour l'éval qualité uniquement** (jamais en chemin de prod par défaut). → OK ?
5. **Périmètre du Schema Grounding en slice 1** — *Défaut proposé :* minimal (champs `auth.log`/SSH) mais via la **vraie** interface de grounding, pour généraliser ensuite (config D). → OK ?
6. **Profondeur multi-tenant en slice 1** — *Défaut proposé :* données mono-tenant, mais **tout passe par les interfaces tenant-scoped + audit** dès le jour 1. → OK ?

---

## 8. Auto-contrôle Anti-Spec

Vérification que l'archi ne dérive vers aucun anti-pattern interdit :

| Anti-pattern interdit | Pourquoi RAMPART n'y tombe pas |
|---|---|
| Attack-runner / biblio type Atomic Red Team | ART/Caldera sont **orchestrés** sous la mesure de gaps ; le livrable est un **rapport de défendabilité + règle générée**, pas une exécution d'attaques |
| Pentest one-shot | Boucle **continue** (Scheduler, posture dans le temps), pas une prestation jetable |
| Wrapper Caldera + chatbot | Le cœur est un **moteur IA structuré** (pipeline 2 étapes, helpers audités, anti-hallucination), pas un chat par-dessus Caldera |
| Plomberie sans IA déguisée en IA | IA réservée à synthèse/gap/règle/grounding ; tout le reste **assumé déterministe** (test §0 appliqué partout) |
| Produit mono-config / mono-client | **Multi-tenant + SIEM-agnostique** par interfaces ; **≥ 3 configs Wazuh** prouvées (§5) |
| Exploit / malware / évasion maison | **Frameworks établis only** ; le LLM ne peut appeler que des **helpers existants audités** |

---

## 9. Prochaine étape

Sur ta validation de ce document (et de §7), j'implémente la **slice 1 sur la config A** (boucle complète end-to-end), puis je **généralise à la config B** (premier gap → règle → re-test), avant d'étendre aux configs C et D. Je relirai North Star + Anti-Spec à chaque jalon et te surfacerai tout nouvel arbitrage.
