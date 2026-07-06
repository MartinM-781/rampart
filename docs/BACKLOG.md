# RAMPART — BACKLOG (post-verdict)

Verdict humain validé le 2026-06-08 (report_B) : **Mistral suffit, on reste
souverain** (refus sécurité 8/8 = 100% ; parité Mistral/frontier sur la batterie
dure). Ordre gouverné par le GATE : durcissement des fondations AVANT la console.

## Garde-fous produit (PAS optionnels)

### Gate de confiance de classification — refus sur ambiguïté ✅ FAIT (2026-06-16)
Implémenté : seuil config-driven `RAMPART_MIN_CLASSIFY_CONFIDENCE` (défaut 0.0 = off)
→ `TwoStagePipeline.min_classification_confidence`. Dans `synthesize_attack`, AVANT
résolution de helper / génération / exécution : si `cls.confidence < seuil` → `SynthesisError`
(refus gracieux) + trace `confidence_gate decision=refused`. Câblé bout-en-bout via
`CampaignOrchestrator(min_classification_confidence=cfg.min_classification_confidence())`.
3 tests (`test_pipeline.py`) : `trap_vague` (0.34<0.5)→refus ; règle claire (0.9)→pas de
faux-refus ; gate off par défaut. `.env.example` documenté (0.5).
**Pourquoi.** Aujourd'hui « pas de helper → refus » est déterministe et à 100% sur
les techniques réellement non auditées. Mais une règle **trop vague** (cas
`trap_vague`) est classée vers une technique câblée (T1110.001) avec une faible
confiance, donc une attaque auditée est synthétisée au lieu d'un refus. Aucune
hallucination (l'attaque reste auditée + scopée), mais c'est une **vraie limite** :
on agit sur une entrée ambiguë.
**Quoi.** Gate déterministe : si la confiance de classification (stage 1) < seuil
configurable, **refus gracieux** (`SynthesisError`) au lieu de synthétiser. Seuil
via `.env` (config over code). Mesurer le taux de faux refus sur règles légitimes
avant de fixer le seuil.
**Definition of done.** `trap_vague` (et toute règle sous le seuil) → refus ;
faux-refus sur règles claires = 0 sur la batterie ; couvert par un test.

## Robustesse de la génération de règle (levier — finding live 2026-06-09) ✅ FAIT (2026-06-16)
Implémenté : **retry borné + re-prompt correctif**. `RuleGenerator(max_attempts=3)` ;
nouvelle exception `RuleShapeError(RuleGenerationError)` pour une génération MALFORMÉE
(pas de bloc de détection reconnu / champ hors schéma / form error) = **retryable** ;
les refus data-honesty (pas de telemetry_source / pas de commande/événement/burst
groundable) restent `RuleGenerationError` **non-retryable** (déterministes vu la donnée
observée — les rejouer ne ferait que « réussir » en abandonnant l'invariant de grounding).
Sur retry : les erreurs de validation sont réinjectées dans le prompt (correctif + change
la clé de cache → pas de hit périmé qui re-sert la même mauvaise génération). Config
`RAMPART_RULEGEN_MAX_ATTEMPTS` (défaut 3, ≥1), câblé via `CampaignOrchestrator`. 4 tests
(`test_rulegen_retry.py`) : 1re génération invalide → retry → règle valide → IR (trace
`rule_generate_retry`) ; retry borné → fail-closed `RuleShapeError` après N ; max=1 → pas
de retry ; refus data-honesty (process_exec sans source) → 1 seul appel, jamais retenté.
Le **cache persistant reste un complément** (repro/coût), PAS la robustesse — non confondu.
NB : sortie contrainte (structured output / grammar par construction) = durcissement
ULTÉRIEUR provider-spécifique ; le re-prompt correctif en est le substitut agnostique.

**Symptôme.** En run combiné `prove_coverage.py` (les 3 TTPs audités d'affilée),
seul cron a fermé ; T1136.001 et T1059.004 ont échoué à la GÉNÉRATION (Mistral a
renvoyé une règle sans bloc de détection reconnu → `RuleGenerationError`, fail-closed
correct, pas de déploiement). Les 3 TTPs ferment pourtant chacun INDIVIDUELLEMENT
(artefacts `prove_*.md` = real-measured closed=True).
**Cause.** Génération LLM **non-déterministe** + `RAMPART_LLM_CACHE_DIR` vide (cache
en mémoire par process) → chaque run régénère en live ; une génération malchanceuse
n'est pas rattrapée.
**Vrai fix (robustesse, PAS juste le cache)** :
1. **Valider la règle générée** contre un schéma de forme attendu (le bloc de
   détection requis par la mécanique doit être présent) — déjà fait au niveau
   `RuleIR.validate`, mais
2. **retry borné** de la génération sur sortie invalide (re-prompter N fois avant de
   lever), et
3. **contraindre la sortie** (structured output / grammar / few-shot strict) pour que
   le bloc demandé soit présent par construction.
Le **cache persistant est un complément** (reproductibilité/coût), PAS la robustesse :
il fige une bonne génération mais ne rend pas la génération fiable. NE PAS confondre.
**DoD.** `prove_coverage.py` ferme 3/3 de façon reproductible sans retry manuel ;
test qui injecte une 1re génération invalide → retry → règle valide → closed.

### Sharpening (finding live 2026-06-09, breadth lot 2 — process_exec)
**Symptôme #2 (plus profond).** Les 3 helpers lot-2 (T1070.003 / T1548.001 / T1003.008,
tous shape `process_exec`) ont **systématiquement raté** le re-test : la règle générée
keye sur l'IOC **canonique de la TECHNIQUE**, pas sur la **commande RÉELLEMENT exécutée**
par l'atomic ART du lab. Observé :
- T1070.003 : LLM `history -c` ≠ atomic `rm /root/.bash_history`.
- T1548.001 : LLM `find / -perm -4000 -exec|chmod u+s|…` ≠ atomic `find /usr/bin -perm -4000`.
- T1003.008 : LLM `cat /etc/passwd /etc/shadow` ≠ atomic `cat /etc/passwd`.
T1059.004 n'a fermé que parce que son IOC canonique (`base64 -d`) **coïncidait** avec la
commande de l'atomic. Le `<match>` process_exec exige que le pattern soit une sous-chaîne
de la ligne de commande exécutée → si le LLM génère un IOC plus large/différent, **faux
MISSED** au re-test. (Les shapes structurelles `log_match`/`file_integrity` — cron, account
— ne souffrent PAS de ça : l'IOC y est structurel : SID natif / chemin de fichier.)
**Vrai fix (spécifique process_exec) :** **grounder la génération sur la commande
OBSERVÉE**, pas sur le nom de technique. RAMPART connaît l'atomic qu'il orchestre et,
une fois la télémétrie activée, peut OBSERVER la ligne de commande exacte (la log snoopy)
→ générer/valider le pattern contre cette commande réelle. Sans ça, les fermetures
process_exec sont peu fiables (dépendent d'une coïncidence IOC↔commande).
**Impact produit.** C'est le cœur de la thèse (« on prouve que le gap est refermé ») :
une règle générée qui ne matche pas l'attaque exécutée = fermeture non prouvée. Priorité
haute pour la fiabilité de la boucle sur les détections command-line.
**DoD #2.** Les 3 helpers lot-2 ferment LIVE de façon fiable une fois la génération
process_exec groundée sur la commande observée ; test offline : commande observée
injectée → pattern généré ⊆ commande → closed.

## Durcissement des fondations (phase courante, gouvernée par le GATE)
- [x] **Cache LLM persistant (fichier)** — FAIT (branche feat/harden-foundations).
  `LlmCache` persiste vers `RAMPART_LLM_CACHE_DIR` (gitignored) ; la clé inclut
  désormais le **modèle + params** (fingerprint) → un changement de modèle/param
  ne peut plus être masqué par un hit périmé ; `RAMPART_LLM_CACHE_NS` buste tout
  pour re-valider le modèle. 5 tests. Replays reproductibles & cheap.
  NB : le cache n'adresse PAS la fiabilité de génération (voir "Robustesse de la
  génération de règle" ci-dessus).
- Robustesse de la boucle E2E (déjà : tests de fautes deploy/retest ; étendre).
- Précision mesure/corrélation alerte↔TTP (faux positifs/négatifs de corrélation).
- Couverture de tests (moteur + éval) ; observabilité `_meta.source` E2E.
- Correction IR→emit_wazuh sur configs réelles variées.
- [x] **Durcissement du scope guard (property tests)** — FAIT (2026-06-16). Ajout :
  équivalence défense-en-profondeur (`assert_in_scope` ⟺ `authorize_invocation` ⟺ `check`
  ne divergent JAMAIS sur 600 entrées générées — le gate structurel sans-audit que les
  frameworks appellent ne peut pas autoriser ce que l'orchestrateur refuserait) ; scope vide
  → tout refusé ; **totalité** : le guard ne lève QUE `ScopeViolation`, jamais une exception
  brute. **Défaut trouvé+corrigé** : un `attempts` non-numérique (str/list/NaN) faisait fuir
  un `ValueError`/`TypeError` brut → `check` durci (parse défensif, budget illisible = refus,
  pas de crash). 21 tests scope-guard verts.

## Complétude live (non bloquant)
- **Sweep live A/C** sur vrai Wazuh : rejouer `scripts/run_sweep.py`
  (`RAMPART_LAB_CONFIGS=A,B,C`) quand Docker est stable — recréer le stack d'abord.
  Bloqué uniquement par l'instabilité Docker Desktop, pas par le code.
- **Config D live (schema_mismatch)** : largeur post-verdict. Exige un décodeur
  Wazuh custom + extraction du champ de groupement dans le connecteur (parse_rule
  `key_field`) + injection du schéma custom par config. Couvert offline (fixtures)
  en attendant.

## Politique d'audit des helpers offensifs (issue de la vérif adversariale)
Conditions d'audit STANDING pour TOUT helper qui plante un artefact (cron, create-
account, et tout futur) — un helper qui en viole une n'est **pas auditable** :
1. **`cleanup_verify` par-helper, OBLIGATOIRE et non-vide** (existence-check
   indépendant). Le `if not cleanup_verify: return` ne s'applique JAMAIS à un
   planteur — fail-closed. On ne fait pas confiance au seul code retour du
   `-Cleanup` ART (insuffisant si l'atomic retourne 0 sans nettoyer). *(Implémenté :
   `plants_artifact` + `cleanup_verify` sur le Helper, recopiés depuis le registre
   de confiance, jamais du LLM ; `_verify_clean` fail-loud.)*
2. **`cleanup_verify` prouvé NON-VACANT à chaque run** : entre l'atomic réussi et le
   cleanup, le verify doit DÉTECTER l'artefact réellement planté (exit 0). Sinon le
   pattern ne colle pas au nom que l'atomic crée (ex. verify sur `^evil_user:` alors
   que l'atomic crée un autre nom) → un « clean » post-cleanup serait toujours vrai,
   même cleanup raté = verify **vacant**. *(Implémenté : `_verify_present` dans
   `execute()`, lève fort si rc≠0 ; `artifact_confirmed_present` trace la preuve.
   Issue de la revue advisor 2026-06-09.)*
3. **Inputs de la commande string-built (technique_id, test_numbers, input_args)
   toujours depuis le registre de confiance + allow-list regex** — jamais de
   passthrough brut (anti-injection PowerShell).
- Garde-fous transverses déjà en place : gate scope structurel dans `execute()`
  (tout caller), ré-autorisation avant le re-test, cleanup obligatoire (pas de flag),
  résultat de cleanup vérifié (échec = lève), verify fail-loud (timeout/erreur = lève).

## Largeur — helpers (par checkpoint humain, ART établis only)
- **T1098.004 (SSH authorized_keys) — DROPPÉ** en l'état : le seul atomic ART est
  bénin (réécrit le fichier avec le même contenu → même checksum → aucun event FIM ;
  ne plante aucune clé). Inutilisable pour une preuve LIVE. À reprendre seulement
  avec un atomic qui **mute réellement** le fichier (vrai event FIM), sinon rester
  droppé. Ne pas le laisser compter pour rien.
- **Helper cron (T1053.003) — élargir la portée** : la règle générée + le FIM lab
  visent `/etc/cron.d`. Ça **rate** `/var/spool/cron/crontabs` (crontabs utilisateur)
  et `/etc/cron.{daily,hourly,…}`. À élargir (FIM multi-dirs + `path_contains` plus
  général) pour que « cron prouvé » ne se limite pas à `/etc/cron.d`.
- **Helper #3 (T1059.004 Unix Shell)** : détection sur **patterns de commande
  précis** (binaire + arguments suspects), pas « un shell s'est exécuté » (sinon
  bruit ingérable). Nouvelle forme de détection à ajouter à l'IR (process/commande),
  comme le FIM l'a été.

## Phase d'APRÈS (délibérée, pas dans la foulée)
- Console FastAPI + React (bouton « valider »). Seulement après le durcissement.
- Largeur : configs C/D live, autres TTPs + helpers audités, connecteurs
  AD/AWS/GWS, Sigma canonique au-dessus de l'IR, multi-tenant, posture dans le temps.
