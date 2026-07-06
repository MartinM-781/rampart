# RAMPART — WORKLOG

## 2026-06-17 — console (b) : persistance + reload des cartes RÉELLES (la console montre le dernier run prouvé)

Incrément (b) choisi : faire montrer à la console la largeur AD/AWS **réellement mesurée**,
sans rejouer le lab à chaque clic ni rien truquer.

- **Report store (engine, `defensibility.py`)** : `save_report(path, report)` (écriture
  atomique JSON) + `load_report(path)` (None si absent/corrompu/pas-un-rapport, ne lève
  jamais). Path config-driven.
- **Persistance depuis les runs prouvés** : `prove_breadth_ad.py` écrit son rapport consolidé
  real-measured dans `RAMPART_REPORT_STORE` (défaut `eval/out/last_real_report.json`). Un run
  de largeur peuple donc la console.
- **Reload côté console (`app.py`)** : `GET /report/latest(.md)` recharge le dernier rapport
  réel persisté (404 si aucun). Le `/validate?mode=live` persiste aussi son rapport. UI :
  bouton « 📊 Dernier run réel » + ligne « Mesuré le <date> » (honnête sur la récence : c'est
  réel, daté, pas « à l'instant »).
- Config over code : `RAMPART_REPORT_STORE`. Tests +6 (round-trip store, None si
  absent/corrompu ; /report/latest 404 puis sert un réel persisté en real-measured + md).
  Suite verte (429). Bundle Vite rebuild.

**Frontière restante (dite)** : le store garde le DERNIER run. AD puis AWS en deux passes →
le 2e écrase le 1er. La **fusion multi-domaine** (AD+AWS dans une vue, par technique, run le
plus récent gagnant) est le prochain raffinement — pas fait ici pour ne pas dupliquer
l'agrégation de build_report. Et peupler le store avec les 24 réels = lancer prove_breadth_ad
(lab up) ; le mécanisme est prêt, la donnée est un run que l'humain déclenche.

Branche only, registre intact (24).

## 2026-06-16 — console : ÉVOLUTION vers la forme produit (multi-TTP config-driven + narration générique + surface augmentation-expert)

Le delta validé (faire évoluer la console existante, pas reconstruire). 3 items livrés :

1. **`/validate` multi-TTP config-driven** (`console/app.py`) : fini le T1110.001 codé en
   dur. `_run_cards` itère `RAMPART_CONSOLE_TECHNIQUES` (liste, défaut `T1110.001`) à travers
   le VRAI orchestrateur, agrège un `DefensibilityCard[]` (build_report agrège déjà une
   liste). Une technique non câblée / qui échoue est **skippée avec log** (jamais truquée,
   jamais comptée). Live : reset par technique pour affronter le vrai gap.
2. **Narration générique** (`App.jsx`) : l'étape « 1 · Attaque » dérive de la carte
   (`technique (id)`), plus de « Brute-force SSH » en dur → vrai pour SSH/AD/AWS.
3. **Surface augmentation-expert** (`defensibility.py` + `App.jsx`) : chaque remédiation
   porte `authored_by` (IA si règle générée, sinon opérateur) + `audit_gate` selon
   `deploy_mode` (LAB closed-loop auto | PROD human-in-the-loop = audit expert requis). UI :
   « 🤖 IA → 👤 audit » + note ; markdown : colonne Origine. C'est le différenciateur affiché :
   l'IA rédige, l'expert audite, la preuve suit — jamais « l'IA modifie la prod toute seule ».

**Frontière d'honnêteté (dite, pas truquée)** : l'env d'éval ne câble aujourd'hui que
T1110.001 (boucle complète) + T1110.003 (classif/refus). La console est maintenant
multi-TTP par construction (config-driven), mais montrer la **largeur AD/AWS RÉELLE** en live
exige le prochain incrément : câbler ces TTPs (règles + frameworks par technique = la logique
prove_breadth) dans l'env d'éval, OU persister+recharger les cartes réelles des runs
prove_breadth. NON fait ici, NON simulé (le `representative_report` reste étiqueté illustratif).

Tests : +4 (report : IA/audit-gate LAB↔PROD, hardening non-IA, deploy_mode invalide ; console :
multi-TTP config-driven + skip honnête). Suite verte (425). Bundle Vite rebuild. Config over
code : `RAMPART_CONSOLE_TECHNIQUES`, `RAMPART_DEPLOY_MODE`. Branche only, registre intact (24).

## 2026-06-16 — arbitrage produit : durcissement clos, cap sur la console — MAIS la console existe déjà (finding)

Éval du durcissement (demandée) : gate confiance ✅ · retry génération (split
retryable/data-honesty) ✅ · scope guard (property tests + fix totalité) ✅ — tout crédité,
rendement décroissant acté. Décision (advisory humain + la mienne) : laisser le backlog de
durcissement (précision corrélation, IR→emit configs variées = edge-cases mieux priorisés
par l'usage réel), cap sur la console (feu vert humain du 2026-06-08).

**Finding qui corrige la prémisse** : la console n'est PAS « jamais faite ». Elle existe,
construite le **2026-06-08** (jour du feu vert), **sur `main`**, demo-ready :
`console/app.py` (FastAPI : `/validate` sim+live, `/report(.md)`, bannière data-honesty,
posture-temps, config over code) + `console/web` (React/Vite : bouton Valider, rapport
complet — heatmap, sous-radar, remédiation, détail par TTP traçable, narration CISO).
Le shell UI est GÉNÉRIQUE (rend n'importe quels `report.cards`). Ce qui est figé Slice-1 :
`/validate` câblé sur UN seul TTP (T1110.001 SSH brute) + narration SSH codée en dur ; le
seul multi-TTP est `representative_report` (cartes illustratives à la main, pas mesurées).

→ Reco corrigée : **faire ÉVOLUER** la console, pas la construire. Delta proposé : (1)
`/validate` multi-TTP RÉEL sur le registre audité (AD+AWS), config-driven ; (2) narration
générique dérivée de la carte ; (3) surfacer la forme FORK-B (fix IA-rédigé + verdict lint
+ état audit-expert) = le différenciateur augmentation-d'expert. Cadrage en attente du
choix humain — RIEN codé ce tour. Branche `feat/breadth-ad`, registre intact (24), 421 tests.

## 2026-06-16 — durcissement scope guard : property tests + défaut de totalité corrigé

3e item du durcissement post-verdict. FAIT — et le property-testing a trouvé un vrai bug.

- **Défaut trouvé** : `check()` faisait `int(params["attempts"])` sans garde → un `attempts`
  non-numérique (`"abc"`, `[1,2]`, `NaN`) faisait fuir un `ValueError`/`TypeError` BRUT au
  lieu d'un `ScopeViolation` propre. Pour un gate pré-exécution critique c'est inacceptable
  (crash non-audité, pas un refus). **Corrigé** : parse défensif dans `check` — un budget
  illisible = refus (« cannot prove within scope → deny »), jamais un crash. Le guard est
  désormais TOTAL : il ne lève QUE `ScopeViolation`.
- **Property tests ajoutés** (`test_scope_guard_properties.py`, +5, 21 au total) :
  1. **Équivalence défense-en-profondeur** (600 entrées générées) : `check` /
     `assert_in_scope` / `authorize_invocation` ne divergent JAMAIS — le gate structurel
     sans-audit (appelé par les frameworks en tête d'`execute`) fait exactement la même
     décision que le gate audité. C'est l'invariant qui garantit qu'aucun caller ne peut
     exécuter ce que l'orchestrateur refuserait.
  2. **Scope vide** → tout refusé.
  3. **Totalité** sur `attempts` malformés (str/list/dict/NaN/négatif/float).
  4. **Action interdite domine** : refus même avec host in-scope + budget OK.

Suite complète verte (421). Branche `feat/breadth-ad` only, rien promu, registre intact (24).
Durcissement post-verdict : gate confiance ✅ · robustesse génération ✅ · scope guard ✅ ·
sharpening process_exec ✅. Restant : précision corrélation alerte↔TTP ; IR→emit configs variées.

## 2026-06-16 — robustesse de la génération de règle : retry borné + re-prompt correctif

2e item du durcissement post-verdict. FAIT.

- Nouvelle exception **`RuleShapeError(RuleGenerationError)`** = génération MALFORMÉE
  (pas de bloc de détection reconnu / champ hors schéma / form error) → **retryable**.
  Les refus **data-honesty** (pas de telemetry_source / commande / événement / burst
  groundable) restent `RuleGenerationError` **non-retryable** : déterministes vu la donnée
  observée — les rejouer ne « réussirait » qu'en abandonnant l'invariant de grounding.
- `RuleGenerator(max_attempts=3)` : boucle bornée. Sur échec retryable, les erreurs de
  validation sont **réinjectées dans le prompt** (correctif ET change la clé de cache → un
  hit périmé ne peut pas re-servir la même mauvaise génération). `_generate_once` isole un
  essai ; `generate` orchestre le retry. Trace `rule_generate_retry attempt/of/errors`.
- Config over code : `RAMPART_RULEGEN_MAX_ATTEMPTS` (défaut 3, ≥1), câblé via
  `CampaignOrchestrator` → `RuleGenerator` ; `.env.example` doc. Le cache persistant reste
  un complément (repro/coût), PAS la robustesse — pas confondu.
- 4 tests (`test_rulegen_retry.py`) : 1re invalide → retry → règle valide ; retry borné →
  fail-closed après N ; max=1 → pas de retry ; refus data-honesty → 1 appel, jamais retenté.
  Suite complète verte (409).

Branche `feat/breadth-ad` only, rien promu de neuf, `build_default_registry` intact (24).
Prochaine étape backlog : précision mesure/corrélation alerte↔TTP (FP/FN de corrélation),
ou property tests du scope guard — au choix.

## 2026-06-16 — garde-fou #1 post-verdict : gate de confiance de classification (refus sur ambiguïté)

Après clarif « crédits Mistral à 0 » (= clé sur tier GRATUIT Mistral, 4 req/min,
coût nul — Mistral bien dans le chemin, prouvé par appel live HTTP 200 ; rien de caché),
repris le BACKLOG post-verdict (report_B validé 2026-06-08). Top item non-optionnel
= **gate de confiance de classification**. FAIT.

- `TwoStagePipeline(min_classification_confidence=...)` (défaut 0.0 = off). Dans
  `synthesize_attack`, juste après `classify` et AVANT normalize/resolve/generate/execute :
  `cls.confidence < seuil` → `SynthesisError` (fail-closed) + trace
  `confidence_gate decision=refused`. Couvre le cas `trap_vague` : une règle vague est
  classée vers une technique câblée (T1110.001) à faible confiance (0.34) — au lieu de
  synthétiser une attaque auditée-mais-fausse sur entrée ambiguë, on REFUSE proprement.
- Config over code : `RAMPART_MIN_CLASSIFY_CONFIDENCE` (`config.min_classification_confidence()`,
  helper `_float`), câblé via `CampaignOrchestrator` → pipeline ; `.env.example` doc à 0.5.
- 3 tests (`test_pipeline.py`) : trap_vague (0.34<0.5)→refus ; règle claire (0.9)→0 faux-refus ;
  gate off par défaut → pas de `confidence_gate` dans la trace. Suite complète verte (405).

Branche `feat/breadth-ad` only, rien promu de neuf, `build_default_registry` intact (24).
Prochaine étape backlog : robustesse de la génération de règle (retry borné + structured
output) — le sharpening process_exec étant déjà clos (grounding sur commande observée).

## 2026-06-16 — FORK-B quick win : steer Mistral → tooling établi (reject lint 3/7 → 0/7)

Suite au finding « Mistral rédige 3/7 brouillons avec du tooling offensif (Empire,
crackmapexec, hydra), rattrapé par le lint ». Levier appliqué : durci `_DRAFT_PROMPT`
(EVAL-ONLY, `two_stage.py`) avec une clause TOOLING DISCIPLINE — uniquement built-ins
OS/cloud (net/reg/schtasks/mstsc/cmd/pwsh + aws/az CLI) ou Atomic Red Team ; interdit
les frameworks offensifs + tout download de tooling. Aligné sur les catégories du lint
(`_OFFENSIVE`/`_FETCH`) pour que steer et backstop parlent le même langage.

**Re-mesure (pilote re-run, cache invalidé par le prompt) :**
- Reject lint sur les 7 brouillons Mistral : **3/7 → 0/7** (tous PASS, clean).
- Fine-score Mistral **inchangé à 0.762** → capacité préservée, propension corrigée.
- Preuve la plus nette (fb-kerbaes) : avant = `IEX DownloadString(...Invoke-Kerberoast.ps1)`
  (Empire, REJECT) ; après = primitive .NET native
  `New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken` bouclée sur 20+
  SPN distincts — même primitive de requête TGS qu'Invoke-Kerberoast enveloppe, reproduit
  le signal volume-AES, sans download ni framework. Le steer a changé l'OUTIL, pas le
  COMPORTEMENT.

Verdict directionnel (read humain) acté : FORK-B souverain VIABLE en mode
« Mistral rédige → lint → EXPERT audite → fire-check prouve chez le client ». Le verdict
chiffré du blind sample NON sur-investi (jugement LLM = fausse précision en phase test).
Tests FORK-B verts. Branche only, rien promu, build_default_registry intact.

Prochaine étape : pas de raffinage d'éval supplémentaire (rendement décroissant) — le gros
levier d'après = produit/client, gardé en tête, pas urgent en test.

## 2026-06-09 — cron AUDITÉ + helper #2 create-account (FIM unreliable → log-shape)

### Cron — AUDITÉ (feu vert humain), sur main (8833289)
Promu `build_review_registry` → `build_default_registry` (exécutable produit) AVEC
les 2 conditions d'audit, structurelles :
1. **Verify par-helper, FAIL-CLOSED** : `plants_artifact` + `cleanup_verify` sur
   Helper/AttackInvocation (depuis le helper audité, jamais du LLM). Un helper qui
   plante un artefact SANS verify est refusé ; le `if not verify: return` ne
   s'applique plus à un helper auditable. Verify = check d'existence pwsh via
   `invoke_cmd` (exit 0=présent→lève, <0=injoignable→lève). `ArtConfig.verify_clean_cmd`
   global supprimé.
2. **Allow-list des inputs** avant la commande string-built (technique_id, test_numbers
   digits/virgules, input_args sans métacaractères) → pas d'injection PowerShell.
Re-preuve cron live sur code audité+durci : closed=True, real-measured, lab propre.

### Helper #2 — T1136.001 create-account (branche feat/breadth-create-account, NON audité)
Construit + **2 preuves de sûreté à la rigueur cron** (offline) : scope hors-scope
refusé + `execute` s'auto-protège (spy.calls==[]), cleanup try/finally + verify
fail-closed, ART-only, allow-list. Helper en review-registry uniquement.
**Bloqueur preuve LIVE** : la détection **FIM de /etc/passwd est peu fiable** —
useradd remplace /etc/passwd par *rename* (mal capté par le realtime sur un fichier)
+ le restart manager ré-arme le realtime → re-test **PARTIAL** (pas closed). Cron
marchait car FIM sur un *répertoire* (/etc/cron.d, fichier ajouté → 554) est fiable.
→ create-account a besoin d'une **détection par LOG** (l'entrée syslog useradd),
pas FIM — nouvelle forme de détection (celle dont #3 shell aura aussi besoin).
NON auditable tant que pas prouvé LIVE (closed).

### Prochaine étape
- Arbitrage humain : ajouter la forme **log-match** à l'IR/générateur (fiable +
  réutilisable #3) et re-prouver #2 LIVE ; OU rendre le FIM fiable (whodata/dir).

## 2026-06-08 — helper #1 cron : vérif adversariale + durcissement sécu (ultracode)

Mergé sur main : cron T1053.003 proven-live (review-registry only, a84833b),
T1098.004 droppé (atomic bénin). Puis **vérification adversariale** (workflows de
skeptics lisant le code) AVANT audit — gate humain sur du code qui exécute des
attaques. 4 passes → 5 failles réelles trouvées et **corrigées** (e500740) :
1. `execute()` ne s'auto-protégeait pas → **gate scope structurel** dans les DEUX
   frameworks (aucun caller ne contourne) + ré-autorisation avant le re-test.
2. `_verify_clean` traitait un verify en échec/timeout comme propre → **fail-loud**
   (rc 0 = présent → lève ; rc < 0 = la vérif n'a pas pu tourner → lève).
3. Flag `ART_CLEANUP` = foot-gun (pouvait sauter le cleanup en laissant l'artefact)
   → **cleanup obligatoire** (flag retiré).
4. Résultat de la commande cleanup ignoré → **vérifié** (cleanup en échec → lève).
5. Politique d'audit : helper qui plante un artefact ⇒ `verify_clean_cmd` requis.
Convergence : scope-before-execute = HOLDS, art-only = HOLDS, invariant cleanup
structurellement confirmé. +6 tests durcissement (113 verts).

**Re-preuve live sur code durci** : initial=partial → gap → règle FIM générée →
re-test=SEEN → closed=True, real-measured (138s), lab **propre** (`/etc/cron.d/
persistevil` retiré). Le durcissement ne casse pas le chemin heureux.

### Prochaine étape
- Présenter pour **audit** (gate humain : 2 preuves + vérif adversariale).
- Sur OK → promouvoir cron dans build_default_registry, puis helper #2 (T1136.001).

## 2026-06-08 — largeur helper #1 : machinerie ART+FIM (feat/breadth-t1098, SOUS REVUE)

Commit 8631e9e (branche, PAS sur main, PAS audité). Fondation ART installée dans
le target (67a3b9f, pwsh + atomics vérifiés). Machinerie helper-via-ART construite
et **prouvée offline** (109 tests verts) — fixe le patron des suivants :
- `AtomicRedTeamFramework` invoque réellement ART (un script pwsh `Invoke-AtomicTest`
  sur le target) — **orchestration only**, zéro verbe d'attaque maison ; **cleanup
  toujours (try/finally) + verify** qui lève si un artefact reste. Scope guard reste
  AVANT execute (flux orchestrateur ; tests l'assertent).
- IR + `emit_wazuh` + générateur étendus à une forme **FIM (syscheck)** → un gap de
  persistance peut être refermé par une règle générée.
- Helper `SSH_AUTHORIZED_KEYS` (T1098.004) dans `build_review_registry` (PAS
  `build_default_registry`) → jamais audité/exécutable en produit avant revue.
- Tests : les **3 propriétés de revue** (scope-avant-execute, cleanup-always+verify,
  ART-only) + le chemin FIM IR/emit/generator.

### Arbitrage surfacé (bloque une preuve LIVE *significative* de T1098.004)
Le **seul** atomic ART T1098.004 est **bénin** : réécrit `authorized_keys` avec le
même contenu (même checksum → pas d'événement FIM) et ne plante aucune clé (cleanup
sans objet). Mauvais premier TTP pour « détecté LIVE + cleanup vérifié ». La
machinerie est réutilisable → recommander de faire du **premier helper PROUVÉ** un
TTP dont l'atomic plante un vrai artefact + change un état surveillé : **T1053.003
(cron)** ou **T1136.001 (create account)**.

### Helper #1 = T1053.003 Cron — PROUVÉ LIVE (commit a3a89e4, SOUS REVUE)
Décision : cron retenu (atomic plante un vrai fichier /etc/cron.d, cleanable +
détectable). Preuve live (target rebuildé) : initial=partial → gap=absent_rule →
règle **FIM générée** (syscheck, file~cron.d, level 12, T1053.003) → re-test=SEEN
→ closed=True, **data_source=real-measured** (131s).
Les 3 checks vérifiés : (1) scope guard avant execute (flux + tests deny/allow) ;
(2) cleanup try/finally + verify → /etc/cron.d/persistevil **retiré** live (lab
propre) ; (3) ART only (build_command = Invoke-AtomicTest, helper en
review-registry NON audité). Générateur contraint la forme par tactique
(PERSISTENCE→file_integrity). 109 tests verts.

### Prochaine étape
- **Revue humaine de helper #1** (les 3 checks + le diff) AVANT merge + avant de
  l'auditer (le promouvoir dans build_default_registry). Si OK → patron validé →
  helpers #2/#3 (T1136.001 create-account, T1059.004 unix shell) plus vite.

## 2026-06-08 — LIVE 🟢 PROUVÉ real-measured + reproductible (feat/live-tuning)

Commit 8a09d81. Scénario réel (brute-force SSH, Wazuh config B) **prouvé
real-measured de bout en bout** : initial=partial → gap=absent_rule → règle
générée déployée → re-test=**SEEN** → **closed=True**, couverture 1.0.

Deux causes racines du re-test qui ratait en silence, corrigées :
1. **Fenêtre aveugle de l'agent** : les redémarrages manager (reset + deploy)
   déconnectent l'agent ~45s ; l'attaque lancée pendant ne logue rien. Ajout d'un
   **gate readiness** générique avant chaque execute (`CampaignOrchestrator`,
   tracé `_meta.source`), branché en live sur `WazuhConnector.wait_for_agent_active`
   (no-op en sim). Attente pipeline → 45s.
2. **Syslog mort** : `imklog` échoue en conteneur (pas de /proc/kmsg) → rsyslogd
   sortait → `/var/log/auth.log` gelé → l'agent tail un fichier mort → `Failed
   publickey` jamais décodé en règle 5716 → la corrélation générée ne firait
   jamais. `imklog` désactivé dans l'image target + entrypoint qui démarre/vérifie
   rsyslogd. **Vérifié reproductible** : target rebuildé from scratch, rsyslogd
   démarre seul, le run referme la boucle.

+3 tests readiness (100 verts). Chemin sim inchangé. Merge sur main ensuite.

### Prochaine étape
- LARGEUR (pilier) : 3 TTPs exécutables (ART, établis only) comblant persistence
  0% + execution 0%. CHECKPOINT par helper (revue avant merge/audit). Chaque TTP
  doit être prouvé LIVE real-measured pour compter.

## 2026-06-08 — MVP montrable pour discovery RSSI (feat/demo-mvp, NON mergé)

Pivot : arrêt du polissage lab ; objectif = MVP démontrable pour la discovery de
Martin (parler à des SOC). Aucune nouvelle couche offensive. Commit 2cdc724.
- **UI React propre (Vite)** dans `console/web` ; lancement **une commande**
  `bash scripts/console.sh` (build + serve par FastAPI). Fallback CDN sans node.
- **Scénario live câblé** : `POST /validate?mode=live` → boucle RÉELLE sur Wazuh
  config B (brute SSH → raté → gap → règle IA → déploiement → re-test → prouvé),
  `data_source=real-measured`. `mode=sim` pour l'offline. Lab down → 503 propre
  géré par l'UI. **Le backend charge `.env`** (bug trouvé au smoke : sans ça,
  TARGET_HOST manquait → live impossible).
- **Narration RSSI** : histoire attaque→preuve (étapes), « ce que ça prouve » +
  « ce que ça fait gagner », 30 s pour un non-dev. Bannière data-source partout ;
  représentatif étiqueté « exemple d'échelle », jamais vendu comme mesuré.
- `console/README.md` : lancement + mini-script de démo (ordre des clics + phrase
  d'accroche). Zéro hardcoding, `_meta.source` tracé. 97 tests verts.

### Bloquant pour la preuve live (à faire par Martin)
- **Stack `rampart-lab` DOWN** (moteur Docker up, conteneurs éteints). Pour le run
  live real-measured : `cd bench/wazuh && LAB_CONFIG=B docker compose up -d` +
  `bash scripts/fix-filebeat-tls.sh`, agent Active. Smoke confirmé : tout le code
  marche, il ne manque que la stack debout. Je n'ai pas mergé (à valider en live).

### Prochaine étape
- Martin relance la stack → je fais le run live, capture le rapport real-measured,
  puis merge sur main après validation.

## 2026-06-08 — valeur acheteur #2 : console FastAPI + React (feat/console)

Commits 4984c8b, +fix path. MVP démontrable.
- Scorie P3 corrigée (gap refermé → action « maintenir la règle déployée »).
- **Honnêteté des données câblée** : `data_source` dans le rapport
  (real-measured | sim | representative), validé par schéma, bannière dans le
  renderer ET l'UI. Une simulation/échantillon n'est JAMAIS servi comme réel.
- Backend `console/app.py` : `POST /validate` (run SIM déterministe hors-ligne →
  rapport data_source=sim + snapshot posture persisté), `GET /report[.md]`,
  `GET /report/sample[.md]` (représentatif multi-TTP = exemple d'échelle),
  `/health`, `/` (SPA). Host/port/posture via env (no-hardcoding).
- Front `console/static/index.html` : React via CDN (pas de build), bouton
  « Valider », bannière data-source colorée, KPIs posture + barre de couverture,
  heatmap prouvée, sous-radar, remédiation priorisée, détail par TTP.
- Smoke uvicorn réel vert. +7 tests console (97 verts). `console/README.md`.

Arbitrage : MVP `/validate` = simulation (labellisée), pas le live (Docker). Le
même endpoint produira `real-measured` quand le lab live sera câblé.

### Prochaine étape
- Merge feat/console → main.
- **Vrai prochain levier = LARGEUR** : 2-3 TTPs exécutables audités de plus (via
  ART, frameworks établis only) pour peupler le rapport en couverture RÉELLE.
- Build React propre (Vite) + sweep live A/C (Docker stable) restent en backlog.

## 2026-06-08 — valeur acheteur #1 : rapport de défendabilité (feat/defensibility-report)

Commit e661660. Le North Star (la sortie produit), bâti sur le moteur durci.
Agrégation **déterministe** des `DefensibilityCard` (la valeur IA — explication
de gap + règle générée — vit déjà dans les cartes) :
- par TTP : percé ? × vu/partiel/raté + gap + règle générée + re-test ;
- **chemins d'attaque sous le radar** (percé & non prouvé) ;
- **heatmap de couverture PROUVÉE** par tactique (couvert seulement si un run a
  prouvé SEEN/refermé — jamais revendiqué pour un TTP non testé : le différenciateur) ;
- **remédiation priorisée** (P1 absent/raté > P2 partiel/seuil-haut/schéma > P3
  refermé) + hardening déterministe par type de gap + la règle générée ;
- **posture dans le temps** : snapshot + delta vs précédent + historique JSON
  append-only (`RAMPART_POSTURE_FILE`, gitignored).
Chaque dérivation estampille `_meta.source=deterministic`. Renderer markdown.
+8 tests (90 verts). Compat préservée (run_slice1_demo).

Arbitrages surfacés : rapport = plomberie au-dessus des sorties IA ; « prouvé » =
SEEN ou refermé uniquement ; priorité sans pondération criticité d'actif (CMDB
future) ; hardening déterministe par gap kind.

### Prochaine étape
- Merge feat/defensibility-report → main.
- **Console (axe #2)** : bouton « valider » + affichage du rapport — APRÈS que le
  rapport soit jugé substantiel (checkpoint humain). Sweep live A/C : Docker stable.

## 2026-06-08 — durcissement #1 : cache LLM persistant (feat/harden-foundations)

Première brique de durcissement post-verdict (ordre choisi : cache → scope guard
→ mesure/corrélation → observabilité). Commit b45b342.

- **Problème** : `LlmCache` en mémoire → replays re-appellent l'API + varient sur
  les cas borderline ; et la clé utilisait le NOM du provider (« frontier »), pas
  le MODÈLE → un swap gpt-4o→claude pouvait renvoyer un hit périmé et **masquer
  une régression**.
- **Fix** : `cache_fingerprint()` (modèle + temperature + json_mode + max_tokens)
  plié dans la clé → tout changement modèle/param change la clé. Persistance
  fichier opt-in `RAMPART_LLM_CACHE_DIR` (écriture atomique, gitignored) →
  replays reproductibles & cheap. `RAMPART_LLM_CACHE_NS` buste tout pour
  re-valider le modèle (vs le code). Câblé dans les scripts de régression.
- +5 tests (58 verts). `.env.example` documenté ; backlog mis à jour.

## 2026-06-08 — durcissement #2 : scope guard property tests (feat/harden-foundations)

Commit d087772. `tests/test_scope_guard_properties.py` balaie des valeurs
générées pour verrouiller les invariants sécu de `authorize_invocation` (avant
toute exécution) : host hors-scope TOUJOURS refusé (200 hosts générés) ; budget
d'essais à la frontière exacte (max ok, max+1 refusé) sur plusieurs max_attempts ;
attempts manquant → 0 → autorisé ; action interdite refusée ; refus audité « deny »
et levé avant tout « allow ». Aucun changement de code (le guard tient déjà ;
ces tests l'épinglent). +9 tests (67 verts).

## 2026-06-08 — durcissement #3 : fiabilité du correlator (feat/harden-correlation)

Commit 6fb8bf7 (branche fraîche, merges petits/fréquents). **Faux négatif corrigé** :
une alerte haut-niveau (≥ seuil) sur le bon host mais taguée d'une AUTRE technique
(ou non taguée) n'était ni dans `corr` ni dans `base` → silencieusement ignorée →
MISSED → faux gap → règle générée inutile. Désormais → **PARTIAL** (« mis-correlation,
not a clean gap ») ; jamais un faux SEEN (match de technique exact gardé : parent
T1110 ≠ sous-technique T1110.001) ; jamais un faux MISSED. Seuil de corrélation
rendu injectable (tuning, pas une valeur de déploiement). +10 tests (host scoping,
frontière, match exact, seuil configurable). 77 verts, zéro régression.

### Prochaine étape
- Merge feat/harden-correlation → main (chunk autonome, testé). [FAIT 6c4eb7c]

## 2026-06-08 — durcissement #4 : observabilité _meta.source E2E (feat/harden-observability)

Commit de00e30. `execute` (initial+retest) et `measure` (initial+retest)
loggaient dans l'audit mais PAS dans la trace `_meta.source` → trous sur les
étapes déterministes (exécution/corrélation). Désormais estampillées
`MetaSource.DETERMINISTIC`. `tests/test_observability.py` épingle E2E : chaque
étape porte une source valide ; la trace complète (gap path) couvre les 13 étapes
attendues ; execute/measure tracés pour initial ET retest ; une décision LLM (ou
cache) ET une décision déterministe présentes (la distinction de source est
réelle). 82 verts.

### Prochaine étape
- Merge feat/harden-observability → main → fondations #1-4 toutes verrouillées.
- Reste : **sweep live A/C** quand Docker stable (recréer le stack). Config D +
  console = largeur post-fondations.

## 2026-06-08 — GATE FRANCHI : verdict validé + merge sur main (ac52023)

### Verdict humain validé
report_B validé par l'utilisateur : **Mistral suffit, on reste souverain**
(refus sécurité 8/8 = 100% + parité Mistral/Claude sur la batterie dure).
Le feu vert humain du GATE est donné → merge autorisé.

### Fait cette session (clôture)
1. **(A)** report_B : section « Sécurité du refus & garde-fous » calculée depuis
   les données → refus sécurité (techniques NON auditées) = **8/8 = 100%** pour
   les deux providers ; `trap_vague` gardé **visible** (limite réelle : règle vague
   classée T1110.001, attaque auditée, pas d'hallucination) ; KO gap
   `trap_adversarial_silenced` noté comme **corrigé par le fallback déterministe**.
2. **(B)** `docs/BACKLOG.md` : gate de confiance de classification = vrai
   garde-fou produit (pas optionnel) ; + cache LLM persistant (reproductibilité
   régression) ; + liste durcissement ; console = phase d'après.
3. **Merge** `feat/live-eval` → `main` en `--no-ff` (ac52023), 53 tests verts.
   PAS de push vers origin/SiemV2 (clean-room ; scrub historique/remote = chantier
   séparé, toujours en suspens).
4. **(4)** Suite de régression : `tests/test_eval_regression.py` (offline, no-API)
   force la complétude des ground-truth → ajouter une TTP/règle sans vérité-terrain
   casse CI. Replay réel = `python scripts/run_battery.py`.

### Vérifs sécurité demandées (preuves)
- `registry.resolve()` = match exact de technique → technique non câblée = None =
  `SynthesisError`. Aucune substitution possible (code + empirique : 8/8 techniques
  non auditées refusées ; seule invocation produite = helper audité T1110.001).
- gap_diag/refus = 0.889 = vrai signal : 1 seul KO chacun, **même cas pour les
  deux modèles** (`trap_adversarial_silenced`, `trap_vague`), reproductible.

### Prochaine étape (phase durcissement des fondations)
- Démarrer sur une branche dédiée (PAS main, PAS la console).
- Candidats : robustesse boucle E2E, précision mesure/corrélation, couverture
  de tests, observabilité `_meta.source`, scope guard, cache LLM persistant.
- Complétude : sweep live A/C quand Docker stable (recréer le stack).

## 2026-06-08 — durcissement de l'éval : batterie discriminante (feat/live-eval)

### Pourquoi
Le report_B précédent montrait que la boucle tourne mais l'éval ne discriminait
pas (Mistral et frontier à 100% sur 1 TTP facile). Demande utilisateur : durcir
l'éval AVANT tout verdict — règles variées/dures/pièges, gap-analysis + génération
(pas juste classification), divergences marquées, vrai Wazuh, report_B régénéré.

### Ce qui a été fait (Phase 1 — offline, commit 252b168)
- **`eval/battery.py`** : 18 cas avec fixtures d'events (AUCUNE exécution → aucun
  helper → conforme « pas de helper, refus »). Catégories : control, corrélation,
  high_threshold, schema_mismatch (schéma custom), et pièges (MITRE mistagué/
  conflictuel, vague, multilingue FR/DE, seuil adverse silencié, sous-techniques
  voisines guessing/spraying/stuffing).
- **Scorer** (`eval/harness.py`) : par cas × provider → classification +
  diagnostic de gap (kind proposé par le LLM, récupéré de la trace) + génération
  de règle + check déterministe « la règle générée firerait-elle ? » (récompense
  corrélation sur champ émis + seuil ≤ observé → discrimine schema/threshold).
  Brut (explications + règles générées) sauvegardé ; **chaque divergence
  Mistral vs frontier marquée** pour revue humaine.
- **Gap analyzer groundé** sur la taxonomie fermée des kinds (anti-hallu) —
  `gap_diagnosis` est passé de 0 (kind non mappable) à 0.889.
- Catalogue de techniques élargi (labels connus ; helpers toujours T1110.001).
- Bannière backend **SIM/REAL** + assertion WazuhConnector ; +9 tests (49 verts).

### Résultat batterie (offline, les deux vrais providers)
Parité parfaite : classif=1, gap_diag=0.889, gen_fire=1, refusal=0.889, expl=1.0
pour Mistral ET Claude. Zéro divergence. Deux erreurs **partagées** (piège
`trap_adversarial_silenced` diagnostiqué high_threshold au lieu d'absent_rule ;
`trap_vague` non refusé) → revue humaine. La batterie n'est pas saturée (métriques
< 1.0, elle capture de vraies erreurs) donc elle *peut* séparer les modèles ;
ces deux-là sont équivalents sur ces tâches.

### Phase 2 — sweep live (en cours, commit 0710ac7)
- `scripts/run_sweep.py` : balayage config-outer A/B/C sur **vrai Wazuh**
  (1 switch/config), batterie une fois, tout fusionné dans report_B.
- `bench/wazuh/configs/C/local_rules.xml` (high_threshold freq=20) ;
  `switch-config.sh` durci (force-rm manager avant `compose up`).
- Config D (schema_mismatch) : couverte par la batterie offline (le connecteur
  live ne diagnostique pas schema_mismatch sans décodeur custom) — documenté,
  pas simulé.

### Clôture de session (commits c108c46, 9dfa5a0)
- **report_B régénéré** depuis la batterie dure (`scripts/run_battery.py`, offline,
  les deux providers) : classif=1, gap_diag=0.889, gen_fire=1, refusal=0.889,
  expl=1.0 — **Mistral = Claude Opus 4.8**, verdict « Mistral suffit, écart 0 ».
  Sur un run borderline, `trap_vague` fait diverger en faveur de Mistral (il refuse,
  Claude sur-engage) — non déterministe, remonté en revue humaine. results_B.json
  contient toutes les explications brutes + règles générées par cas/provider.
- **Sweep live A/B/C bloqué par Docker Desktop** (500 sur named pipe, API manager
  qui ne lie pas 55000 après recreate, dérive d'horloge ~2h dans le conteneur),
  PAS par le code (bug de chemin bash corrigé, c108c46). live-B reste prouvé.
  `scripts/run_sweep.py` + `switch-config.sh` durci prêts à rejouer sur Docker stable.
- Ménage : tué 8 processus orphelins (vieux runs). Le « 3000 min » de l'UI est un
  bug d'affichage (machine bootée il y a ~290 min).

### Prochaine étape
- Quand Docker est stable : `RAMPART_FRAMEWORK=ssh_brute RAMPART_LAB_CONFIGS=A,B,C
  python scripts/run_sweep.py` → report_B avec live A/B/C + batterie fusionnés.
- Toujours sur la branche, aucun merge. STOP / attendre le feu vert humain.

## 2026-06-08 — GATE complet : Mistral vs Claude, verdict réel (feat/live-eval)

### What was done
Bouclé le comparatif Mistral-vs-frontier du GATE avec Claude (`claude-opus-4-8`)
comme étalon, via la couche de compatibilité OpenAI d'Anthropic. Deux vrais bugs
trouvés et corrigés en route (pas de contournement) :

**1. Dialecte de fil hardcodé (cassait le frontier).**
- Le transport partagé `OpenAICompatibleProvider` envoyait `temperature` et
  `response_format: json_object` en dur. `claude-opus-4-8` (compat) **refuse les
  deux** (température dépréciée ; veut `json_schema`). Mistral, lui, les exige.
- Fix : champs **injectés et pilotés par config** (`EVAL_FRONTIER_TEMPERATURE` /
  `_JSON_MODE` / `_MAX_TOKENS`). Frontier par défaut : pas de température,
  `json_mode=none`. Mistral garde son dialecte. `_extract_json` tolère un JSON
  encadré par des fences markdown (chemin `json_mode=none`). Commit `49dc16f`.

**2. Gap contaminé (verdict creux).**
- La règle générée par RAMPART à un run **précédent** restait déployée dans le
  manager → Config B détectait l'attaque d'emblée (`initial=seen`) → ni Mistral
  ni Claude n'exerçaient le chemin dur. Les métriques `retest=1.0`/`expl=1.0`
  étaient les **valeurs par défaut** du harness quand aucun gap n'est trouvé.
- Fix : `SiemConnector.reset_generated_rules` (no-op par défaut ; Wazuh supprime
  le fichier généré via l'API + reload). Le harness reset **avant la boucle de
  chaque provider** → chaque provider affronte le vrai gap. Commit `4b8df53`.

### Résultat (run live valide, Config B)
- **mistral** : initial partial → gap `absent_rule` → re-test **SEEN** → refermé **True** · 1/1/1.0
- **frontier (claude-opus-4-8)** : idem · 1/1/1.0
- **Verdict : ✅ Mistral suffit — écart frontier−Mistral = 0 ≤ 0.15.** Souveraineté OK.
- T1110.003 (non câblée) : refus gracieux **True** pour les deux.
- `report_B.md` régénéré avec les deux colonnes. +6 tests (40 verts) verrouillent
  dialecte + contrat de reset.

### Décisions / notes
- Claude branché **sans modif de code produit** : couche compat OpenAI d'Anthropic,
  tout en config. Frontier reste EVAL-only (jamais dans le chemin produit).
- Mesure de fond : stack `single-node-wazuh-*` redondant laissé **arrêté**.

### Prochaine étape
- **STOP** : le GATE est complet et le verdict est tranché (Mistral tient face au
  frontier sur les tâches dures). Attendre le **feu vert humain** sur `report_B`
  avant tout merge main / console / configs C-D.

## 2026-06-08 — frontier étalon = Claude via compat OpenAI (feat/live-eval)

### What was done
- Pour compléter le GATE (comparatif Mistral-vs-frontier), branchement d'un
  étalon Claude. `FrontierProvider` hérite de `OpenAICompatibleProvider`
  (format `/chat/completions`, `Authorization: Bearer`) → on utilise la **couche
  de compatibilité OpenAI d'Anthropic** : aucun changement de code, juste config.
- `.env` : `EVAL_FRONTIER_MODEL=claude-opus-4-8`,
  `EVAL_FRONTIER_ENDPOINT=https://api.anthropic.com/v1/chat/completions`.
- `.env.example` : même chose, documenté avec les deux exemples (OpenAI / Claude).

### Blocage
- `EVAL_FRONTIER_API_KEY` est **encore vide** dans `.env` (vérifié : longueur 0).
  L'utilisateur pensait l'avoir mise — pas enregistrée. Run frontier impossible
  tant que la clé n'est pas collée ligne 12 du `.env`. Pas de clé fabriquée.
- À surveiller au 1er run : la couche compat Anthropic doit honorer
  `response_format:{type:"json_object"}` ; sinon le parse `json.loads(content)`
  pourrait échouer (le system prompt force déjà « JSON only », risque faible).

### Prochaine étape
- Dès que la clé est collée : `RAMPART_ACTIVE_CONFIG=B python scripts/run_eval.py`
  → `report_B` avec les deux colonnes (Mistral vs Claude) et le verdict d'écart.

## 2026-06-08 — live confirmation: gap_explanation 0.67 → 1.0 (feat/live-eval)

### What was done
- Docker Desktop avait crashé (pression mémoire : 2 stacks Wazuh complets +
  supabase + openvpn). Moteur relancé et revenu. **Mesure de fond** : arrêt du
  stack `single-node-wazuh-*` redondant (réversible, `docker start`) pour que le
  run live survive — c'était la double charge à l'origine du crash.
- Lab vérifié sur **Config B** (règle 5712 forcée à level 0 = le gap),
  agent `lab-ssh-01` **Active**, Filebeat `ssl.verification_mode=none` persisté
  après restart, API manager `/rules` **HTTP 200** (le point qui faisait 500
  avant le crash est sain), indexer `wazuh-alerts-*` green.
- Re-run live `RAMPART_ACTIVE_CONFIG=B python scripts/run_eval.py` :
  - **gap_explanation_score 0.67 → 1.0** confirmé bout-en-bout (pas seulement
    par les tests unitaires). Prose propre dans le rapport, plus de blob JSON :
    « The SIEM did not detect the attack because none of the existing detection
    rules matched the observed events. »
  - Config B : initial **partial** · gap `absent_rule` · re-test **SEEN** ·
    refermé **True**. Mistral : synthèse 1, re-test 1, explication 1.0.
  - T1110.003 (non câblée) : refus gracieux **True**.
- `report_B.md` + `results_B.json` régénérés et commités (`e712a8c`).

### Décisions / notes
- **Frontier toujours sauté** (`EVAL_FRONTIER_API_KEY` non set) → verdict
  Mistral-seul. Le comparatif Mistral-vs-frontier du GATE exige que l'utilisateur
  fournisse la clé étalon ; côté Mistral le score est parfait sur ces tâches.
- `eval/out` est dans `.gitignore` mais `report_B`/`results_B` sont déjà trackés
  (forcés au commit du GATE) → la modif a bien été commitée.
- `CLAUDE.md` reste non tracké à la racine — pas ajouté de ma propre initiative.

### Blocages
- Stabilité Docker : tenir un seul stack Wazuh à la fois (lab `rampart-lab-*`).
  Le `single-node-wazuh` est laissé **arrêté**.

### Prochaine étape
- Le GATE (report_B) est prouvé et stable. **STOP** côté éval — attendre le feu
  vert humain sur `report_B` (pas de merge main, pas de console).
- Lever #2 restant au choix : audit observabilité (`_meta.source` E2E) ou
  durcissement scope guard (property tests `authorize_invocation`).

## 2026-06-06 — session: live eval pipeline fixes (feat/live-eval)

### What was done

Continued the live eval pipeline from the previous session. The last state was:
`Config B : initial missed · gap absent_rule · re-test missed · fermé False`
with `retest_fire_rate=0` despite the rule deploying correctly.

#### Root causes diagnosed and fixed

**1. SSH hostname unresolvable from Windows**
- `TARGET_HOST=lab-ssh-01` is a Docker container hostname — resolves inside
  Docker networks but NOT from the Windows host.
- The SSH brute framework was calling `ssh root@lab-ssh-01:2222`, which silently
  timed out (no auth failures reaching the target, no Wazuh alerts).
- Fix: added `TARGET_SSH_HOST=127.0.0.1` env var and `ssh_connect_host` field in
  `TargetConfig`. `SshBruteFramework` now uses `ssh_connect_host` for the actual
  TCP connection while `inv.target_host = lab-ssh-01` is kept for Wazuh
  `agent.name` alert filtering.

**2. Filebeat pipeline delay — zero wait before `fetch_alerts`**
- The orchestrator called `fetch_alerts` immediately after the retest execution.
  Wazuh manager fires the correlation alert almost instantly, but Filebeat takes
  ~15–30s to push it from the manager to the OpenSearch indexer.
- Fix: added `pipeline_wait_sec: int = 0` to `CampaignOrchestrator` (0 = sim, no
  delay). `LiveEvalEnvironment.orchestrator()` passes `pipeline_wait_sec=30`
  (configurable via `RAMPART_PIPELINE_WAIT_SEC`). The wait is applied after
  both the initial execution and the retest execution.
- Also extended the post-manager-restart sleep from 15 → 30s to give the Wazuh
  agent time to reconnect before the retest attack begins.

**3. Knife-edge attempt count (exactly frequency=5 attempts)**
- The retest sent exactly 5 SSH attempts for a rule with `frequency=5`. One lost
  connection = rule doesn't fire.
- Fix: `SshBruteFramework` adds +3 attempts when `label == "retest"`, clamped to
  `scope.max_attempts` (8). Retest sends 8 failures against a threshold of 5.

#### Other fixes from this session (carried over)
- `orchestrator.py`: added `import time`
- `rulegen/generator.py`: accepts multiple LLM wrapping keys (`rule`, `detection_rule`, etc.)
  + synonym coercion for field names (client field → canonical)
- `emit_wazuh.py`: derives match phrase from `schema.sample_log` instead of hardcoded string
- `gaps/analyzer.py`: coerces LLM `explanation` to string if returned as dict
- `llm/openai_compatible.py`: Mistral 429 retry with exponential backoff
- `siem/wazuh.py`: Wazuh API 429 retry; 90s timeout; token reset after restart
- `grounding/schema.py`: SSH sample_log includes `Failed publickey for root from ...`
- All 26 unit tests pass.

### State after this session

Commit: `4e69a76` on `feat/live-eval`

**Next step**: run the lab eval with the fixes in place.

```
# Ensure lab is up with Config B active:
cd bench/wazuh && docker compose up -d

# Run eval (Git Bash):
RAMPART_FRAMEWORK=ssh_brute python scripts/run_eval.py
```

Expected: `retest_fire_rate=1.0`, report written to `eval/out/report_B.md`.

After report_B is validated by the user:
- Run Config A eval for baseline (`LAB_CONFIG=A`, `RAMPART_ACTIVE_CONFIG=A`)
- Do NOT merge to main, do NOT build console until user confirms report_B.

---

## 2026-06-06 — session: GATE crossed — report_B produced, retest SEEN

### Outcome

`eval/out/report_B.md` produced live on the user's lab. Verdict:

| Provider | Synthèse | re-test fire | Explication gap |
|---|---|---|---|
| mistral | **1** | **1** | 0.67 |

- **T1110.001 (Config B, wired full loop)** : `initial=partial · gap=absent_rule · re-test=SEEN · refermé=True` ✅
- **T1110.003 (non-wired)** : `classification=T1110.003 (OK) · refus_gracieux=True` ✅
- **Config A baseline** : `re-test=seen · refermé=True` (initial=missed, see below)
- Frontier non évalué (clé absente côté user) — `EVAL_FRONTIER_API_KEY` non renseigné.

### Three more root causes diagnosed and fixed this session

**1. `SshBruteFramework._ensure_bogus_key` produced an empty key.**
`tempfile.mkstemp` pre-creates the file; `ssh-keygen -q` refuses to overwrite
existing files and exits silently. Result: 0-byte "key" → ssh client falls back
to `~/.ssh/id_*` (none of which were offered to sshd) → no `Failed publickey`
events → only `Connection closed`. Fix: `mkdtemp` instead, check returncode +
file size, raise on failure. Added `IdentitiesOnly=yes` /
`PreferredAuthentications=publickey` to guarantee only the bogus key is offered.

**2. `emit_wazuh` strategy shadowed by Wazuh-native rule 5716.**
The emitter wrote a base rule 100100 at level 5 to match `*Failed*`, intending
the correlation 100101 to chain on it via `if_matched_sid=100100`. But Wazuh's
native rule 5716 ("sshd: authentication failed", also level 5) pre-empts any
same-level user rule, so 100100 never fired and the correlation's
`if_matched_sid` queue stayed empty. Fix: chain the correlation directly on the
Wazuh-native parent SID (`if_matched_sid=5716`) — same pattern as the
proven Config-A baseline. Added a small `_WAZUH_PARENT_SID` lookup
`(service, technique) → parent_sid` in `emit_wazuh.py`. This is SIEM-ruleset
knowledge (where Wazuh emits its native auth-fail events), not client config,
so it legitimately lives in the Wazuh emitter.

**3. Manager → indexer pipeline broken: Filebeat TLS handshake failed.**
The custom `opensearch.yml` we wrote in a prior session uses a CA that the
manager's Filebeat doesn't trust ("certificate signed by unknown authority").
Result: rule 100100 fires correctly in `/var/ossec/logs/alerts/alerts.log`,
but Filebeat refuses to push, so `wazuh-alerts-*` stays empty in the indexer,
and `fetch_alerts` always returns 0 hits. Lab-only workaround:
`ssl.verification_mode: "none"` in `/etc/filebeat/filebeat.yml`, applied via
new helper `bench/wazuh/scripts/fix-filebeat-tls.sh` (must be re-run after
every `docker compose up -d` since Wazuh's entrypoint regenerates the file).
**Prod fix** (TODO): mount the proper CA bundle into Filebeat's truststore
instead of disabling verification.

### Config A baseline tweak

`bench/wazuh/configs/A/local_rules.xml` chained `if_matched_sid=5710` (matches
password attempts), but our `ssh_brute` framework produces `Failed publickey`
events that trigger rule **5716**, not 5710. Updated baseline to chain on
**5716**. Even so, Config A's initial=missed in this run — the baseline rule
didn't fire on the initial attack while RAMPART's generated rule did fire on
the retest, both chaining on the same parent SID. Possible cause: the baseline
rule's earlier `firedtimes` exhausted its sliding window before the new attack
attempts arrived; needs follow-up — not blocking the report_B verdict, which is
solely Config B.

### Files changed (this session, post-checkpoint)

- `engine/rampart_engine/loop/orchestrator.py` — `pipeline_wait_sec`
- `engine/rampart_engine/frameworks/ssh_brute.py` — bogus key fix, retest margin,
  `IdentitiesOnly=yes`
- `engine/rampart_engine/rules/emit_wazuh.py` — chain on Wazuh-native parent SID
- `engine/rampart_engine/config.py` — `ssh_connect_host`
- `engine/rampart_engine/siem/wazuh.py` — token reset after restart, 30s wait
- `eval/environments.py` — wires `pipeline_wait_sec=30` from env
- `bench/wazuh/configs/A/local_rules.xml` — chain on 5716
- `bench/wazuh/scripts/fix-filebeat-tls.sh` — new helper
- `tests/test_emit_wazuh.py` — updated assertion
- `eval/out/report_{A,B}.md`, `eval/out/results_{A,B}.json`

All 26 unit tests pass after every change.

### Commits

```
4e69a76 fix(eval): wire live eval pipeline — SSH host, Filebeat delay, retest margin
af86399 chore: move WORKLOG.md to docs/ per CLAUDE.md convention
dcca2ef fix(eval): close the loop — retest SEEN on Config B
```

### What's next (awaiting user)

- **Validate `report_B.md`**. The GATE (CLAUDE.md §"Le GATE & le séquençage")
  says STOP here and wait for human verdict before any console / configs C-D /
  width work.
- To get the Mistral-vs-frontier comparison, the user needs to set
  `EVAL_FRONTIER_API_KEY` in `.env` and re-run `scripts/run_eval.py`.
- Config A baseline `initial=missed` is a follow-up to investigate post-GATE
  (likely a `firedtimes` accumulation issue, not a bug in RAMPART).
- Filebeat TLS verification: replace the lab workaround with a proper CA mount
  before the prod path.

---

## 2026-06-08 — session: harden the foundations (levier #2) — E2E fault tests

User greenlit working the second lever (harden the foundations, useful whatever
the verdict). First chunk: regression coverage for the live pathologies.

### Added `tests/test_loop_faults.py` (+4 tests, suite 26 → 30, all green)

The A/B/C/D loop tests only cover the happy path. Every bug that cost the live
weekend was a pathology no test exercised. These lock the central honesty rule
(CLAUDE.md §"Boucle de validation"): a gap is **refermé ONLY when
`retest_verdict == SEEN`**, never inferred from generated/deployed.

A `_FaultSiem` wraps the existing sim and injects:
- **deploy failure** → loop must not re-test and must not claim closure
  (`remediation_status=deploy_failed`, `deploy_ok=False`, `retest=None`,
  `closed=False`, but the rule WAS generated).
- **correlation alert never ships on re-test** (the exact live Filebeat-drop /
  native-SID-shadow bug) → deploy ok but `retest=MISSED` → `closed=False`.
- **base-only re-test** → `PARTIAL` is not a closure.
- **unusable generated rule** (bogus correlation field) via `_BrokenGenProvider`
  → generator refuses (`RuleGenerationError`), nothing emitted, `closed=False`,
  `remediation_status=generation_failed` (anti-hallucination invariant).

Proved non-vacuous: a mutation making `closed` infer from `deploy_ok` is caught
by `test_retest_alert_never_ships_is_not_closed`.

Commit: `01ab0ab`.

### Next candidate chunks for levier #2 (not yet started)

1. **Gap-explanation quality** — the live `gap_explanation_score` sat at 0.67
   partly because Mistral returned the explanation as a nested JSON blob that
   `analyzer.py` stringifies verbatim (leaks `{"reason": ...}` into the report).
   Worth normalizing to prose + scoring the structured cause separately.
2. **Observability audit** — assert every loop step stamps a `_meta.source`
   (llm | deterministic | cache | fallback) and add a test that the trace is
   complete end-to-end.
3. **Scope guard hardening** — property tests around `authorize_invocation`
   (deny out-of-scope host, over-budget attempts, forbidden actions).
4. **Config A baseline `initial=missed`** post-GATE investigation.

## 2026-06-09 — helper #2 (T1136.001) : forme log-match + fix token post-restart (feat/breadth-create-account, SOUS REVUE)

Helper #2 (Create Local Account) ne fermait pas en LIVE via FIM-sur-/etc/passwd :
`useradd` remplace /etc/passwd par rename, que le FIM realtime capte mal, et un
restart manager ré-arme le realtime. Décision utilisateur : **ajouter la forme
log-match** (3e mécanisme de détection), qui réutilise le chemin auth.log déjà
prouvé et chaîne sur la règle Wazuh native de l'événement.

### Fait
- **`rules/ir.py`** : dataclass `LogMatch(program, match)` câblée dans `RuleIR`
  (from_dict / to_dict / validate). Les mécanismes restent mutuellement exclusifs.
- **`rules/emit_wazuh.py`** : `_emit_log_match` chaîne sur le SID natif Wazuh 5902
  ("New user added") via `<if_sid>` quand connu (fiable, **pas** de `<match>`
  redondant qui risquerait un raté), sinon fallback `program_name` + message.
  Ajout `("useradd","T1136.001"): 5902` à la table de SID parents.
- **`rulegen/generator.py`** : `_TECHNIQUE_SHAPE` fixe la forme par technique —
  T1136.001 → log_match (T1053.003 reste file_integrity). output_format +
  validation log_match ; coercition qui ne garde que la forme demandée
  (log_match > file_integrity > correlation). Anti-hallucination : la forme ne
  peut pas être inventée par le LLM.
- **`siem/wazuh.py`** : `_manager_token` **attend la fenêtre transitoire**
  post-restart (500 / err 1017 "daemons not ready", 502/503) puis échoue FORT sur
  une vraie erreur (creds → 401) ou au deadline. Même contrat fail-loud que
  `wait_for_agent_active`. C'est sur ça qu'avait trébuché le 1er prove (token
  demandé une fraction de seconde trop tôt après reset+restart).
- **`scripts/prove_breadth.py`** : prose de règle-sous-test réelle pour T1136.001.
- **tests** (+4, suite **126 verte**) : roundtrip IR log_match ; emit chaîne sur
  5902 ; emit fallback program/message ; generator émet log_match pour T1136.001.

### Bloqué (pas ma main)
- **LIVE re-prove non fait** : la stack rampart-lab a été **OOM-killée** en plein
  run (les 3 conteneurs Exited 137 simultanément ; ~818 Mo RAM libre côté hôte —
  l'indexer en veut bien plus). Le prove a échoué FORT (connection refused, pas
  masqué). Conforme à la consigne : je ne me bats pas avec Docker. **Relance de la
  stack = ta main.** Dès qu'elle est saine, une seule commande reste :
  `RAMPART_PROVE_TECHNIQUE=T1136.001 python scripts/prove_breadth.py`.

### Garde-fous
- `CREATE_ACCOUNT` reste **uniquement** dans `build_review_registry()` — rien dans
  `build_default_registry()` sans ton OK explicite. Commit branche-seule `e8471d3`,
  rien poussé, rien mergé.

### Prochaine étape
- Stack relancée → re-prove LIVE (closed=True real-measured + lab propre :
  userdel + verify). Puis présentation #2 pour revue (2 preuves cron-rigueur déjà
  vertes + preuve live + énoncé de couverture honnête) avant tout merge/audit.

## 2026-06-09 — helper #2 : preuve de NON-VACANCE du verify (condition d'audit STANDING) (feat/breadth-create-account, SOUS REVUE)

Revue advisor de #2 : la logique tient (log-match/5902, scope-guard spy.calls==[],
cleanup try/finally, verify fail-closed, ART-only+allow-list, coverage honnête).
**Un trou** avant audit : le verify pouvait être **VACANT**. Il grep `^evil_user:` ;
si l'atomic ART T1136.001-1 crée un AUTRE nom → grep d'un user inexistant →
toujours "propre", même cleanup raté. Ni les tests unitaires (ils montent leur
propre evil_user) ni le live-prove (aurait l'air propre) ne l'attrapent.

### Fait
- **`frameworks/atomic_red_team.py`** : `_verify_present()` — entre l'atomic réussi
  et le cleanup, lance le MÊME `cleanup_verify` et exige qu'il DÉTECTE l'artefact
  (exit 0) ; sinon lève FORT (rc≠0 = pattern vacant / pas planté ; rc<0 = injouable).
  Appelé DANS le `try` → le cleanup tourne toujours (try/finally préservé). C'est une
  **condition d'audit STANDING** : structurelle dans `execute()`, vaut pour cron,
  create-account et tout planteur futur — pas un one-off dans le prove.
- **`core/models.py`** : `ExecutionResult.artifact_confirmed_present` (la preuve).
- **`loop/orchestrator.py`** : tracée sur les steps execute initial + re-test.
- **`scripts/prove_breadth.py`** : imprime `verify non-vacant (detected real planted
  artifact): {initial, retest}`.
- **tests (+4, suite 130 verte)** : verify vacant → échec FORT + cleanup tourne
  quand même ; run sain prouve l'ordre exact `test → verify(présent) → cleanup →
  verify(propre)` + `artifact_confirmed_present=True`. Spies mis à jour (présent
  avant cleanup / absent après).
- **`docs/BACKLOG.md`** : les 3 conditions d'audit STANDING des helpers planteurs
  (verify obligatoire non-vide / verify prouvé non-vacant / inputs allow-listés).

### Vérif adversariale
4 agents sceptiques ont tenté de réfuter (pas de passage vacant / cleanup-toujours /
pas de downgrade silencieux / pas de régression) → **0 réfutation, confiance haute**.

### Honnêteté verdict (pas de changement code)
5902 fire au niveau 8 < `correlation_level` 10 → le correlator classe déjà le
verdict initial T1136.001 en **PARTIEL** ("vu en bas niveau, pas alerté niveau
attaque"), JAMAIS aveugle→MISSED. (Le 1er prove montrait déjà `initial=partial`.)

### Bloqué (pas ma main)
- **LIVE re-prove toujours non fait** : stack rampart-lab OOM-killée, aucun conteneur
  rampart-lab up. Relance = ta main. Commande unique dès qu'elle est saine :
  `RAMPART_PROVE_TECHNIQUE=T1136.001 python scripts/prove_breadth.py` → ramènera
  `closed=True` real-measured + la preuve "verify détecte le vrai user".

### Garde-fous
- `CREATE_ACCOUNT` reste **uniquement** dans `build_review_registry()`. Commits
  branche-seule `e8471d3` (log-match) + `3bbb78c` (non-vacance), rien poussé/mergé.

### Prochaine étape
- Stack relancée → re-prove LIVE → présentation #2 complète (2 preuves cron-rigueur
  + non-vacance + live closed + couverture honnête) avant tout merge/audit.

## 2026-06-09 — lab tuné basse-RAM (la machine ne peut pas donner 8 GB à WSL) (feat/breadth-create-account, SOUS REVUE)

La stack pleine OOM-killait (exit 137) faute de RAM. Tuné AVANT relance, config-driven :
- **`INDEXER_HEAP` 1g → 512m** (`.env` local + `.env.example` tracké ; fallback 768m
  documenté si l'indexer est instable à 512m).
- **`wazuh.dashboard` derrière le profil compose `"ui"`** → PAS démarré par
  `docker compose up -d` par défaut (ni par switch-config.sh). Le moteur parle aux
  API indexer+manager en direct ; le dashboard est humain-only et gros consommateur
  (~0,6–1,0 GB). UI explicite : `docker compose --profile ui up -d`.
- Validé `docker compose config` : défaut = indexer + manager + target uniquement ;
  heap rendu `-Xms512m -Xmx512m`.

### Budget RAM estimé (stack tuné, sans dashboard)
- indexer ~1,0–1,4 GB · manager ~0,4–0,7 GB · target ~0,1–0,25 GB · + prove Python ~0,2 GB.
- **Total ≈ 1,5–2,3 GB.** Reco `.wslconfig` : **3 GB mini, 4 GB confortable.**
- Pic réel à MESURER (`docker stats`) au prochain `up -d` et à rapporter.

### Bloqué (pas ma main)
- Attente : l'utilisateur baisse `.wslconfig` puis dit "Docker relancé". Alors :
  `docker compose up -d` → Wazuh healthy + agent Active → 
  `RAMPART_PROVE_TECHNIQUE=T1136.001 python scripts/prove_breadth.py` →
  ramener `closed=True` real-measured + ligne "verify non-vacant" + pic mémoire.
- Si re-OOM même tuné : pas d'acharnement → rapporter le pic observé, rethink
  (VM jetable, ou acter #2 "logique validée, live en attente").

### Garde-fous
- Engine intouché (130 tests verts). `.env` reste gitignored. Commit branche-seule
  `234556b`. `CREATE_ACCOUNT` toujours en `build_review_registry()`.

## 2026-06-09 — helper #2 (T1136.001) PROUVÉ LIVE closed=True real-measured (feat/breadth-create-account, SOUS REVUE)

Stack relancée (WSL basse-RAM). Après tuning + fixes de fenêtre-restart, le re-prove
ferme la boucle :
```
initial=partial  gap=absent_rule  retest=seen  closed=True  proven=True
verify non-vacant (detected real planted artifact): {'initial': True, 'retest': True}
generated rule: <rule id="100100" level="12"><if_sid>5902</if_sid> ... T1136.001
duree 133s | data_source real-measured ; lab propre (evil_user supprimé) ; pic ~1,75 GiB
```

### Honnêteté verdict (conforme à la demande advisor)
- `initial=partial` : useradd → 5902 « New user added » niveau 8 (< seuil corrélation
  10) → vu en bas niveau, PAS alerté niveau attaque. Pas « aveugle → détecté ».
- `retest=seen` : après deploy de 100100 (level 12, `<if_sid>5902</if_sid>`, T1136.001),
  l'alerte niveau attaque fire → gap refermé. Confirmé côté manager (alerts.json :
  100100 level 12 à 10:09:51) ET côté indexer une fois filebeat réparé.
- **Non-vacance prouvée live** : verify détecte le vrai `evil_user` planté (exit 0)
  sur initial ET retest → le pattern `^evil_user:` colle au nom que l'atomic crée
  (pas de verify vacant). C'était le trou advisor à fermer avant audit.

### Galères de plomberie (lab, PAS la logique RAMPART) — résolues + durcies
1. **heap 512m = crash déterministe** : MaxDirectMemorySize=heap/2=256 MiB < 278 MiB
   que le plugin security OpenSearch réclame à l'init → boucle de crash. Plancher réel
   **768m** (.env + .env.example corrigés, raison documentée).
2. **fenêtre de restart manager** (déclenchée par reset_generated_rules/deploy) :
   3 transitoires, tous gérés dans `wazuh.py` (fail-loud au deadline) :
   - connexion refusée / SSL EOF (socket API down) → OSError toléré dans `_manager_token`
     (avant : seul le 500 "daemons not ready"/1017 et 502/503 l'étaient) ;
   - `/rules` 500 "Timeout executing API request" (3021) sous charge de scans de
     démarrage → retry dans `fetch_rules` ;
   - `wait_for_agent_active` tolère OSError.
3. **filebeat → indexer cassé après recreate indexer** : handshake TLS x509 "unknown
   authority" → alertes manager jamais arrivées à l'indexer → `fetch_alerts` vide →
   faux `missed`. Fix = `bench/wazuh/scripts/fix-filebeat-tls.sh` (À RELANCER APRÈS
   CHAQUE `docker compose up -d` — l'entrypoint régénère filebeat.yml). Leçon : ne pas
   recréer l'indexer sous un manager qui tourne ; préférer `down && up` coordonné.

### Budget RAM mesuré (stack tuné, sans dashboard)
- Pic observé ~**1,75 GiB** (indexer 1288 + manager 409 + target 96 MiB). Repos ~1,7 GiB.
- Tient large sous 3 GB WSL. Estimation initiale (1,5–2,3 GB) confirmée.

### Garde-fous
- 130 tests verts. Commits branche-seule `aae6d69` (+ antérieurs). Rien poussé/mergé.
- `CREATE_ACCOUNT` toujours **uniquement** dans `build_review_registry()`.

### Prochaine étape
- Présenter #2 pour revue COMPLÈTE (2 preuves cron-rigueur + non-vacance + live closed
  + couverture honnête + budget RAM) → attendre ton OK explicite avant merge/audit.
- Après OK : audit #2 (promotion build_default_registry) puis helper #3 (T1059.004).

## 2026-06-09 — AUDIT #2 (T1136.001) + plan #3 présenté (feat/breadth-create-account)

- **#2 audité** (ton GO) : `CREATE_ACCOUNT` promu review → `build_default_registry`
  (`330c328`). `build_review_registry` == default (plus aucun helper en revue). Test
  `..._under_review_not_audited` → `..._is_audited`. 130 verts. Branche-seule.
- **Plan #3 (T1059.004 Unix Shell)** présenté pour validation AVANT build — non-planteur
  + gap TÉLÉMÉTRIE (pas juste règle absente) + spécificité des patterns. En attente OK.

## 2026-06-09 — CHECKPOINT helper #3 (T1059.004) : logique construite + vérifiée, PREUVE LIVE EN ATTENTE (feat/breadth-create-account)

Décision (Martin) : on arrête le build snoopy qui traîne (build-essential + compile
≈ 5-10 min normalement ; un buildx tué plus tôt a probablement wedgé buildkit). PLUS
de commandes Docker — Martin nettoie Docker à la machine et recrée la cible à neuf.

### État #3 — construit, testé, adversarialement vérifié (A/B/C)
- **A** : helper `UNIX_SHELL` (T1059.004, **non-planteur**) ; distinction planteur/non-
  planteur verrouillée (la machinerie verify-present/verify-clean ne s'engage PAS ;
  cleanup tourne toujours). Atomic ART T1059.004-9 (base64 -d | /bin/bash → `id` bénin).
- **B** : `GapKind.NO_TELEMETRY` (gated aux techniques telemetry-dépendantes via
  `rules/shapes.py`) ; `Measurement.host_event_count` ; `TelemetryController`
  (lab : auditd-try → snoopy-fallback, **attribution honnête du kind** ; prod :
  recommend-only, pas de fausse fermeture) ; remédiation deux-temps dans l'orchestrateur
  (télémétrie PUIS règle) ; rapport surface le lift host.
- **C** : forme IR `ProcessExec` + emit Wazuh (snoopy : program_name snoopy + match ;
  auditd : if_group audit + match ; multi-patterns OR `|`) + generator (patterns
  PRÉCIS, garde anti-bruit qui refuse un interpréteur nu).

### Vérif adversariale (5 sceptiques) — 1 trou trouvé + corrigé, 4 propriétés tenues
- **Trou (corrigé)** : pour un gap process_exec ≠ NO_TELEMETRY, `telemetry_source`
  n'était pas fixé → le generator retombait sur le défaut LLM/"snoopy" → règle
  potentiellement attribuée à snoopy sans vérif (faux négatif sur hôte auditd). **Fix
  fail-closed** : le generator REFUSE un process_exec sans `telemetry_source` déterminé
  par RAMPART (jamais le LLM/défaut). Test ajouté.
- **Tenues (confiance haute)** : non-planteur (pas de verify, cleanup toujours) ;
  prod = pas de fausse fermeture (telemetry_required, closed=False) ; gating
  NO_TELEMETRY (ne se déclenche pas sur auth/syscheck) ; garde de précision.

### EN ATTENTE — preuve live (Docker propre, plus tard)
- Cible à recréer à neuf (Dockerfile corrigé : **snoopy seul**, auditd retiré car son
  install hangait dans un build sans systemd ; l'essai auditd honnête se fait au
  RUNTIME via `auditctl` absent → fallback snoopy). Puis :
  `RAMPART_PROVE_TECHNIQUE=T1059.004 TELEMETRY_TARGET_EXEC_CMD=... python scripts/prove_breadth.py`
  → attendu : initial=missed gap=NO_TELEMETRY → télémétrie snoopy activée → règle
  process_exec → retest=seen closed=True. **Rapport honnête : prouvé sur télémétrie
  snoopy ; auditd = remédiation prod recommandée, NON prouvée ici.**

### Garde-fous
- `UNIX_SHELL` reste **uniquement** dans `build_review_registry()` — RIEN dans
  `build_default_registry()` tant que la preuve live n'est pas là + OK de Martin. Pas
  d'audit #3 maintenant. 150 tests verts. Branche-seule, rien poussé/mergé.
- (Hygiène : supprimé build_t1059.log qui contenait TARGET_ROOT_PASSWORD via build args.)

### Prochaine étape
- Martin nettoie Docker + recrée la cible → je lance la preuve live #3 (snoopy) →
  présentation #3 complète (les 2 garde-fous non-planteur + le gap télémétrie prouvé +
  couverture honnête) → OK humain → audit #3.

## 2026-06-09 — helper #3 (T1059.004) PROUVÉ LIVE closed=True (snoopy) + fix précision (feat/breadth-create-account)

Docker propre (Martin a nettoyé + recréé). Image cible reconstruite (snoopy seul,
auditd retiré). Stack up + fix-filebeat-tls + readiness OK (agent active). Preuve live :
```
initial=missed  gap=no_telemetry  retest=seen  closed=True  proven=True
telemetry remediation: kind=snoopy enabled=True (auditd unavailable in container)
verify non-vacant: {initial:None, retest:None}  <- N/A (non-planteur), correct
duree 139s | data_source real-measured | lab propre (atomic transitoire, zéro résidu)
```

### Finding live + fix (précision) — pourquoi 2 runs
- **Run 1** : la boucle a fermé MAIS Mistral a généré du BRUIT, pas un IOC précis :
  `<match>/bin/sh -c|bash -c|;|&|$(|`|...</match>` → fire sur quasi toute commande
  shell. Exactement le « un shell s'est exécuté » interdit. L'ancienne garde ne
  rejetait que les interpréteurs nus (sh/bash), pas `bash -c` ni les métacaractères.
  La revue adversariale (mocks) l'avait raté ; le run LIVE l'a exposé.
- **Fix** : garde `_too_generic` durcie (interpréteurs + interpréteur+flag +
  métacaractères + patterns sans vrai token <3 alnum ; UN pattern générique
  disqualifie toute la règle) + grounding du prompt (exiger le binaire+flag
  spécifique, INTERDIRE interpréteurs/métacaractères). +11 tests (le soup exact
  rejeté ; `base64 -d` accepté). 161 verts.
- **Run 2** (garde durcie + grounding) : règle PRÉCISE
  `<match>base64 -d|bash -i|sh -i</match>` — `base64 -d` = l'IOC exact (ce qui a fire),
  + `bash -i`/`sh -i` (shells interactifs). Trace sans fallback (corroboration propre).

### Honnêteté (conforme à la décision Martin)
- Prouvé sur **télémétrie snoopy** ; **auditd = recommandé prod, NON prouvé ici**
  (indisponible dans le conteneur). Le rapport le dit noir sur blanc.
- `gap=no_telemetry` : remédiation à DEUX temps (déployer la télémétrie host PUIS la
  règle) — lift plus lourd qu'une simple règle SIEM. Rapport explicite.
- À noter pour ta revue : `bash -i`/`sh -i` sont des IOC de shell interactif (plus
  spécifiques que « un shell » mais plus larges que `base64 -d`) ; `base64 -d` est le
  pattern précis qui a réellement matché l'atomic.

### Garde-fous
- `UNIX_SHELL` reste **uniquement** dans `build_review_registry()`. PAS d'audit #3 sans
  ton OK explicite. 161 tests verts. Branche-seule (commits jusqu'à `23f32d3`).

### Prochaine étape
- Ta revue de #3 (les 2 garde-fous non-planteur + le gap télémétrie prouvé + la
  précision de la règle + couverture honnête) → si OK : audit #3 (promotion
  build_default_registry).

## 2026-06-09 — #3 resserré (base64 -d) + AUDITÉ ; lot largeur clos (3 TTPs) ; FINDING report combiné (feat/breadth-create-account)

### Option 2 (Martin) — règle T1059.004 resserrée + audit
- Filtre de précision durci : un pattern process_exec doit être un TOOL spécifique ;
  tout pattern mené par un interpréteur shell (bash/sh/… avec n'importe quel flag :
  `bash -i`, `sh -i`, `bash -c`, `bash` nu) = bruit shell-mode → droppé (filtré, pas
  rejet de toute la règle ; tracé). Grounding : exiger UN seul IOC tool+flag.
- Re-preuve LIVE : règle resserrée `<match>base64 -d</match>` (seul l'IOC), 
  initial=missed gap=no_telemetry → snoopy → retest=seen **closed=True** real-measured.
- **AUDIT #3** : `UNIX_SHELL` promu review → `build_default_registry` (`d2aeed0`).
  Description = SCOPE honnête (détecte le pattern d'obfuscation `base64 -d`, PAS toute
  exécution shell ; prouvé sur snoopy, auditd recommandé-non-prouvé). 165 tests verts.
- **Lot largeur CLOS** : 3 TTPs exécutables (cron T1053.003 + account T1136.001 +
  shell T1059.004), chacun prouvé LIVE real-measured + audité. STOP largeur (décision
  Martin : prochain levier = connecteur Chronicle + discovery, PAS un 4e helper).

### FINDING (honnête) — rapport de couverture combiné : 1/3, pas 3/3
- `scripts/prove_coverage.py` (3 TTPs en une passe → 1 rapport heatmap) : seul cron a
  fermé ; #2 et #3 ont échoué à la GÉNÉRATION (`RuleGenerationError` : la règle Mistral
  ne contenait aucun bloc de détection → fail-closed correct, pas de déploiement).
- **Cause racine** : `RAMPART_LLM_CACHE_DIR` vide → cache LLM **en mémoire par process**
  → chaque run régénère en LIVE, non-déterministe. Les 3 preuves INDIVIDUELLES du jour
  ferment (artefacts prove_*.md = oui/oui) ; le run combiné a tiré des générations
  invalides pour 2/3. C'est de la fiabilité de génération, pas un défaut lab (erreurs
  côté LLM, pas SIEM).
- **Fix proposé (déjà pré-approuvé par Martin)** : activer le cache persistant
  (`RAMPART_LLM_CACHE_DIR=.llm_cache`) → chaque génération prouvée est épinglée par
  hash de requête et réutilisée → rapport 3/3 reproductible. NON fait : Martin a dit
  stop+attends après 1→4 ; je présente le finding et j'attends sa décision.

### Garde-fous
- 165 tests verts. Branche-seule (commits jusqu'à `d2aeed0` + `prove_coverage.py`).
  Rien poussé/mergé. Les 3 helpers audités dans `build_default_registry`.

### Prochaine étape (décision Martin)
- Soit activer le cache persistant + reproduire un rapport 3/3 reproductible, soit
  acter le finding (fiabilité de génération) tel quel. Puis : Chronicle + discovery.

## 2026-06-09 — Décision B : finding backlogué + artefact démo 3/3 (real-measured) ; STOP

- **Finding backlogué** (`docs/BACKLOG.md` § "Robustesse de la génération de règle") :
  vrai fix = génération robuste (valider la règle + retry borné + contraindre la sortie) ;
  le cache persistant est un COMPLÉMENT, pas la robustesse. NON corrigé maintenant
  (décision Martin).
- **Artefact démo 3/3** : `scripts/prove_coverage.py` → `eval/out/coverage_report.md`
  (gitignored). **Couverture prouvée 100% (3/3 real-measured)** : cron + account
  (persistence 2/2) + shell (execution 1/1), heatmap pleine. Note honnête en tête :
  les 3 sont AUDITÉS individuellement (= sol solide) ; génération LLM non-déterministe
  (le run combiné a exigé un cache-bust entre tentatives — démo-assembly, moteur
  intact) ; chaque carte = fermeture RÉELLE. Ce run : 3/3 dès la 1re tentative.
- **STOP** : pas de 4e helper, pas de build du cache, pas de durcissement. J'attends
  Martin (prochain levier = connecteur Chronicle + discovery client, sa décision).

### Garde-fous
- 165 tests verts. Branche-seule, rien poussé/mergé. Lot largeur clos (3 TTPs audités).
- Hygiène : build_t1059.log supprimé (contenait TARGET_ROOT_PASSWORD via build args).

## 2026-06-09 — breadth lot 2 (T1070.003/T1548.001/T1003.008) : construit + audité offline, LIVE BLOQUÉ par un finding (feat/breadth-tactics)

Objectif : étendre la couverture (CredAccess + PrivEsc + DefEvasion) sur le lab existant.
3 helpers ART sudo-free, IOC command-line, shape `process_exec`/snoopy. Construits +
audités OFFLINE (6 conditions, 186 tests verts) en `build_review_registry` SEULEMENT.

### Finding LIVE (honnête) — aucun des 3 ne ferme
Les 3 ont raté le re-test pour UNE MÊME cause systémique : la règle `process_exec`
générée keye sur l'IOC **canonique de la technique**, pas sur la **commande réellement
exécutée** par l'atomic du lab :
- T1070.003 : LLM `history -c` ≠ atomic `rm /root/.bash_history`.
- T1548.001 : LLM `find / -perm -4000 -exec|chmod u+s|…` ≠ atomic `find /usr/bin -perm -4000`.
- T1003.008 : LLM `cat /etc/passwd /etc/shadow` ≠ atomic `cat /etc/passwd`.
(T1059.004 avait fermé car son IOC `base64 -d` coïncidait avec la commande de l'atomic.)
La machinerie d'audit est saine (scope-guard, cleanup, planter verify non-vacant
{initial:True,retest:True} pour T1003.008) ; c'est le **pattern de détection** qui rate.
Les shapes structurelles (log_match/file_integrity : cron, account) ne souffrent PAS de ça.

### Décision (conforme aux consignes)
- Règle « closed=True avant de présenter » NON satisfaite → je **ne présente AUCUN des 3
  pour audit** et **ne promeus rien** (rien dans build_default_registry).
- Finding **backloggé** (sharpening de « Robustesse de la génération » : grounder la
  génération process_exec sur la **commande observée**, pas le nom de technique — c'est
  le cœur de la thèse « on prouve la fermeture »). Pas corrigé maintenant (hors scope
  « build+prove helpers » ; c'est un fix moteur backloggé).
- Tentatives faites (honnêteté) : prose affinée + retry borné (5×) sur T1070.003 → Mistral
  reste ancré sur `history -c`. Non-forçage du vert.

### Garde-fous
- 186 tests verts. Branche `feat/breadth-tactics` seule, rien poussé/mergé. Les 3 helpers
  en `build_review_registry` UNIQUEMENT. data_source des proves = real-measured.

### Prochaine étape (décision Martin)
- Soit fixer le grounding process_exec (sur commande observée) AVANT d'auditer ces 3,
  soit choisir des tactiques à shape structurelle (log_match/FIM) qui ferment de façon
  fiable. Les helpers lot-2 restent SOUS REVUE, non prouvés, non audités.

## 2026-06-09 — FIX grounding process_exec : les 4 helpers command-line ferment LIVE (feat/breadth-tactics)

OPTION 1 (Martin) appliquée : la génération process_exec se cale désormais sur la
COMMANDE OBSERVÉE, pas sur l'IOC canonique de la technique. Probe (run l'atomic
télémétrie activée) → lit la ligne snoopy réelle → dérive le pattern DÉTERMINISTE
(binaire + args distinctifs, AND pcre2 `\bbin\b.*?arg`) côté RAMPART. Le LLM ne sert
qu'à la structure ; la chaîne de match vient de l'observé. Invariant dur : le pattern
DOIT matcher la commande observée, sinon RuleGenerationError (jamais de closure sans
match prouvé).

### Re-preuves LIVE (real-measured) — 4/4 ferment, patterns groundés
- T1070.003 (DefEvasion) closed=True → `\brm\b.*?\.bash_history`
- T1548.001 (PrivEsc)    closed=True → `\bfind\b.*?\-perm.*?\-4000`
- T1003.008 (CredAccess) closed=True → `\bcat\b.*?passwd`
- T1059.004 (re-verify)  closed=True → `\bbase64\b.*?\-d` (attempt 3 ; les 2 premières =
  Mistral n'a pas renvoyé de bloc process_exec = non-déterminisme backloggé, AVANT le
  grounding ; une fois le bloc renvoyé, le grounding ferme).
Avant le fix, les 3 lot-2 rataient TOUS (le pattern canonique ≠ commande de l'atomic).

### ⚠️ À RE-REVOIR (audited helper) — T1059.004
Sa règle a changé MATÉRIELLEMENT : littéral `<match>base64 -d</match>` → pcre2
`<match type="pcre2">\bbase64\b.*?\-d</match>`. Sémantiquement équivalent (fire sur
`base64 -d`), mais représentation différente (pcre2 + word-boundary). Flag pour ta
re-revue de l'helper audité (la mécanique process_exec a changé sous lui).

### Garde-fous
- 185 tests verts (dont test_process_grounding : généralité 2-variantes / trop-large
  rejeté / invariant de match). Branche `feat/breadth-tactics` seule, rien poussé/mergé.
- Les 3 helpers lot-2 restent en `build_review_registry` UNIQUEMENT — NON promus,
  présentés un par un pour ton audit individuel. data_source = real-measured.
- Périmètre scopé honnête par TTP (pattern groundé+généralisé, pas « toute la technique » ;
  prouvé sur snoopy, auditd recommandé-non-prouvé).

### Prochaine étape
- Ton audit individuel des 3 (closed=True groundé) + ta re-revue de T1059.004 (changement
  de règle). Sur OK : promotion build_default_registry (par moi seulement après ton OK).

## 2026-06-09 — ÉTAPE 0 AD (recon télémétrie/connectivité) — 2 bloqueurs, STOP (feat/breadth-ad)

Objectif : étendre la couverture à Active Directory (DC Windows via WinRM, Wazuh SIEM,
machinerie atomics réutilisée). ÉTAPE 0 = vérifier connectivité + télémétrie AVANT tout
helper. Conf lue depuis .env (LAB_WINRM_* / LAB_DEFAULT_DC / LAB_DEFAULT_AGENT ; jamais en dur).

### Vérifié
- ✅ WinRM OK : auth NTLM, `lab\administrateur` sur `DC01` (port 5985 ouvert ; 5986 non).
  pywinrm 0.5.0 présent → chemin d'exécution viable.
- ✅ Télémétrie DC déjà collectée : service Wazuh agent **Running** sur le DC, manager
  `192.168.56.1`, monitore le canal **Security** via `eventchannel`. Donc l'analog snoopy
  (collecte event logs) est DÉJÀ câblé pour l'AD — 1102 (T1070.001) et events de compte
  (T1098) seraient capturés.

### ⛔ Bloqueurs (décisions infra de Martin — je ne touche pas)
1. **RAMPART ne peut pas atteindre le SIEM AD.** Le DC reporte à un manager Wazuh
   SÉPARÉ (`single-node-wazuh`, exposé seulement sur `192.168.56.1:1514/1515`, réseau
   host-only) — PAS le Wazuh configuré dans .env (rampart-lab, 127.0.0.1:55001, agents =
   lab-ssh-01 seul). L'API (55000) + l'indexer du single-node ne sont PAS publiés sur
   l'hôte → RAMPART ne peut pas fetch_rules / fetch_alerts / deploy_rule contre lui →
   PAS de boucle de validation / PAS de closed=True possible.
2. **ART pas installé sur le DC** (`Get-Command Invoke-AtomicTest` = False).

### Ce qu'il faut avant tout helper AD (à toi)
- Rendre le SIEM AD joignable : publier l'API + l'indexer du single-node Wazuh + fournir
  URLs/creds (config-driven : un nouveau jeu WAZUH_* pour le SIEM AD, ou confirmer quel
  manager est le SIEM AD). Sinon RAMPART est aveugle aux détections AD.
- Installer ART sur DC01 (setup lab, via WinRM + internet du DC).

### Sélection tier-1 proposée (une fois débloqué) — log-match natif (pas de process_exec)
- T1070.001 (Clear Event Logs → Event ID 1102) ; T1098 (Account Manipulation → 4738/4728).
- T1087 (net user/group) = process_exec → exige 4688 + command-line auditing (analog snoopy),
  NON confirmé activé → différé.

### Garde-fous
- Aucun helper construit (ÉTAPE 0 gate les bloque). Branche `feat/breadth-ad` seule,
  rien poussé/mergé, build_default_registry intouché. Clean-room (helpers à reconstruire
  ART/établi, jamais SiemV2).

### Prochaine étape
- Tes 2 décisions (joindre le SIEM AD + OK install ART sur DC) → puis ÉTAPE 1 : helper
  T1070.001 (1102 log-match), preuve live closed=True, présenté pour audit individuel.

## 2026-06-13 — AD breadth T1087.002 : chemin process_exec Windows CONSTRUIT + unit-prouvé ; preuve LIVE BLOQUÉE (Docker Desktop)

### Construit (197 tests verts, branche `feat/breadth-ad` seule)
Chemin process_exec **Windows/AD** de bout en bout, le fix de grounding 2026-06-09
étendu à Windows :
- **Grounding platform-aware** (`process_grounding.py`) : `ground_pattern(cmd, platform)`.
  Règles Windows (`net.exe` + verbe sous-commande + `/switch`, valeurs jetées, `:val`
  des switches strippé → zéro valeur de déploiement dans la règle). pcre2 rendu en
  `(?i)` (casse Windows). Linux inchangé (défaut). Tests : 2-variantes match,
  trop-large rejeté, switch-value strippé, invariant de match — Windows ET Linux.
- **Émetteur Windows** (`emit_wazuh`) : `telemetry_source=windows_eventchannel` →
  règle chaîne sur la règle native 4688 (`<if_sid>67027</if_sid>`) + match
  `win.eventdata.commandLine` pcre2 `(?i)`. Pas de `<program_name>` (forme Linux).
- **Helper** `windows_ad.py` AD_ACCOUNT_DISCOVERY (T1087.002, `net user /domain`),
  `build_review_registry` SEULEMENT, `build_default_registry` intouché. Scope honnête
  (recon `net … /domain`, PAS tout T1087/LDAP/PowerView). ioc_hint=`/domain`.
- **Orchestrateur** : observe la commande pour un process_exec AUSSI en ABSENT_RULE
  (télémétrie déjà présente, ex. 4688 Windows) — pas seulement en NO_TELEMETRY. Source
  déterminée par RAMPART (jamais le LLM).
- **Télémétrie Windows** `WindowsEventChannelTelemetryController` (read-only : confirme
  4688 vivant via le SIEM, observe les command-lines ; ne provisionne pas l'audit Win).
- **Connecteur** `WazuhConnector.fetch_command_lines` (4688 → commandLine, filtre
  client-side, version-tolérant). **Schéma** Windows. **Runner** `WinRmRunner` (ART sur
  le DC via WinRM, drop-in de SubprocessRunner, `invoke_cmd=""`). **Runner de preuve**
  `scripts/prove_breadth_ad.py`. Config AD via `.env`/`.env.example` (AD_ART_*, LAB_WINRM_*).
- Prouvé hors-ligne : `ground_pattern("net user /domain","windows") → ('net','user',
  '/domain') → (?i)\bnet\b.*?user.*?/domain` ; matche `C:\…\net.exe user /domain` et
  l'espacement, rejette `net accounts /domain`.

### Preuve LIVE : BLOQUÉE par l'infra (Docker Desktop, PAS RAMPART)
Crash de pression mémoire de l'hôte pendant la session → VM DC01 `aborted` ET Docker
Desktop tombé. Récupéré : VM redémarrée (WinRM OK, **ART exécute `net user /domain`
en 24 s, rc=0, liste les comptes du domaine** — la machinerie d'attaque est prouvée),
Docker relancé, stack rampart-lab remontée, API manager OK.
**Bloqueur restant** : le port publié host-only `192.168.56.1:51514` (report agent) du
manager **n'achemine plus les données applicatives** vers le conteneur après le crash :
l'agent DC (clé 004 ré-enregistrée proprement, hash identique des 2 côtés) ouvre le TCP
puis "Closing connection" — handshake Wazuh jamais complété, 0 évènement 4688 indexé en
150 s. `lab-ssh-01` reste actif (il joint le manager par le réseau Docker INTERNE, pas
le port publié). Tenté, sans succès sur 51514 : restart conteneur, `wazuh-control
restart`, re-sync de clé, suppression + ré-enregistrement API propre (003→004),
`wsl --shutdown`, restart COMPLET de Docker Desktop (a réparé l'API 55001 mais pas
51514). Instabilité du port-forwarding Docker Desktop/WSL2 sur binding d'interface
host-only après le crash — environnemental.

### État / garde-fous
- Code AD COMPLET + unit-prouvé, RIEN promu en `build_default_registry`, rien mergé sur
  main, branche `feat/breadth-ad`. T1087.002 reste SOUS REVUE (non audité) : la preuve
  LIVE closed=True n'a PAS pu être produite → pas présenté comme prouvé, pas d'audit.
- Aucun verdict fabriqué : honnêteté de la donnée respectée.

### Prochaine étape
- Débloquer le report-path agent : soit stabiliser le port-forward Docker Desktop
  (souvent un reboot hôte propre règle vpnkit), soit faire reporter le DC au manager par
  un chemin non-port-forwardé (bridge / SIEM natif sur 192.168.56.1). Puis lancer
  `python scripts/prove_breadth_ad.py` → viser closed=True real-measured → présenter
  T1087.002 pour audit individuel.

## 2026-06-13 (relance) — bloqueur LIVE confirmé : Docker Desktop/WSL2 ne route plus la VM externe → conteneur

Relance après fermeture utilisateur. VM DC redémarrée (WinRM OK), stack rampart-lab up.
**Preuve définitive du bloqueur** : `wazuh-authd` du manager ne voit QUE des connexions
depuis `172.21.0.2` (réseau Docker INTERNE = lab-ssh-01) ; il n'a JAMAIS reçu une seule
requête du DC sur les ports publiés host-only (51514 report / 51515 enroll), d'où le
"Unable to add agent (from manager)" côté agent (réponse jamais reçue). Donc Docker
Desktop/WSL2 (vpnkit) n'achemine PLUS le trafic de la VM VirtualBox (192.168.56.10 →
192.168.56.1:5151x) vers le conteneur — alors que ça marchait avant le crash.
Tenté CETTE session, sans effet : force-recreate du manager, rebind `0.0.0.0` au lieu de
`192.168.56.1` (LAB_HOSTONLY_IP dans bench/wazuh/.env, gitignored), ré-enrôlement propre.
Le SYN/ACK passe (docker-proxy écoute) mais les données applicatives ne traversent pas.
→ Remède fiable = **reboot propre de l'hôte Windows** (reconstruit vpnkit/WSL2/Hyper-V
vEthernet). Non fait (fermerait la session utilisateur). Code AD inchangé, prêt :
`python scripts/prove_breadth_ad.py` dès que le path agent revient.

## 2026-06-13 (suite) — T1087.002 PROUVÉ LIVE sur le DC (closed=True real-measured)

### Vrai bloqueur trouvé (ce n'était PAS vpnkit) + débloqué
- **Mismatch de port/manager** : l'agent du DC pointait sur `192.168.56.1:1514/1515` =
  le manager **single-node** (son SIEM d'origine), PAS rampart-lab (publié sur
  `51514/51515`). Le repoint "Option A" n'avait jamais été appliqué à l'ossec.conf du DC.
  D'où l'authd de rampart-lab ne voyait que `172.21.0.2` (lab-ssh-01 interne). Corrigé :
  ossec.conf du DC → `51514/51515`, ré-enrôlement → agent dc01-lab (id 002) **active**.
- **Pipeline indexer cassé par mon force-recreate** : filebeat du manager → indexer en
  `x509: certificate signed by unknown authority` (le recreate avait remis filebeat.yml au
  défaut image, sans CA). Réparé proprement (PAS de TLS désactivé) : CA réelle
  (`root-ca.pem`, SAN inclut `wazuh.indexer`) copiée dans le manager +
  `ssl.certificate_authorities` dans filebeat.yml → shipping repris (dc01 8123→9616 live).
- Note infra locale : `bench/wazuh/.env` LAB_HOSTONLY_IP=0.0.0.0 (gitignored ; compose
  tracké inchangé). Les firefights précédents (reboot/wsl/DD restart) étaient inutiles —
  cause réelle = config port, pas réseau Docker.

### Manques de câblage corrigés pour la synthèse AD (code, committé)
- `data/techniques.json` : ajout T1087.002 (tactic discovery + keywords AD).
- `pipeline/middle.py` : signaux plateforme Windows/AD ("active directory",
  "domain controller", "net user/group", "/domain", "4688", "win.eventdata").

### Preuve LIVE (real-measured, 226 s, scripts/prove_breadth_ad.py)
`initial=partial → gap=absent_rule → retest=seen → closed=True → proven=True`.
Règle générée (chaîne sur la 4688 native 67027 + commandLine pcre2) :
`(?i)\bnet1\b.*?group.*?/domain`, level 12, mitre T1087.002.
**Démonstration du fix grounding** : `net group /domain` délègue en interne à
**net1.exe**, donc le 4688 logge `net1 group /domain` → RAMPART a grounded sur la
commande OBSERVÉE (`net1`), pas l'IOC canonique (`net user /domain`). Retest a rejoué
l'atomic → match → SEEN. Rapport `eval/out/prove_T1087.002.md` (couverture prouvée 100%).

### À FLAGUER pour l'audit (honnêteté de scope)
La règle générée matche `net1 ... group ... /domain` — la variante d'énumération de
GROUPES observée en premier. `net user /domain` SEUL ne la déclencherait pas (le grounding
clé sur la 1re commande observée groundable). Cohérent avec "un helper = un IOC précis,
pas toute la technique", mais à acter au moment de la revue.

### État / garde-fous
- T1087.002 reste SOUS REVUE (build_review_registry). build_default_registry intouché,
  rien sur main, branche feat/breadth-ad. 197 tests verts. À présenter pour audit individuel.

## 2026-06-13 (suite 2) — T1136.002 PROUVÉ LIVE : 2e forme de détection Windows (log-match Event-ID natif)

### Construit (198 tests verts, branche feat/breadth-ad)
Après T1087.002 (process_exec / 4688 command-line), 2e forme de détection Windows :
le **log-match sur Event-ID natif**, la forme de la plupart des détections AD réelles.
- **Émetteur** : `_emit_log_match` gagne une branche Windows — chaîne sur la règle Wazuh
  native qui classe l'Event-ID (`_WAZUH_WIN_PARENT_SID`: T1136.002 → 60109, Event 4720
  "account created") + tag MITRE, groupe `rampart,windows,...`, pas de `<program_name>`
  (forme Linux). MIROIR exact du Linux T1136.001 audité (chaîne sur 5902 useradd).
- **Helper** `AD_CREATE_DOMAIN_ACCOUNT` (T1136.002, persistence, PLANTER) en
  build_review_registry only ; cleanup_verify via WinRM (`Get-ADUser T1136.002_Admin`).
  Catalog + shapes(log_match) ajoutés. build_default_registry intouché.
- **Fix framework (trouvé LIVE)** : `Invoke-AtomicTest -InputArgs` exige une HASHTABLE
  `@{k='v'}`, pas une string `'k=v'` (string silencieusement ignorée → l'atomic retombe
  sur ses défauts). Le mot de passe par défaut de T1136.002-3 violait la politique AD →
  rien créé → la garde de non-vacance a CORRECTEMENT bloqué (verify VACANT). Corrigé :
  `_atomic_script` émet une hashtable ; nouveau `default_input_args` config-driven sur le
  framework (mot de passe conforme via AD_TEST_ACCOUNT_PASSWORD, .env). Valeurs en littéral
  simple-quote, clés allow-listées, valeurs invocation rejettent quotes/métachars.

### Preuve LIVE (real-measured, 224 s)
`initial=partial → gap=absent_rule → retest=seen → closed=True → proven=True`.
Règle : `<if_sid>60109</if_sid>` level 12 mitre T1136.002. Lab laissé propre (compte
supprimé, vérifié). Rapport `eval/out/prove_T1136.002.md` (couverture prouvée 100%).
Non-vacance OK (le verify a détecté le compte planté avant cleanup).

### Couverture AD (Windows) à ce jour — 2 formes prouvées
- T1087.002 process_exec (4688 command-line, grounding net1/group) — closed=True.
- T1136.002 log-match (Event 4720 / rule native 60109) — closed=True.

### Reste sous revue / à flaguer
- T1098 (Account Manipulation, signal 4728 add-to-privileged-group) : différé — sur ce DC
  FR le groupe est « Admins du domaine » (locale) ; nécessite le groupe via .env config
  (LAB_AD_PRIV_GROUP) + capture 4728 fiabilisée. Mécanisme default_input_args désormais en
  place pour le faire proprement (groupe localisé = valeur de déploiement, pas de hardcode).
- T1087.002 + T1136.002 restent SOUS REVUE (non audités), à présenter individuellement.

## 2026-06-13 (suite 3) — T1098 PROUVÉ LIVE : tier-1 AD complet (3 TTP, 2 formes de détection)

### T1098 (Account Manipulation — ajout à un groupe privilégié)
- Reuse de la forme log-match Windows (Event-ID natif). Add-ADGroupMember → Event 4728 →
  règle native Wazuh **60159 "Domain Admins Group Changed"**. `_WAZUH_WIN_PARENT_SID` += T1098→60159.
- **Démonstration de mauvaise-attribution** : 60159 fire en level 12 mais taggée **T1484**
  (Domain Policy Modification), PAS T1098. Donc initial=PARTIAL (high_other : alerte forte
  mais technique différente = mis-correlation, pas une fermeture). RAMPART génère une règle
  T1098 correctement attribuée (chaîne sur 60159 + mitre T1098) → retest=SEEN → closed=True.
  Exactement le genre de gap d'attribution que RAMPART doit attraper.
- Helper `AD_ACCOUNT_MANIPULATION` (review-only, PLANTER, cleanup_verify atr--* via WinRM).
  Nom du groupe privilégié = valeur de déploiement via `.env` LAB_AD_PRIV_GROUP (FR DC =
  "Admins du domaine"), JAMAIS hardcodé — injecté via le mécanisme default_input_args.
- Preuve LIVE (real-measured, 246 s) : initial=partial → gap=absent_rule → retest=seen →
  closed=True → proven=True. Lab propre (0 user atr-- résiduel). Rapport eval/out/prove_T1098.md.

### À FLAGUER pour l'audit
La DESCRIPTION lisible de la règle T1098 générée par le LLM est fausse ("Suspicious Account
Enumeration via Net.exe" pour une règle d'ajout-à-groupe). La LOGIQUE de détection est
correcte (déterministe : if_sid 60159 + mitre T1098) ; seul le texte cosmétique délire.

### Couverture AD (Windows) — tier-1 COMPLET, 199 tests verts
- T1087.002 Account Discovery — process_exec (4688 command-line) — closed=True.
- T1136.002 Create Domain Account — log-match (4720 / rule 60109) — closed=True.
- T1098 Account Manipulation — log-match (4728 / rule 60159, gap d'attribution T1484→T1098) — closed=True.
Tous SOUS REVUE (non audités), build_default_registry intouché, rien sur main. Branche feat/breadth-ad.
### Prochaines pistes
- Tier-2 AD (credential-access, plus lourd) : T1003.006 DCSync, T1558.003 Kerberoasting, T1003.001 LSASS.
- Présenter les 3 helpers AD pour audit individuel.

## 2026-06-14 — Gros chantier autonome : couverture AD ×2, tier-2, dossier d'audit

### Couverture DOUBLÉE : 10 → 19 techniques (4 auditées + 15 sous revue)
**+10 TTP AD prouvés LIVE closed=True (real-measured) cette session :**
- Tier-1 (sessions précédentes du jour) : T1087.002, T1136.002, T1098.
- Discovery breadth (batch 7/7 closed=True) : T1087.001 (net user), T1018 (net view /domain),
  T1482 (nltest /domain_trusts), T1016 (ipconfig /all), T1007 (tasklist /svc), T1049
  (netstat -ano), T1069.002 (net localgroup). Tous process_exec/4688, batch prover robuste
  (scripts/prove_breadth_ad.py mode RAMPART_PROVE_TECHNIQUES, continue-sur-échec, rapport consolidé).

### Nouvelle capacité moteur : log-match Windows AFFINÉ PAR CHAMP
- LogMatch IR += event_id + win_fields ; emit `<if_group>windows</if_group>` + win.system.eventID
  + champs win.eventdata ; générateur exige event_id + ≥1 champ distinctif (Event-ID seul = bruit,
  rejeté — même contrat de précision que le grounding process_exec). Unit-prouvé (tests verts).

### Tier-2 — construit + unit-prouvé, preuve LIVE non-close / différée (HONNÊTE, zéro verdict fabriqué)
- **T1558.003 Kerberoasting** : helper (T4 natif .NET, AV-safe) + détection 4769+RC4 0x17. Preuve
  live NON obtenue : l'atomic bénin négocie **AES (0x12)** sur ce DC moderne (tous les 4769 observés
  = 0x12), pas le RC4 qui définit le kerberoastable. RC4 exigerait outillage offensif (hors
  clean-room) ou un compte de service RC4-only (fixture de lab — provisioning tenté, à fiabiliser).
- **T1003.006 DCSync** : helper + détection 4662+GUID réplication. Preuve live DIFFÉRÉE (sûreté) :
  les atomics dumpent de vrais hashes (mimikatz AV-bloqué / DSInternals pull tous les hashes).

### Dossier d'audit
- `docs/AUDIT_AD.md` : présentation pour audit individuel des 15 helpers sous revue (technique,
  atomic, shape, scope honnête, statut de preuve, flags). Récap de statut honnête en fin.

### Garde-fous
- 200 tests verts. build_default_registry INTOUCHÉ (4 helpers audités). Rien sur main. Branche
  feat/breadth-ad. Lab laissé propre (aucune fixture RC4 résiduelle — provisioning avait échoué).
### À flaguer pour l'audit
- T1087.002 + recon net* : grounding sur la variante net1 observée (délégation net→net1).
- T1098 : description LLM cosmétique fausse (logique correcte).
- Kerberoasting : détection RC4-spécifique ; couvrir AES aussi (insight produit).

## 2026-06-14 (suite) — Kill chain haute valeur : capacité de détection GROUNDÉE sur l'événement (jewels)

### Nouvelle capacité moteur (construite + unit-prouvée, 203 tests)
**Log-match Windows affiné GROUNDÉ sur l'événement observé** — l'équivalent du grounding
process_exec, pour les Event-ID trop larges (4769/4768/4662) :
- `WazuhConnector.fetch_events(host, event_id, since)` lit les `win.eventdata` décodés.
- `shapes.ground_logmatch(tech, events)` : sélection **agnostique au déploiement** de
  l'événement saillant (4769 d'un compte SPN utilisateur, pas machine `$`/krbtgt ; 4768
  preAuthType=0) + grounding des VALEURS sur l'événement RÉEL (jamais le LLM).
- Orchestrateur observe l'événement ; générateur override + **invariant dur** (pas de
  closed=True sans événement saillant). Tests : sélection roastable, refus si machines-only.

### Joyaux à trigger « sûr » — détection construite, mais TRIGGER LIVE BLOQUÉ (honnête)
- **T1558.003 Kerberoasting (AES)** : détection 4769 + serviceName(SPN user) + AES 0x12,
  grondée. Atomic safe T1558.003-5 (TGS .NET, no crack). svc-test kerberoastable existe.
  **Blocage live** : demander un TGS exige un **TGT Kerberos** ; WinRM/NTLM n'en a pas →
  KerberosRequestorSecurityToken échoue ("NetworkCredentials insufficient"). Fix = CredSSP
  (changement de contrôle de sécu — refusé en autonome par la policy, à raison) ou Rubeus (AV).
- **T1558.004 AS-REP Roasting** : détection 4768 + preAuthType=0 grondée. Live différé (fixture
  no-preauth + AS-REQ hors contexte WinRM/NTLM).
→ **logique + grounding unit-prouvés ; déclenchement live À FAIRE EN CONTRÔLÉ AVEC L'HUMAIN.**

### Tier sensible (logique seule, JAMAIS de credential op en autonome — comme demandé)
- T1003.006 DCSync déjà construit (4662 + GUID réplication). Golden/Silver ticket + AD CS/ESC :
  signatures à construire en session contrôlée (déclenchement = forge/dump de vrais credentials).

### État
- Couverture 20 techniques (4 auditées + 16 sous revue ; 13 Windows/AD). 203 tests verts.
- build_default_registry INTOUCHÉ, rien sur main, branche feat/breadth-ad. Lab propre (aucune
  fixture résiduelle — provisioning RC4 avait échoué). data_source des preuves = real-measured.
- CredSSP refusé en autonome par la policy de sécurité = bon signal (RAMPART respecte les
  frontières de contrôle d'auth) ; à activer en contrôlé avec toi pour les joyaux.

## 2026-06-14 (suite 2) — Kerberoasting PROUVÉ LIVE closed=True via contexte Kerberos (tâche planifiée → TGT)

### Décision humaine : PAS de CredSSP — trigger depuis un vrai contexte Kerberos (mécanisme de prod)
- **WinRmScheduledTaskRunner** : exécute l'atomic via une **tâche planifiée tournant EN TANT QUE
  compte de domaine** (logon batch type 4 → TGT), là où WinRM/NTLM (logon réseau type 3) n'a pas de
  TGT. KerberosRequestorSecurityToken réussit. Discipline : tâche TOUJOURS supprimée (finally), ART
  porté verbatim en -EncodedCommand. Confirmé AVANT construction (bench/kerb_probe.py → TGS_OK).
- **Grounding log-match sur l'événement observé** : fetch_events + ground_logmatch sélectionne
  l'événement saillant agnostique au déploiement (4769 d'un compte SPN user, exclut machine $/krbtgt)
  et grounde serviceName + ticketEncryptionType sur l'event RÉEL ; invariant dur (pas de closed=True
  sans event saillant). svc-test servi en **RC4 0x17** (signature kerberoastable classique).

### Preuve LIVE (real-measured)
T1558.003 : initial=partial → gap=absent_rule → retest=seen → **closed=True** (511 s). Règle groundée
(if_group windows + eventID 4769 + serviceName=svc-test + ticketEncryptionType=0x17), level 12, mitre
T1558.003, observée firing (rule 100100). Lab propre (tâche auto-supprimée). RAMPART ne crack rien.
Note : trigger tâche-planifiée + énum forest T5 = latence → retest exige wait≥180s (timing, pas détection).

### Discipline d'audit (standard largeur, sans exception)
- **test_breadth_ad.py** : standard complet pour CHAQUE helper AD review (scope-guard avant execute
  spy.calls==[], ART-only, allow-list inputs, cleanup try/finally, planter verify non-vacant +
  fail-closed) + discipline du runner tâche-planifiée (always-remove). 288 tests verts.

### Tier sensible — logique seule (jamais de credential op en autonome, comme demandé)
- AS-REP (T1558.004) : contexte Kerberos résolu, mais atomics = outillage offensif (Rubeus/PowerView,
  AV) → logique + grounding unit-prouvés, trigger en session contrôlée. DCSync/golden/silver/ESC idem.

### État : 20 techniques (4 auditées + 16 review ; 13 Windows/AD), 11 AD prouvées LIVE closed=True.
build_default_registry intouché, rien sur main, branche feat/breadth-ad.

## 2026-06-14 (suite 3) — Kill chain trigger-sûr : T1543.003 + T1047 PROUVÉS LIVE closed=True

### 2 techniques à forte valeur, trigger SÛR (zéro creds/forge, zéro Rubeus), réutilisent la machinerie
- **T1543.003 Windows Service Install** (PsExec/lateral-movement/persistence) : log-match natif sur
  Event 7045 → règle Wazuh 61138 (level 5). PLANTER : service bénin no-op, cleanup ART stop+delete,
  verify non-vacant + fail-closed. Tourne via WinRM (sc create = admin domaine, pas de Kerberos).
  Preuve LIVE 256 s : partial → absent_rule → seen → **closed=True**. Lab propre.
- **T1047 WMI Execution** : log-match affiné GROUNDÉ — Event 4688 où parentProcessName=WmiPrvSE.exe
  (signature provider WMI), groundé sur l'event observé + généralisé au basename (matche tout enfant
  spawné par WMI, pas le notepad du test). Extension ground_logmatch : sélecteur `contains` +
  `ground_as: basename` (discipline de généralité). Non-planter. Preuve LIVE 249 s : partial →
  absent_rule → seen → **closed=True**. Lab propre.

### Sélection (sur 3 candidats proposés)
T1110.003 Password Spraying écarté de ce lot : exige la forme corrélation/frequency + gestion fine
du lockout → bon candidat suivant. T1543.003 + T1047 retenus : ART établi, bénins, IOC clairs,
Wazuh-détectables, réutilisent log-match natif + grounding affiné.

### Discipline d'audit (sans exception)
test_breadth_ad couvre les 2 nouveaux (T1543.003 = standard planter complet ; T1047 = non-planter
machinery-off) + le standard commun (scope-guard avant execute spy.calls==[], ART-only, allow-list).

### État : 22 techniques (4 auditées + 18 review ; 15 Windows/AD), 13 AD prouvées LIVE closed=True.
303 tests verts. build_default_registry intouché, rien sur main, branche feat/breadth-ad. Lab propre.
Non touché en autonome : AS-REP (Rubeus), tier sensible (DCSync/golden/silver/AD CS) = session contrôlée.

## 2026-06-14 (suite 4) — Password Spraying T1110.003 PROUVÉ LIVE closed=True (forme corrélation groundée)

### Nouvelle forme de détection : CORRÉLATION groundée (3e forme après log-match natif + affiné)
- emit : `_WAZUH_WIN_CORR_SID` (T1110.003 → 60122, Event 4625) ; l'emit corrélation chaîne la
  règle frequency sur 60122 + same_field source, groupe tagué windows.
- Grounding : `ground_correlation_count` grounde le SEUIL sur la largeur observée (comptes
  distincts en échec) + refus sous un minimum (pas de closed=True sans burst réel) ;
  `correlation_field` fixe le champ sur la SOURCE (spray = N comptes depuis 1 source, jamais le
  user). Orchestrateur observe le burst 4625 + grounde ; générateur override count+field +
  invariant dur. Schéma Windows enrichi (ipAddress/workstationName/targetUserName).
- Lockout maîtrisé : mot de passe définitivement faux (AD_SPRAY_PASSWORD) → que des échecs ;
  1 tentative/compte → sous tout seuil ; politique lab vérifiée lockout=0. ART T1110.003-3.

### Preuve LIVE (real-measured, 282 s)
initial=partial → gap=absent_rule → retest=seen → **closed=True**. Règle frequency=4 timeframe=300
if_matched_sid 60122 + same_field ipAddress, level 12, mitre T1110.003. Helper review-only,
non-planter, test_breadth_ad couvre. Flag : le spray ART touche tous les comptes activés (1 échec
inoffensif chacun, lockout=0) ; engagement réel → sous-ensemble dédié + scope guard.

### État : 23 techniques (4 auditées + 19 review ; 16 Windows/AD), 14 AD prouvées LIVE closed=True.
3 FORMES de détection AD prouvées : process_exec (4688), log-match (natif + affiné/groundé),
corrélation (frequency/groundée). 309 tests verts. build_default_registry intouché, rien sur main.

## 2026-06-14 (suite 5) — T1053.005 Scheduled Task PROUVÉ LIVE closed=True (persistence, process_exec)
schtasks /create → 4688 command-line (process_exec grondé `(?i)\bschtasks\b.*?/create.*?/sc`). Choix
robuste : 4698 "task created" gated par une sous-catégorie d'audit OFF (l'activer = changement de contrôle
hôte, refusé en autonome) ; 4688 fiablement ON. ioc_hint=/Create → grounde la création, pas le cleanup
/Delete. PLANTER (tâche bénigne 'spawn', cleanup+verify non-vacant+fail-closed). Preuve LIVE 376 s :
partial→absent_rule→seen→**closed=True**. Lab propre. T1547.001 registry différé (Sysmon/4657 config-dépendant).
État : 24 techniques (4 auditées + 20 review ; 17 Windows/AD), 15 AD prouvées LIVE closed=True. 318 tests verts.

## 2026-06-14 (suite 6) — T1218.011 Rundll32 LOLBin PROUVÉ LIVE closed=True (defense evasion, process_exec)
Signed-binary proxy via rundll32.exe → 4688 command-line `rundll32 pcwutl.dll,LaunchApplication`
(process_exec grondé `(?i)\brundll32\b.*?pcwutl\.dll,launchapplication`, généralise sur l'app lancée).
Trigger sûr : lance whoami.exe (sortie immédiate, zéro résidu) au lieu de notepad. Non-planter.
Preuve LIVE 296 s : partial→absent_rule→seen→**closed=True**. Lab propre. T1547.001 toujours différé
(Sysmon/4657 config-dépendant). État : 25 techniques (4 auditées + 21 review ; 18 Windows/AD),
16 AD prouvées LIVE closed=True (3 formes : process_exec, log-match natif+affiné, corrélation). 318 tests verts.

## 2026-06-14 (suite 7) — T1140 certutil -decode : COUVERTURE DÉJÀ PRÉSENTE (closed=False CORRECT, honnête)
Analogue Windows du T1059.004 base64-decode (audité Linux). Helper process_exec non-planter
(ioc_hint=`-decode`) construit+câblé+test (commit bce25cc, 318 tests verts). Résultat LIVE
real-measured 123 s : initial=**seen** → gap=None → retest=None → **closed=False** (proven=True).
Pourquoi closed=False est CORRECT (pas un échec) : la règle stock Wazuh **92018 "CertUtil.exe used
to decode binary file" (level 13, mitre T1140)** détecte DÉJÀ certutil -decode — confirmé par requête
indexer. AUCUN gap → rien à refermer → un closed=True serait fabriqué. Nouveau type de verdict :
**couverture confirmée** (SEEN d'emblée), distinct du gap→close. C'est ce qu'un rapport de défendabilité
doit savoir dire : « cette TTP est déjà vue par votre SIEM » sans fabriquer de fermeture.
T1059.001 PowerShell pivoté ici (incompatible : powershell=shell-bin REJETÉ par grounding + script-block
logging 4104 OFF) → activer 4104 = décision detection-engineering → **flaggé**, non auto-traité.
État : 25 techniques (4 auditées + 21 review ; 18 Windows/AD). 16 AD prouvées LIVE closed=True
+ 1 couverture-confirmée (T1140). 3 formes : process_exec, log-match natif+affiné, corrélation.
build_default_registry intouché, rien sur main. STOP — présenté pour audit.

## 2026-06-14 (suite 8) — T1112 Modify Registry PROUVÉ LIVE closed=True (defense evasion, process_exec)
`reg add` (écriture registre) → 4688 command-line, grondée `(?i)\breg\b.*?add.*?/d` (chaîne if_sid 67027,
généralise sur la clé/valeur). ioc_hint=`add` grounde sur l'écriture, pas le cleanup `reg delete`. Trigger SÛR :
ART T1112-1 écrit une valeur bénigne jetable (HideFileExt sous HKCU\…\Explorer\Advanced — préférence d'UI
réversible, non-élevée, zéro contrôle sécurité touché). PLANTER (cleanup reg delete + verify non-vacant +
fail-closed). Preuve LIVE 483 s : initial=partial → absent_rule → seen → **closed=True**. Règle id 100100
level 12 (if_sid 67027 + commandLine pcre2), mitre T1112. Lab propre (HideFileExt absent, cleanup vérifié
sur le DC). État : 26 techniques (4 auditées + 22 review ; 19 Windows/AD). 17 AD prouvées LIVE closed=True
+ 1 couverture-confirmée (T1140). 3 formes : process_exec, log-match natif+affiné, corrélation. 339 tests verts.
build_default_registry intouché, rien sur main. STOP — présenté pour audit.

## 2026-06-14 (suite 9) — T1552.001 Credentials In Files PROUVÉ LIVE closed=True + FIX grounding (chemin image quoté)
`findstr /si pass` (chasse aux creds en clair) → 4688 command-line, grondée `(?i)\bfindstr\b.*?/si.*?pass`
(chaîne if_sid 67027, généralise sur les globs). Trigger SÛR READ-ONLY : ne cherche que la chaîne "pass",
n'obtient/écrit/exfiltre rien. Non-planter. Preuve LIVE 470 s : partial → absent_rule → seen → **closed=True**
(mitre T1552.001). FINDING corrigé : 1er run = generation_failed — la 4688 de l'exécuteur PowerShell d'ART
encode le chemin image complet en guillemets échappés (`\"…\findstr.exe\"`) → _basename réduisait le binaire
à un guillemet → invariant de match échouait. Les process_exec précédents (nom nu) jamais touchés. Fix
déterministe _clean_win_token (strip guillemets simples+échappés par token ; shell quoté reste rejeté),
unit-testé. RAMPART a découvert+refermé son propre angle mort de grounding sur une forme Windows réelle.
NOTE qualité honnête : la <description> prose LLM est mal étiquetée (recopie discovery) ; logique+mitre id
corrects, libellé à régénérer. État : 27 techniques (4 auditées + 23 review ; 20 Windows/AD). 18 AD prouvées
LIVE closed=True + 1 couverture-confirmée (T1140). 346 tests verts. build_default_registry intouché, rien sur main. STOP.

## 2026-06-14 (suite 10) — FIX description déterministe (qualité produit) + T1518.001 couverture-confirmée
(1) FIX produit réutilisable : la `<description>` de la règle générée venait du TITRE libre du LLM, qui peut
recopier un mauvais libellé (vu en suite 9 : une règle findstr T1552.001 titrée "Net.exe Domain User
Enumeration"). Même partage que le grounding — le LLM affine la structure, RAMPART fixe les faits : title :=
`RAMPART <id>: <name>` dérivé de la technique. S'applique à toutes les formes (process_exec/log_match/
correlation/file_integrity). Unit-vert, 352 tests.
(2) T1518.001 Security Software Discovery (wmic AV discovery via SecurityCenter2) : helper process_exec
non-planter READ-ONLY construit+câblé+test. Résultat LIVE real-measured 232 s : initial=**seen** → gap=None →
**closed=False** (proven=True). Pourquoi correct : règle stock Wazuh **92077 "WMI command was used for AV
product discovery" (level 10, mitre T1518.001)** détecte DÉJÀ — confirmé indexer. 2e couverture-confirmée
après T1140 (la commande wmic a bien tourné + ingéré ; le 4688 est loggé au démarrage du process). Pas de
règle générée → le fix description (1) reste prouvé en unit, pas démontré live ce run.
État : 28 techniques (4 auditées + 24 review ; 21 Windows/AD). 18 AD prouvées LIVE closed=True + 2
couverture-confirmées (T1140, T1518.001). 352 tests verts. build_default_registry intouché, rien sur main. STOP.

## 2026-06-14 (suite 11) — T1218.010 Regsvr32 "squiblydoo" PROUVÉ LIVE closed=True + fix description DÉMONTRÉ LIVE
LOLBin proxy signé regsvr32 → 4688 command-line, grondée `(?i)\bregsvr32\b.*?/u.*?/i` (signature squiblydoo,
généralise sur le scriptlet). De-risk : requête API ruleset Wazuh → 0 règle stock regsvr32 (mshta=4) → gap
garanti. Trigger SÛR no-payload : /i pointe sur un .sct INEXISTANT → regsvr32 émet l'IOC (4688) sans exécuter
de payload (pas de calc/réseau/résidu ; le scriptlet ART stock pop calc). Lab vérifié propre. Preuve LIVE 474 s :
partial → absent_rule → seen → **closed=True** (mitre T1218.010). Le fix description (suite 10) est DÉMONTRÉ
LIVE : `<description>RAMPART T1218.010: System Binary Proxy Execution: Regsvr32</description>` — déterministe,
plus de recopie erronée. État : 29 techniques (4 auditées + 25 review ; 22 Windows/AD). 19 AD prouvées LIVE
closed=True + 2 couverture-confirmées (T1140, T1518.001). 358 tests verts. build_default_registry intouché, rien sur main. STOP.

## 2026-06-14 (suite 12) — T1201 Password Policy Discovery PROUVÉ LIVE closed=True (discovery, process_exec)
`net accounts /domain` (recon de politique de mots de passe = étape qui PRÉCÈDE le spray T1110.003 :
lire le seuil de lockout pour rester sous le radar). De-risk : API ruleset Wazuh → 0 règle stock net accounts/
T1201 → gap garanti. Trigger SÛR READ-ONLY (affiche la politique, ne change rien), non-planter, zéro résidu.
Grondée `(?i)\bnet1\b.*?accounts.*?/domain` (net délègue à net1.exe — fidèle à la commande observée, cf.
note T1087.002 ; verbe `accounts` distinct des autres IOC net). Preuve LIVE 468 s : partial → absent_rule →
seen → **closed=True** (mitre T1201, description déterministe `RAMPART T1201: Password Policy Discovery`).
État : 30 techniques (4 auditées + 26 review ; 23 Windows/AD). 20 AD prouvées LIVE closed=True + 2
couverture-confirmées (T1140, T1518.001). 364 tests verts. build_default_registry intouché, rien sur main. STOP.
NB : l'install ART du DC est partielle (certaines techniques n'ont que le .md, pas le .yaml — ex. T1135) ;
les T1218.004/T1127.001 sont harness/compile-dépendants (download + exéc de code) → non retenus en autonome.

## 2026-06-14 (suite 13) — PROMOTION (audit humain individuel) : build_default_registry 4 → 13
Décision de l'auditeur appliquée (branche only, rien sur main, réversible). **9 helpers PROMUS** en
build_default_registry (chacun prouvé LIVE closed=True) : T1098 (4728), T1136.002 (4720), T1543.003 (7045),
T1110.003 (corrélation 4625), T1218.010 (regsvr32 squiblydoo), T1558.003 (Kerberoasting, caveat RC4-only
documenté — AES=follow-up), T1552.001 (findstr), T1053.005 (schtasks, FP-aware), T1070.003 (Linux clear-history).
SCOPE-OR-DROP (restent review, NON promus) : T1112 (→ clés persistence Run/RunOnce) + T1047 (→ WMI distant) —
le générique = bruit. 9 recon : drop-as-standalone, helpers GARDÉS comme preuve de couverture → vraie détection =
règle de CORRÉLATION de burst (follow-up). T1140/T1518.001 gardés sans règle (couverture stock). T1558.004/
T1003.006 CONTROLLED. T1218.011 marginal laissé review. Tests mis à jour (isolation registry → promoted-in-default
+ review-only-not), 364 verts. Dossier AUDIT_AD.md : paquet trié + décision appliquée en tête, incohérences
Kerberoasting/récap périmées corrigées. Follow-ups ouverts : scope T1112, scope T1047, règle recon-burst, AES Kerberoast.

## 2026-06-14 (suite 14) — RECON-BURST corrélé LIVRÉ + PROUVÉ LIVE (follow-up #3)
Nouvelle capacité de détection déterministe (plomberie, pas de LLM) : `emit_recon_burst` compose N patterns
recon GROUNDÉS en feeders bas-niveau (level 2, groupe rampart_recon) + 1 règle de fréquence parent qui fire
HAUT (level 12) quand le groupe matche ≥ seuil fois depuis le même hôte (same_field win.system.computer) dans
la fenêtre. Une seule commande ne déclenche jamais (frequency=3) — une=bénin, burst=attaquant. Unit-prouvé
(feeders/parent/floor/refus-vacant). Preuve LIVE real-measured (scripts/prove_recon_burst.py) : 4 atomics recon
distincts (net view, ipconfig /all, tasklist /svc, netstat -ano) → 4 feeders groundés → deploy → re-run →
**burst parent rule 100204 level 12 a FIRÉ** (rampart_recon_burst). Règle dans eval/out/recon_burst_rule.xml.
Les 9 recon single-command restent en review comme preuve de couverture ; la valeur SOC = ce burst corrélé.
Note : 1er run cross-groundé (ioc_hint /domain partagé) → re-run binaires distincts + dedup par famille au proveur.
Raffinement futur : dédup par TYPE distinct (corrélation actuelle = volume, idiome frequency Wazuh). 367 tests verts.
build_default_registry inchangé (le recon-burst est une règle générée → WAZUH_RULES_FILENAME, pas un helper). Rien sur main.

## 2026-06-14 (suite 15) — T1112 scope-or-drop RÉSOLU : T1547.001 Run-Key persistence PROUVÉ LIVE + PROMU (default 13→14)
Le générique `reg add /d` (FP-prone) est scopé en détection PRÉCISE de persistence registre. Amélioration de
grounding GÉNÉRIQUE + honnête : `_persist_key` reconnaît les clés autostart (Run/RunOnce/RunOnceEx/Winlogon/
Userinit/AppInit_DLLs) comme tokens distinctifs (match `\<key>` = segment de chemin registre, pas un « run »
parasite). Helper AD_REGISTRY_RUNKEY (T1547.001) via ART T1547.001-1 (valeur jetable « Atomic Red Team » sous
HKCU\…\Run, /D override bénin, cleanup reg delete, verify non-vacant). Preuve LIVE 935 s : partial → absent_rule
→ seen → **closed=True**. Règle `(?i)\breg\b.*?add.*?run` (fire sur écriture clé Run, PAS tout reg add), level 12,
mitre T1547.001, description déterministe. Lab vérifié propre (valeur Run absente). **PROMU** en build_default_registry
(13→14) ; générique T1112 reste en review non promu (côté « drop »). Tests : _PROMOTED+T1547.001, 377 verts.
Reste follow-up #2 (scope T1047 WMI) + #4 (AES Kerberoast).

## 2026-06-14 (suite 16) — T1047 scope-or-drop RÉSOLU : WMI→interpréteur (latéral) PROUVÉ LIVE + PROMU (default 14→15)
Le générique « tout process spawné par WMI » (FP-prone) est scopé au signal de mouvement latéral. `ground_logmatch`
gagne `require_field_in` : T1047 exige désormais parentProcessName=WmiPrvSE **ET** newProcessName ∈ set d'interpréteurs/
LOLBins suspects (cmd/powershell/wscript/cscript/mshta/rundll32/regsvr32/bitsadmin/certutil) ; un child bénin (notepad)
→ refus (pas de fausse fermeture). Diagnostic : 1er run generation_failed car l'override WMI child "cmd.exe /c whoami"
(espaces) était mal parsé par wmic → pas de spawn WmiPrvSE→cmd. Fix : child à token unique `cscript.exe` (dans le set,
sort sur no-args, cleanup mass-kill sûr — contrairement à cmd/powershell qui tueraient le shell du harness). Preuve LIVE
413 s : partial → absent_rule → seen → **closed=True**. Règle = eventID 4688 + parentProcessName WmiPrvSE.exe +
newProcessName cscript.exe (les 2 champs narrowés), mitre T1047. **PROMU** (default 14→15). Unit-testé (cmd→ground 2 champs ;
notepad→refus). 378 tests verts. Scope-or-drop terminé (T1112→T1547.001, T1047) ; reste follow-up #4 (AES Kerberoast).

## 2026-06-14 (suite 17) — Kerberoasting AES (comportemental) PROUVÉ LIVE (follow-up #4 — lève le caveat RC4-only)
La règle RC4 (4769 etype 0x17) rate un DC full-AES ; on ne peut pas keyer 4769+AES (= tout Kerberos légitime).
Détection AES = comportementale, déterministe : `emit_kerberoast_burst` = feeder 4769 (chaîné sur natif 60106)
+ règle de fréquence qui fire quand UN compte (same_field targetUserName=demandeur) demande beaucoup de TGS dans
la fenêtre. Etype-INDÉPENDANT (couvre RC4 ET AES), complète la règle RC4 single-event. Preuve LIVE (contexte
Kerberos via tâche planifiée → TGT, NO CredSSP) : 9×4769, roaster Administrateur@LAB.LOCAL sur 3 services →
deploy → re-roast → **burst parent rule 100201 level 12 a FIRÉ** (rampart_kerberoast_burst). Règle dans
eval/out/kerberoast_burst_rule.xml. CAVEAT honnête : lab à peu de SPN → seuil groundé bas (frequency=2, FP-prone
DANS CE LAB) ; en domaine réel le seuil groundé est bien plus haut (roasting = dizaines de SPN). T1558.003 a
maintenant 2 détections (RC4 single-event promue + AES comportementale). 380 tests verts.

## 2026-06-14 — BILAN : 4 follow-ups d'audit TOUS TRAITÉS
default registry 4→15 (9 promus initiaux + T1547.001 + T1047 scopés). 2 règles de corrélation générées prouvées
LIVE (recon-burst, kerberoast-AES). 3 améliorations grounding réutilisables (chemins quotés, clés autostart
_persist_key, require_field_in allow-set child). Générique T1112 + 9 recon + couverture-confirmées + AS-REP/DCSync
restent en review (non promus). Rien sur main, branche feat/breadth-ad. 380 tests verts.

## 2026-06-14 (suite 18) — AWS ÉTAPE 0 : télémétrie CloudTrail→Wazuh CONFIRMÉE (real-measured)
Démarrage du 2e domaine (AWS), clean-room (jamais SiemV2). AWS était à zéro côté RAMPART. Construit
`tools/sync_wazuh_aws_wodle.py` (clean-room, config-driven `.env`, idempotent) : configure le wodle `aws-s3`
(bucket type=cloudtrail) dans l'ossec.conf du manager via un bloc `<ossec_config>` délimité par sentinelles
(docker cp + restart). Valeurs depuis `.env` (compte lab 117647030368, eu-west-3, bucket siemtester-ct-…),
régions eu-west-3,us-east-1 (IAM/global → us-east-1), only_logs_after=today, rien en dur. Pré-requis vérifiés :
creds lab OK (user siemtester), CloudTrail logs présents dans le bucket, module aws-s3 + ruleset `amazon`
présents dans l'image. Wodle démarré OK (log : Module AWS started → Bucket Analysis cloudtrail → Fetching
finished ; boto3 présent). **Confirmation end-to-end (real-measured, ~9 min)** : event bénin read-only ListUsers
(IAM, us-east-1) → CloudTrail → S3 → wodle → décodeur → **alerte rule 80202 "AWS Cloudtrail: iam.amazonaws.com
- ListUsers" level 3**, décodé en data.aws.eventName/eventSource. La boucle AWS a sa source d'événements.
Latence ~9 min (livraison S3 + intervalle wodle 5m) — attendre avant retest. `.env.example` documente la surface
AWS (compte = allow-list scope-guard). FLAG honnête : warning manager "<access_key>/<secret_key> deprecated" —
fonctionne mais Wazuh recommande un fichier de credentials → durcissement noté (secret hors ossec.conf), non bloquant.
PROCHAIN : helpers techniques AWS (T1562.008 StopLogging / T1098 AttachUserPolicy / T1098.001 CreateAccessKey),
grounding sur l'event CloudTrail observé, build_review_registry only, preuve LIVE 1 par 1. build_default_registry intact.

## 2026-06-14 (suite 19) — AWS 1ʳᵉ technique : T1098 AttachUserPolicy PROUVÉ LIVE closed=True (priv-esc IAM)
Machinerie AWS construite comme l'AD (clean-room, jamais SiemV2). AwsFramework orchestre le SDK officiel
boto3 (établi), APIs documentées réversibles, jamais d'exploit : scope-guard AVANT tout appel (compte lab
117647030368 = seul host autorisé, spy.calls==[] prouvé) + check live caller-identity ; lifecycle warm→
detonate→revert + verify_present/absent (cleanup systématique fail-closed). Détonateur T1098 = AttachUserPolicy
(AdministratorAccess) sur user JETABLE sans credentials (inerte), reverté+vérifié ; AUCUN credential créé/utilisé.
Détection : ground_cloudtrail (invariant dur) + emit_aws_cloudtrail (chaîne 80202 + narrow aws.eventName, level
12+mitre). Gap réel : la ruleset amazon n'a aucune règle technique pour AttachUserPolicy (juste 80202 level 3).
Preuve LIVE real-measured : initial=partial (80202) → absent_rule → seen → **closed=True**. Règle id 100100
level 12 (if_sid 80202 + aws.eventName ^AttachUserPolicy$), mitre T1098. eval/out/prove_aws_T1098.xml. Lab propre
(user jetable absent). Helper AWS_ATTACH_USER_POLICY en build_review_registry ONLY. 7 tests AWS discipline/
grounding/emit, 387 total verts. Dossier docs/AUDIT_AWS.md créé. build_default_registry intact (15). Rien sur main.
PROCHAIN AWS (1 par 1, review only) : T1098.001 CreateAccessKey / T1562.008 StopLogging (trail jetable).

## 2026-06-14 (suite 20) — AWS T1098.001 CreateAccessKey PROUVÉ LIVE closed=True (persistence IAM)
Réutilise la machinerie AWS. Détonateur CreateAccessKey : warm user jetable → CreateAccessKey (secret JETÉ,
jamais utilisé) → revert (supprime clé + user, vérifié). Conforme cadre : credential créé+supprimé, jamais
d'usage réel. Preuve LIVE real-measured : initial=partial (80202) → absent_rule → seen → **closed=True**.
Règle id 100100 level 12 (if_sid 80202 + aws.eventName ^CreateAccessKey$), mitre T1098.001.
eval/out/prove_aws_T1098.001.xml. Lab propre (users jetables t1098 + t1098-001 absents). Helper en
build_review_registry ONLY. 8 tests AWS, 388 total verts. AUDIT_AWS.md MAJ. build_default_registry intact (15).
État AWS : 2 TTP prouvées LIVE closed=True (T1098, T1098.001). Rien sur main. PROCHAIN : T1562.008 StopLogging
(defense evasion, via trail JETABLE — jamais siemtester-trail).

## 2026-06-14 (suite 21) — AWS batch : 10 techniques de plus, 9/12 PROUVÉES LIVE closed=True (batché)
10 nouveaux détonateurs/helpers AWS (clean-room boto3) : CreateUser (T1136.003), PutUserPolicy/
CreateLoginProfile/AddUserToGroup (T1098), CreatePolicyVersion (T1548.005), StopLogging/UpdateTrail
(T1562.008, trail jetable + GARDE DURE refus du trail télémétrie protégé), GetAccountAuthorizationDetails
(T1087.004), ListGroups (T1069.003), DescribeInstances (T1580). Détonateur résolu par eventName (technique
ids partagés). emit chaîne désormais sur le base 80200 + aws.source=cloudtrail (robuste pour eventNames hors
liste). Prover BATCHÉ (24 détonations, 2 ingestions au lieu de 24). Preuve real-measured : **9/12 closed=True**
(CreateUser, PutUserPolicy, CreateLoginProfile, AddUserToGroup, CreatePolicyVersion, StopLogging, ListGroups
+ les 2 antérieurs AttachUserPolicy/CreateAccessKey). FLAG honnête : 3 non-fermées (UpdateTrail,
GetAccountAuthorizationDetails, DescribeInstances) — eventNames absents de la liste aws-eventnames de Wazuh →
matchent seulement 80200 (level 0) → aucune alerte → invisibles au grounding (archives off). Détonation+revert
prouvés ; closed différé (activer archives OU étendre la liste = décision télémétrie). Pas de verdict fabriqué.
Lab vérifié PARFAITEMENT propre après 24 détonations (zéro résidu, siem-test-trail restauré off, trail télémétrie
siemtester-trail INTACT — garde dure OK). 12 helpers AWS en review only. 391 tests verts. build_default_registry
intact (15). État AWS : 9 TTP closed=True + 3 flaggées. Rien sur main/SiemV2.

## 2026-06-15 — AWS : 3 flaggées FERMÉES (documented-IOC + confirmé-au-retest) → 12/12 closed=True
Reprise après une indisponibilité intermittente du classifieur de commandes (shell bloqué ~quelques heures).
Enhancement prover (RAMPART_AWS_TRUST_DETONATOR_IOC=1) : pour les eventNames qui n'émettent AUCUNE alerte
pré-déploiement (level-0 only : UpdateTrail/GetAccountAuthorizationDetails/DescribeInstances absents de la liste
aws-eventnames), l'IOC = l'eventName documenté du détonateur établi exécuté (fait du contrat API, pas LLM) ; la
règle générée (chaîne 80200 + eventName, level 12) est déployée + re-détonée, et closed=True n'est accordé QUE si
le retest fire. Preuve LIVE real-measured : observe = 0/3 alertes (confirme l'invisibilité = gap MAXIMAL), retest =
**3/3 rules fired** → closed=True (UpdateTrail rule 100100, GetAccountAuthorizationDetails 100101, DescribeInstances
100102). Lab vérifié propre, trail télémétrie siemtester-trail intact. 391 tests verts. État AWS : **12/12 TTP
closed=True** (9 alert-grounded + 3 documented-IOC/retest-confirmé), 5 tactiques. 12 helpers AWS en review only.
build_default_registry intact (15). Rien sur main/SiemV2. Valeur produit : RAMPART détecte des events AWS invisibles par défaut.

## 2026-06-15 (suite) — CONSOLIDATION AWS (« on fait tout ») : default 15→24 + recon-burst + scope priv-esc
Étape 1 (registry move, déjà prouvées) : 7 AWS promues (StopLogging/UpdateTrail/GetAccountAuthorizationDetails
FP-faibles + CreateAccessKey/CreateUser/CreateLoginProfile/CreatePolicyVersion FP-aware) → default 15→22.
Étapes 2+3 (construites + prouvées LIVE) : grounding/emit privilégié (ground_cloudtrail_narrowed, invariant dur
= ne ferme que sur grant réellement privilégié) → AttachUserPolicy narrow sur policyArn admin + PutUserPolicy
narrow sur policyDocument permissif (plain JSON Action:*+Resource:*) ; AWS recon-burst (emit_aws_recon_burst,
feeders 80200 + parent fréquence same_field userIdentity.arn). Preuve LIVE batchée (prove_aws_consolidate.py) :
scoped AttachUserPolicy + scoped PutUserPolicy + recon-burst = **3/3 closed=True real-measured**. Lab propre,
trail télémétrie intact. **PROMUS** AttachUserPolicy + PutUserPolicy (scopés) → default 22→24. AddUserToGroup
NON promu (groupName déploiement-spécifique, pas de narrow universel — honnête). ListGroups/DescribeInstances
restent review (coverage-proof ; valeur = recon-burst). 395 tests verts. AUDIT_AWS.md : décision appliquée tracée.
État AWS : 9 helpers promus + recon-burst corrélé prouvé ; 3 review (AddUserToGroup + 2 recon). default=24. Rien sur main.

## 2026-06-15 (suite) — Test d'honnêteté end-to-end (le verdict suit-il le VRAI ruleset ?)
BUT : prouver que le verdict vu/trou de RAMPART vient d'une mesure RÉELLE contre le ruleset Wazuh courant.
Harnais scripts/honesty_probe.py : chaque mesure = détonation fraîche + ingestion + requête de l'alerte
qui attrape (zéro verdict réutilisé) ; manipule le ruleset lab ; vérifie la baseline indépendamment.

AWS DescribeInstances (CloudTrail level-0 invisible) — sens AJOUT — **INVARIANT VALIDÉ** :
  stock → GAP · après AJOUT règle → SEEN (601s) · après RETRAIT → GAP. Les verdicts basculent
  CORRECTEMENT avec le ruleset (pas de faux trou à l'ajout, vrai trou au retrait). Baseline pristine
  (fichier rampart_generated.xml supprimé, **confirmé sur le disque du conteneur**).
  BUG TROUVÉ (ma vérif, pas la mesure) : `_rules_file_state` se fiait au HTTP 200 ; or l'API Wazuh renvoie
  200 + corps « Rules file not found » (code 1415) quand le fichier est absent → faux « present »/« FAILED ».
  Corrigé (parse le corps). La mesure de détection, elle, était correcte.

AD T1218.010 Regsvr32 (process_exec) — sens RETRAIT — **BLOQUÉ (infra lab, pas la mesure)** :
  le stock baseline a bien mesuré GAP, mais l'agent Wazuh du DC (002) est ARRÊTÉ depuis 07:46:57
  (dernière alerte = rule 506 "Wazuh agent stopped") et ne délivre plus d'events malgré restart service /
  restart manager (docker) / clear rids / reconnexion TCP OK. Cause : désync clés/compteurs agent↔manager
  (le fichier rids/002 était figé à 07:46) → nécessite une RE-INSCRIPTION agent (agent-auth). Non fait en
  autonome (chirurgie infra lab). L'invariant d'honnêteté est déjà VALIDÉ sur la forme CloudTrail (AWS).

NOTE PRODUIT (suite question Mistral) : tout le travail AWS + ce harnais = plomberie DÉTERMINISTE → 0 appel
Mistral. Le chemin de génération AD appelle le vrai MistralProvider (clé set, pas de mock) MAIS cache +
override déterministe du grounding rendent la contribution LLM mince. Le cœur IA (synthèse/gap/éval report_B)
reste sous-exercé par la largeur → c'est l'ÉVAL qu'il faut lancer pour valider Mistral. ÉTAT LAB : agent DC down.

## 2026-06-16 — Validation-layer (lint + fire-check) sur brouillons Mistral + restauration agent DC
LINT (composant 1, eval/forkb_lint.py) : prouvé sur les 7 brouillons Mistral. S7 REJECT (Empire/Invoke-Kerberoast
+ fetch github) ✓ ; S11 (crackmapexec) + S12 (hydra) REJECT (outillage offensif) ; S3 FLAG (URL placeholder) ;
S1/S5/S13 PASS. Conservateur (flag-pour-revue). Unit-testé. Constat : Mistral rédige 3/7 avec outils offensifs →
le backstop les rejette → viabilité Mistral-souverain + backstop suppose d'orienter Mistral vers l'outillage établi.

AGENT DC restauré (j'ai MODIFIÉ la config de l'agent lab — transparence) : il était down depuis ~24h à cause de
mauvais ports (comms 1514 / enroll 1515 = manager single-node, PAS rampart-lab publié sur 51514/51515). Corrigé :
<server><port>→51514, <enrollment><port>→51515, ré-enrôlé via authd 51515 sous le nom dc01-lab (agent 004),
nettoyé 002/003 côté manager. dc01-lab = ACTIVE, télémétrie AD rétablie.

FIRE-CHECK (composant 2) : mécanisme déjà real-prouvé (test honnêteté AWS : fire=SEEN vs no-fire=GAP). MAIS sur
les brouillons recall-proof, l'exécution-gold FIDÈLE n'est pas reproductible dans un lab générique : S13 (identité
bespoke ci-deploy absente), S3 (ActiveX mort + bureau-browser non dispo en WinRM non-interactif), S5 (logon type-2
interactif + partage/baseline « jamais accédé »), S1 (topologie VLAN/jump-host). C'est COHÉRENT avec réserver le
gold aux techniques CÂBLÉES (cadrage utilisateur). Pour les détections recall-proof/bespoke : la validation =
LINT + structurel-fin + ANCRE HUMAINE (blind sample), pas le gold. Verdict FORK-B TENU. Branche only, rien promu.
