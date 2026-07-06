# RAMPART — Dossier d'audit AWS / Cloud (2e spécialisation, SOUS REVUE)

> Helpers AWS construits **clean-room** (jamais SiemV2) sur la branche `feat/breadth-ad`. Aucun
> n'est promu en `build_default_registry` ; rien sur `main`. Tout est **real-measured** sur le
> compte lab (117647030368, eu-west-3 ; user `siemtester`). Compte lab UNIQUEMENT — le scope-guard
> restreint chaque appel API (l'analog de « seulement le DC »).

# ============================================================================
# PAQUET D'AUDIT TRIÉ (2026-06-15) — pour décision rapide. AUCUNE promotion faite.
# ============================================================================

## Résumé exécutif
- **12 helpers AWS sous revue** (review only) ; `build_default_registry` intact (15).
- **12/12 `closed=True` real-measured** : 9 *alert-grounded* (générique 80202 level-3 → règle level-12+mitre)
  + 3 *documented-IOC, invisibles-rendus-détectables* (forte valeur) : **UpdateTrail, GetAccountAuthorizationDetails,
  DescribeInstances** (0 alerte par défaut → règle générée → retest fire).
- **Discipline d'audit** (scope-guard AVANT tout appel · revert try/finally fail-closed · verify_present/absent ·
  inputs allow-listés · framework établi = boto3 uniquement · grounding/invariant) **vérifiée par
  `test_breadth_aws.py` — 391 tests verts** → **VERTE pour tous**. (Runner tâche-planifiée = N/A en AWS.)
  Ta décision porte sur la **VALEUR / FP / narrow**, pas sur des trous de discipline.

## ⚠️ Constat central (FP) — les règles keyent sur l'eventName SEUL
La règle générée = `if_sid 80200 + aws.source=cloudtrail + aws.eventName=^X$`. Donc une règle priv-esc
fire sur **N'IMPORTE QUEL** AttachUserPolicy / PutUserPolicy / AddUserToGroup — **PAS seulement** sur un
grant PRIVILÉGIÉ. Le détonateur *utilise* AdministratorAccess, mais la règle **ne narrow pas** sur le
`policyArn`/groupe admin → **FP-prone** (les admins/IaC attachent des policies tous les jours). Le narrow
manquant = un `field` sur `requestParameters.policyArn` (patterns admin : AdministratorAccess / *FullAccess)
ou le groupe privilégié. À l'inverse, defense-evasion (StopLogging/UpdateTrail) est **intrinsèquement rare/
suspect** → pas besoin de narrow → FP faible.

## DÉCISION APPLIQUÉE le 2026-06-15 (« on fait tout ») — branche only, default 15 → 24
- **✅ PROMUS dans `build_default_registry` (9)** : StopLogging, UpdateTrail, GetAccountAuthorizationDetails
  (FP-faibles) · CreateAccessKey, CreateUser, CreateLoginProfile, CreatePolicyVersion (FP-aware) ·
  **AttachUserPolicy + PutUserPolicy SCOPÉS** sur le privilégié (policyArn admin / doc permissif), re-prouvés LIVE.
- **🔗 AWS recon-burst** : règle de corrélation générée prouvée LIVE (feeders ListGroups/DescribeInstances/
  GetAccountAuthorizationDetails + parent fréquence `same_field=userIdentity.arn`) — l'analog du recon-burst AD.
  ListGroups/DescribeInstances restent en review comme **coverage-proof** (la valeur = le burst corrélé).
- **⛔ NON promu (honnête)** : **AddUserToGroup** — `groupName` défini par le déploiement → pas de signal
  universel « groupe privilégié » → pas de narrow générique propre ; reste en review (coupler à une allowlist
  de groupes privilégiés côté déploiement). Pas de narrow bidon.
- **Doublons résolus** : Attach+Put = grant privilégié (2 règles narrowées) ; recon famille = 1 recon-burst.

## Mon AVIS (advisory — recommandation initiale, décision appliquée ci-dessus) : **PROMOUVOIR 3 · BORDERLINE 7 · RECON 2**

### ✅ PROMOUVOIR — forte valeur, FP faible (3)
| TTP | eventName | Tactique | LIVE | Pourquoi (FP faible) |
|---|---|---|---|---|
| **T1562.008** | StopLogging | defense evasion | alert-grounded | Arrêter CloudTrail n'est ~jamais légitime ; rare → FP très faible. |
| **T1562.008** | UpdateTrail | defense evasion | **documented-IOC (invisible→détectable)** | Modifier la config d'un trail = rare/suspect ; **0 alerte par défaut** → forte valeur. |
| **T1087.004** | GetAccountAuthorizationDetails | discovery | **documented-IOC (invisible→détectable)** | **Dump IAM complet** = énum forte, rare → vaut standalone ; invisible par défaut. |

### 🟡 BORDERLINE — ta décision (à NARROW sur le privilégié, ou FP-aware) (7)
| TTP | eventName | Tactique | Caveat |
|---|---|---|---|
| **T1098** | AttachUserPolicy | priv-esc | fire sur TOUT attach managed → **scoper au policyArn admin** puis promouvoir, sinon FP. |
| **T1098** | PutUserPolicy | priv-esc | fire sur TOUT inline put → **scoper au doc permissif** (`Action:*`). |
| **T1098** | AddUserToGroup | priv-esc | fire sur TOUT add → **scoper au groupe privilégié**. |
| **T1548.005** | CreatePolicyVersion | priv-esc | new default version : modérément rare ; scoper au doc permissif / FP-aware. |
| **T1098.001** | CreateAccessKey | persistence | valeur réelle MAIS **FP-aware** (IaC/rotation créent des clés). |
| **T1136.003** | CreateUser | persistence | valeur réelle MAIS **FP-aware** (provisioning/IaC). |
| **T1098** | CreateLoginProfile | persistence | ajout mot de passe console : plus rare que les clés → **penche promotion** (FP-aware). |

### 🟠 BASSE-SÉVÉRITÉ recon — corréler, pas standalone (2)
| TTP | eventName | Tactique | Reco |
|---|---|---|---|
| **T1069.003** | ListGroups | discovery | routinier → **règle « AWS recon burst » corrélée** (follow-up), pas standalone. |
| **T1580** | DescribeInstances | discovery | routinier → idem (recon-burst). |

## Doublons / redondance à pointer
- **AttachUserPolicy + PutUserPolicy** = même intention (grant admin via policy managed vs inline) → candidates
  à **UNE** règle « privileged policy grant » (les 2 eventNames + narrow admin).
- **StopLogging + UpdateTrail** = même intention (tamper du logging CloudTrail) → candidates à **UNE** règle
  « CloudTrail logging tamper » (les 2 eventNames).
- **ListGroups + DescribeInstances (+ GetAccountAuthorizationDetails)** = famille recon → **AWS recon-burst**
  corrélé (l'analog du recon-burst AD), au lieu d'alertes standalone.

# ============================================================================
# DÉTAIL (référence)
# ============================================================================

## ÉTAPE 0 — Télémétrie CloudTrail → Wazuh (CONFIRMÉE LIVE)
- **Source d'événements AWS** = CloudTrail (S3) ingéré par le wodle Wazuh `aws-s3` — l'analog du
  snoopy / event log côté hôte. Sans ça, pas de boucle.
- **Outil** `tools/sync_wazuh_aws_wodle.py` (clean-room, config-driven `.env`, idempotent) : configure
  le wodle (bucket type=cloudtrail) dans l'ossec.conf du manager (bloc `<ossec_config>` à sentinelles,
  docker cp + restart). Régions `eu-west-3,us-east-1` (IAM/global → us-east-1). only_logs_after=today.
- **Confirmation (real-measured, ~9 min)** : event bénin `ListUsers` → CloudTrail → S3 → wodle →
  décodeur → **alerte rule 80202** `data.aws.eventName=ListUsers`. Latence ~9 min → attendre avant retest.
- **FLAG** : warning manager `<access_key>/<secret_key> deprecated` — fonctionne ; durcissement noté
  (fichier de credentials, secret hors ossec.conf), non bloquant.

## Machinerie validée (transverse)
- **Framework** `AwsFramework` (clean-room) : orchestre le SDK **officiel boto3** (établi), APIs
  documentées **réversibles** (jamais d'exploit). Lifecycle **warm → detonate → revert** + verify_present/
  absent (cleanup systématique en finally, fail-closed). Détonateurs = registre fixe audité (la technique
  EST la séquence d'API documentée ; le LLM ne choisit/écrit rien).
- **Scope-guard AVANT tout appel AWS** : `assert_in_scope` (compte = seul « host » autorisé) +
  check live `caller-identity == compte lab` (defense-in-depth). Prouvé unit : hors-scope → `spy.calls==[]`.
- **Détection** : grounding sur l'**event CloudTrail OBSERVÉ** (`ground_cloudtrail`, invariant dur : pas
  de closed=True sans event saillant) ; emit `emit_aws_cloudtrail` chaîne sur le générique **80202**
  (level 3, bruit) + narrow `aws.eventName` → règle haute-fidélité level 12 + mitre. Même forme gap→close
  que process_exec Windows (67027 générique → règle spécifique).

---

## Tier-1 — PROUVÉ LIVE (closed=True)

### T1098 — Account Manipulation : IAM Privilege Escalation (AttachUserPolicy)  *(Privilege Escalation)* — **closed=True** 🎯
- **Atomic / framework** : boto3 `AttachUserPolicy` (SDK officiel). **PLANTER** : warm un user JETABLE
  `rampart-throwaway-t1098` **sans credentials** (inerte — ne peut pas s'authentifier), détonate
  `AttachUserPolicy(AdministratorAccess)`, puis revert (detach + delete), vérifié absent. **Aucun
  credential créé/utilisé** (conforme au cadre).
- **Détection** : `aws.eventName=AttachUserPolicy` (groundé sur l'event observé ; généralise sur
  user/policy — le motif, pas la valeur de test).
- **Gap** : la ruleset `amazon` n'a AUCUNE règle spécifique pour AttachUserPolicy → seulement le
  générique 80202 (level 3, noyé dans le bruit). RAMPART génère la règle haute-fidélité.
- **Preuve LIVE (real-measured)** : initial=**partial** (80202 level 3) → gap=**absent_rule** →
  retest=**seen** → **closed=True**. Règle `id=100100 level=12` (if_sid 80202 + `aws.eventName ^AttachUserPolicy$`),
  mitre T1098. `eval/out/prove_aws_T1098.xml`. Lab vérifié propre (user jetable absent).
- **SCOPE (honnête)** : détecte l'IOC d'attachement de policy IAM (priv-esc), pas toute manipulation de
  compte. Compte lab uniquement (scope-guard).

### T1098.001 — Additional Cloud Credentials (CreateAccessKey)  *(Persistence)* — **closed=True** 🎯
- **Atomic / framework** : boto3 `CreateAccessKey` (SDK officiel). **PLANTER** : warm user JETABLE
  `rampart-throwaway-t1098-001`, détonate `CreateAccessKey` (le secret est **jeté, jamais utilisé**),
  revert (supprime clé + user), vérifié absent. **Credential créé+supprimé, jamais d'usage réel** (cadre).
- **Détection** : `aws.eventName=CreateAccessKey` (groundé). **Gap** : aucune règle stock → seulement 80202 (level 3).
- **Preuve LIVE (real-measured)** : initial=**partial** → gap=**absent_rule** → retest=**seen** → **closed=True**.
  Règle `id=100100 level=12` (if_sid 80202 + `aws.eventName ^CreateAccessKey$`), mitre T1098.001.
  `eval/out/prove_aws_T1098.001.xml`. Lab vérifié propre (user jetable absent).
- **SCOPE (honnête)** : détecte l'IOC de création de clé d'accès (persistence), pas tout ajout de credential.

## Batch 2026-06-14 — 10 techniques de plus (preuve batchée, real-measured)
Prouvées via le prover batché (détonner les 12 → 1 ingestion → grounder → 1 ruleset → re-détonner →
1 ingestion → vérifier). Lab vérifié **parfaitement propre** après 24 détonations (aucun user/group/
policy résiduel, `siem-test-trail` restauré off, **trail de télémétrie `siemtester-trail` intact** — la
garde dure a tenu). Toutes : initial=partial (80202/80200) → gap=absent_rule → retest=seen.

| TTP | eventName (IOC) | Tactique | closed | rule |
|---|---|---|---|---|
| T1136.003 | CreateUser | persistence | ✅ | 100102 |
| T1098 | PutUserPolicy | priv-esc | ✅ | 100103 |
| T1098 | CreateLoginProfile | persistence | ✅ | 100104 |
| T1098 | AddUserToGroup | priv-esc | ✅ | 100105 |
| T1548.005 | CreatePolicyVersion | priv-esc | ✅ | 100106 |
| T1562.008 | StopLogging | defense evasion | ✅ | 100107 |
| T1069.003 | ListGroups | discovery | ✅ | 100110 |
| T1562.008 | UpdateTrail | defense evasion | ✅ (documented-IOC) | 100100 |
| T1087.004 | GetAccountAuthorizationDetails | discovery | ✅ (documented-IOC) | 100101 |
| T1580 | DescribeInstances | discovery | ✅ (documented-IOC) | 100102 |

### Les 3 « invisibles » — FERMÉES en mode documented-IOC + confirmé-au-retest
Les eventNames **UpdateTrail / GetAccountAuthorizationDetails / DescribeInstances** ne sont PAS dans la
liste `aws-eventnames` de Wazuh → ils ne matchent que la règle de base **80200 (level 0)** → **AUCUNE
alerte** par défaut → gap **MAXIMAL** (totalement invisibles). Mesuré : observe pré-déploiement = **0/3
alertes** (confirme l'invisibilité). Fermeture honnête (mode `RAMPART_AWS_TRUST_DETONATOR_IOC=1`) : l'IOC =
l'**eventName documenté du détonateur établi** que RAMPART a exécuté (un fait du contrat API, pas une
supposition LLM) ; la règle générée (chaîne 80200 + eventName, level 12) est déployée, re-détonée, et le
**retest fire 3/3 (alertes level-12)** → `closed=True` **confirmé par un vrai event observé** (l'invariant
tient : pas de fermeture sans event saillant observé — ici l'alerte du retest). Lab vérifié propre,
trail télémétrie intact. Valeur produit : RAMPART rend détectables des events **invisibles par défaut** dans le SIEM.

## Récapitulatif
- **PROUVÉ LIVE closed=True** : **12/12 TTP AWS** —
  *alert-grounded (9)* : T1098 (AttachUserPolicy, PutUserPolicy, CreateLoginProfile, AddUserToGroup),
  T1098.001 (CreateAccessKey), T1136.003 (CreateUser), T1548.005 (CreatePolicyVersion), T1562.008
  (StopLogging), T1069.003 (ListGroups) ;
  *documented-IOC + retest-confirmé (3)* : T1562.008 (UpdateTrail), T1087.004 (GetAccountAuthorizationDetails),
  T1580 (DescribeInstances) — invisibles par défaut (level-0), rendus détectables, fermeture confirmée au retest.
- Tactiques couvertes : persistence, privilege-escalation, defense-evasion, discovery, credential-access.
- **Tier suivant proposé** (à construire 1 par 1, preuve LIVE, review only) : T1098.001 CreateAccessKey
  (persistence — créer puis SUPPRIMER la clé, jamais l'utiliser) ; T1562.008 StopLogging (defense evasion —
  via un trail JETABLE, jamais `siemtester-trail` qui alimente notre wodle) ; AssumeRole anormal (T1078.004).
- **Tout SOUS REVUE** : rien promu en `build_default_registry`, rien sur `main`. À auditer individuellement.
- **NE PAS en autonome** : usage réel de credentials créés / exfil → logique seule + session contrôlée.
