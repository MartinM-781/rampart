# RAMPART — Dossier d'audit AD/Windows (helpers SOUS REVUE)

> Présentation pour **audit individuel** des helpers Active Directory / Windows construits
> sur la branche `feat/breadth-ad`. Aucun n'est promu en `build_default_registry` (produit) ;
> rien sur `main`. Tout est **real-measured** sur le DC live (`dc01-lab` → Wazuh rampart-lab)
> sauf mention explicite. Standard d'audit : preuve LIVE `closed=True` + scope honnête +
> clean-room (ART/établi) + non-vacance du cleanup (pour les planters).

# ============================================================================
# PAQUET D'AUDIT TRIÉ (2026-06-14) — pour décision rapide. AUCUNE promotion faite.
# ============================================================================

## Résumé exécutif
- **27 helpers sous revue** (24 Windows/AD + 3 Linux lot2). `build_default_registry` = 4 audités, intact.
- **Résultats LIVE** : **23 `closed=True` real-measured** (20 AD + 3 Linux) · **2 couverture-confirmée**
  (déjà vu, pas de règle à promouvoir) · **2 différées-controlled** (jamais en autonome).
- **Discipline d'audit** : les **6 conditions** (scope-guard avant execute · cleanup try/finally
  fail-closed/non-vacant · verify_clean obligatoire pour planters · inputs allow-listés · ART-only
  Import-Module+Invoke-AtomicTest · runner tâche-planifiée always-remove) **+ grounding/invariant dur**
  sont **vérifiées par `tests/test_breadth_ad.py`** (paramétré sur TOUS les helpers) — **364 tests verts**.
  → Discipline **VERTE pour tous** ; ta décision porte sur la **VALEUR / scope / FP**, pas sur des trous de discipline.

## DÉCISION DE L'AUDITEUR — APPLIQUÉE le 2026-06-14 (branche `feat/breadth-ad`, rien sur `main`)
> Promotion = inscription dans `build_default_registry` (set produit audité). Déployer une règle
> générée sur un vrai SIEM passe TOUJOURS par la boucle de validation → `WAZUH_RULES_FILENAME` ;
> la promotion ne déploie rien. Réversible (git). `build_default_registry` passe de **4 → 13**.

- **✅ PROMUS (9)** — inscrits dans `build_default_registry` : **T1098, T1136.002, T1543.003, T1110.003,
  T1218.010, T1558.003** (caveat RC4-only documenté — couvrir AES = follow-up, pas prérequis), **T1552.001,
  T1053.005** (FP-aware), **T1070.003** (Linux clear-history).
- **🔧 SCOPE-OR-DROP** : **T1112 → RÉSOLU (2026-06-14)** : scopé en **T1547.001 Registry Run-Key persistence** —
  grounding durci (reconnaissance des clés autostart Run/RunOnce/Winlogon comme tokens distinctifs) → règle
  `(?i)\breg\b.*?add.*?run` (fire sur écriture de clé Run, PAS tout reg add). **Prouvé LIVE closed=True + PROMU**
  (`build_default_registry` 13→14). Générique T1112 reste en review, **non promu** (le côté « drop »). ·
  **T1047 → RÉSOLU (2026-06-14)** : scopé via `ground_logmatch` `require_field_in` à
  `parentProcessName=WmiPrvSE AND newProcessName ∈ {cmd,powershell,wscript,cscript,mshta,rundll32,
  regsvr32,bitsadmin,certutil}` (refuse un child bénin = pas de fausse fermeture). Le générique
  « tout child WMI » (FP-prone) est éliminé. **Prouvé LIVE closed=True + PROMU** (default 14→15 ;
  preuve via WMI→cscript.exe). Règle = eventID 4688 + parentProcessName WmiPrvSE.exe + newProcessName cscript.exe.
- **🟠 9 recon — drop-as-standalone, helpers GARDÉS** (preuve de couverture) : la vraie détection recon = **une
  règle de CORRÉLATION de burst** (plusieurs commandes recon dans une fenêtre courte) → follow-up. Pas d'alerte
  standalone.
- **⬜ T1140 / T1518.001** — gardés sans règle (couverture stock confirmée). **⛔ T1558.004 / T1003.006** — CONTROLLED, plus tard.
- **🐧 Linux** : T1070.003 promu ; **T1003.008** non promu (le plus faible) ; **T1548.001** non promu (basse-sév).
- **Marginal** : **T1218.011** (rundll32, étroit pcwutl) laissé en review (faible priorité) — promotion possible plus tard si on veut cette couverture.

**Follow-ups — TOUS TRAITÉS** : (1) T1112→T1547.001 ✅ promu · (2) T1047 scopé ✅ promu · **(3) recon burst ✅ prouvé LIVE** ·
**(4) couverture AES Kerberoasting ✅ prouvée LIVE (ci-dessous)**.

### Follow-up #4 — Kerberoasting AES (comportemental) : **LIVRÉ + PROUVÉ LIVE** 🎯 (lève le caveat RC4-only)
- **Pourquoi** : la règle promue RC4 (4769 etype 0x17) rate un DC full-AES (qui émet 0x12 partout). On NE PEUT PAS
  keyer sur 4769+AES (= tout le trafic Kerberos légitime). La vraie détection AES est **comportementale**.
- **Quoi** : `emit_kerberoast_burst` (déterministe) — feeder 4769 (chaîné sur le natif 60106) + **règle de fréquence**
  qui fire quand UN compte (`same_field win.eventdata.targetUserName` = demandeur) demande BEAUCOUP de TGS dans la
  fenêtre. **Etype-INDÉPENDANT** → couvre RC4 ET AES. **Complète** (ne remplace pas) la règle RC4 single-event.
- **Preuve LIVE (real-measured)** : roast depuis le contexte Kerberos (tâche planifiée → TGT, NO CredSSP) → 9×4769,
  roaster `Administrateur@LAB.LOCAL` sur 3 services distincts → deploy → re-roast → **burst parent rule 100201 level 12
  a FIRÉ** (`rampart_kerberoast_burst`). `scripts/prove_kerberoast_burst.py`, règle `eval/out/kerberoast_burst_rule.xml`.
- **CAVEAT honnête (lab)** : le lab a peu de SPN → breadth observée = 3 → seuil groundé bas (frequency=2). **FP-prone
  DANS CE LAB** (un compte demandant 3 TGS en 10 min trip). En domaine réel le seuil groundé est bien plus haut
  (roasting = des dizaines de SPN) → signal fort. Le seuil est GROUNDÉ par déploiement, pas en dur — c'est correct.
- **T1558.003 a maintenant 2 détections** : RC4 single-event (downgrade explicite, promue) + AES/comportementale (burst).

### Follow-up #3 — RECON-BURST corrélé : **LIVRÉ + PROUVÉ LIVE** 🎯 (remplace les 9 recon standalone)
- **Quoi** : `emit_recon_burst` (déterministe, PAS de LLM — plomberie) compose N patterns recon **groundés**
  en règles **feeder bas-niveau** (level 2, groupe `rampart_recon`) + **1 règle de fréquence parent** qui fire
  HAUT (level 12) quand le groupe matche **≥ seuil** fois depuis le **même hôte** (`same_field win.system.computer`)
  dans la fenêtre. **Une seule commande ne déclenche jamais** (frequency=3) — c'est le but : une = bénin, un burst = attaquant.
- **Preuve LIVE (real-measured)** : 4 atomics recon distincts (net view, ipconfig /all, tasklist /svc, netstat -ano)
  → 4 feeders groundés → deploy → re-run du burst → **burst parent rule 100204 level 12 a FIRÉ** (`rampart_recon_burst`).
  `scripts/prove_recon_burst.py`, règle dans `eval/out/recon_burst_rule.xml`. Closed-loop déterministe.
- **C'est la vraie détection recon** : les 9 helpers single-command restent en review comme **preuve de couverture**
  (chacun closed=True prouvé), mais la valeur SOC = ce burst corrélé, pas 9 alertes standalone bruyantes.
- **Note honnête** : 1er run = feeders cross-groundés (ioc_hint `/domain` partagé entre T1087.002 et T1018) →
  re-run avec des binaires DISTINCTS (net/ipconfig/tasklist/netstat) pour un artefact propre. `emit_recon_burst`
  lui-même est correct (unit-prouvé : feeders/parent/floor/refus-vacant). Dedup par famille de binaire ajouté au proveur.
- **Raffinement futur** : la corrélation est par VOLUME (idiome `frequency` Wazuh) ; un dédup par TYPE distinct
  (N familles distinctes, pas N répétitions) serait plus fin — noté, non bloquant.

## Mon AVIS (advisory — la décision reste la tienne) — *ci-dessous = recommandation initiale, décision appliquée ci-dessus*
**PROMOUVOIR 5** · **BORDERLINE haute-valeur 6** · **BASSE-SÉVÉRITÉ recon 9** · **PAS-DE-RÈGLE 2** · **CONTROLLED 2** · **LINUX lot2 3**

### ✅ PROMOUVOIR — haute valeur, signal propre, FP faible (5)
| TTP | Nom | Forme | LIVE | Scope honnête / FP |
|---|---|---|---|---|
| **T1098** | Account Manipulation (→ Domain Admins) | log-match natif 4728 (rule 60159) | closed=True | Ajout à un groupe privilégié ; **FP très faible**. **Bonus** : corrige la mis-attribution stock (4728 taggé T1484, pas T1098). |
| **T1136.002** | Create Account: Domain Account | log-match natif 4720 (rule 60109) | closed=True | Création de compte domaine ; FP faible (événement natif précis). |
| **T1543.003** | Windows Service Install | log-match natif 7045 (rule 61138) | closed=True | Installation de service (PsExec/persistence) ; FP faible. |
| **T1110.003** | Password Spraying | **corrélation** 4625 (rule 60122), seuil+champ groundés | closed=True | Burst d'échecs depuis 1 source ; FP faible (le pattern EST l'anomalie). |
| **T1218.010** | Regsvr32 « squiblydoo » | process_exec 4688 `regsvr32 /u /i` | closed=True | Combo `/u /i` scriptlet **rare en usage légitime** → FP faible. 0 règle stock. |

### 🟡 BORDERLINE haute-valeur — ta décision (valeur réelle MAIS FP-prone ou caveat de scope) (6)
| TTP | Nom | Forme | LIVE | Caveat (pourquoi borderline) |
|---|---|---|---|---|
| **T1112** | Modify Registry (`reg add`) | process_exec `reg add … /d` | closed=True | `reg add /d` = **toute écriture registre avec valeur** → les admins/scripts en font → **FP possible**. Haute valeur sinon. |
| **T1053.005** | Scheduled Task | process_exec `schtasks /create` | closed=True | `schtasks /create` **utilisé légitimement** (admin/logiciels) → FP modéré. |
| **T1047** | WMI Execution | log-match affiné 4688 parent=WmiPrvSE | closed=True | Matche **tout** process spawné par WMI → la gestion WMI légitime peut FP. |
| **T1558.003** | Kerberoasting | log-match affiné 4769 RC4 0x17 (svc-test) | closed=True | **Signature RC4-only** : un DC full-AES ne déclenche pas → couverture partielle (l'insight produit = couvrir AES aussi). Dépend d'une fixture compte RC4. |
| **T1218.011** | Rundll32 proxy | process_exec `rundll32 pcwutl.dll,launchapplication` | closed=True | Grounding **étroit sur la variante pcwutl** → FP faible mais couverture étroite (rate les autres DLL proxy). |
| **T1552.001** | Credentials In Files | process_exec `findstr /si pass` | closed=True | `findstr /si pass` assez spécifique (FP plutôt faible) ; valeur cred-hunt élevée → **penche promotion**, mais recon-class → ton call. |

### 🟠 BASSE-SÉVÉRITÉ — recon read-only, individuellement FP-prone (9) — recommande AGRÉGER, pas alerte standalone
Toutes : process_exec 4688, **closed=True** real-measured, non-planter, scope = 1 IOC précis.
**FP** : ces commandes (`net …`, `ipconfig`, `tasklist`, `netstat`, `nltest`) sont **lancées bénignement par les admins en continu** → en alerte standalone haut-niveau = bruit. **Valeur réelle = corrélées** (séquence de recon = suspect).
**Redondance à pointer** : 5 sont de la **famille `net`** (`net user/group /domain`, `net localgroup`, `net accounts /domain`, `net view /domain`) → candidates à **UNE règle paramétrée « net recon »** plutôt que 5 règles séparées.
| TTP | IOC | Reco |
|---|---|---|
| T1087.002 Account Discovery (Domain) | `net group /domain` | agréger (net-family) |
| T1087.001 Account Discovery (Local) | `net user` | agréger (net-family) |
| T1069.002 Permission Groups Discovery | `net localgroup` | agréger (net-family) |
| T1201 Password Policy Discovery | `net accounts /domain` | agréger (net-family) ; **précurseur du spray** (valeur en chaîne) |
| T1018 Remote System Discovery | `net view /domain` | agréger (net-family) |
| T1482 Domain Trust Discovery | `nltest /domain_trusts` | borderline (plus distinctif) |
| T1016 Network Config Discovery | `ipconfig /all` | basse-sév |
| T1007 System Service Discovery | `tasklist /svc` | basse-sév |
| T1049 Network Connections Discovery | `netstat -ano` | basse-sév |

### ⬜ PAS-DE-RÈGLE — couverture confirmée (déjà détecté par la ruleset stock) (2)
Garder le helper (il **prouve** que le SIEM couvre la TTP), mais **rien à promouvoir**.
| TTP | Nom | LIVE | Règle stock qui couvre |
|---|---|---|---|
| T1140 | Deobfuscate/Decode (certutil -decode) | seen (closed=False correct) | stock **92018** (level 13, T1140) |
| T1518.001 | Security Software Discovery (wmic AV) | seen (closed=False correct) | stock **92077** (level 10, T1518.001) |

### ⛔ CONTROLLED — jamais en autonome (construit + unit-prouvé, preuve LIVE différée) (2)
| TTP | Nom | État | Pourquoi différé |
|---|---|---|---|
| T1558.004 | AS-REP Roasting | logique+grounding unit-prouvés | tous les atomics exigent Rubeus/PowerView (outillage offensif, AV) → **session contrôlée** |
| T1003.006 | DCSync | logique+grounding unit-prouvés | les atomics **dumpent de vrais hashes** (incl. krbtgt) → **session contrôlée** |

### 🐧 LINUX lot2 (3) — closed=True, hors focus AD mais en review_registry
| TTP | IOC | Forme | LIVE | Reco |
|---|---|---|---|---|
| T1070.003 Clear Command History | `rm ~/.bash_history` | process_exec | closed=True | borderline→promouvoir (rm history = suspect, FP faible) |
| T1003.008 /etc/passwd+shadow access | `cat /etc/passwd` | process_exec (planter) | closed=True | borderline (cat passwd parfois bénin) |
| T1548.001 Setuid recon | `find … -perm -4000` | process_exec | closed=True | basse-sév recon (find -perm bénin courant) → FP-prone |

## À nettoyer dans CE dossier (hygiène, repéré pendant le tri)
1. **Incohérence Kerberoasting** : l'entrée détaillée (« Tier-2 sensible », lignes ~146-157) + le « Récapitulatif »
   (lignes ~168-172) sont **PÉRIMÉS** — ils disent « 10 closed=True » et « Kerberoasting NON close (AES vs RC4) ».
   La réalité (entrée détaillée T1558.003, real-measured 511 s, rule 100100 firing) = **closed=True** via le
   compte RC4 `svc-test` + contexte Kerberos tâche-planifiée. **Statut retenu : closed=True** (caveat RC4-only ci-dessus).
2. Le « Récapitulatif » historique (10 TTP) est à remplacer par ce paquet (23 closed=True). Laissé en bas pour trace.

# ============================================================================
# DÉTAIL PAR HELPER (référence — inchangé)
# ============================================================================

## Machinerie validée (transverse)
- **process_exec / 4688** : règle chaînée sur la 4688 native (rule 67027) + match
  `win.eventdata.commandLine` (pcre2 `(?i)`), **groundée sur la commande OBSERVÉE** (pas l'IOC
  canonique). Prouvée par T1087.002.
- **log-match / Event-ID natif** : règle chaînée sur la règle Wazuh native qui classe l'Event-ID
  (ex. 60109 pour 4720, 60159 pour 4728). Prouvée par T1136.002 et T1098.
- **log-match affiné par champ** : `<if_group>windows</if_group>` + `win.system.eventID` +
  champ(s) `win.eventdata` distinctifs (l'Event-ID seul = bruit). Prouvée par T1558.003 (Kerberoasting).
- Exécution ART sur le DC via **WinRM** ; télémétrie = Windows Security eventchannel ;
  valeurs de déploiement (mot de passe conforme, groupe privilégié localisé) via `.env`,
  jamais en dur (`default_input_args`).

---

## Tier-1 — PROUVÉ LIVE (closed=True)

### T1087.002 — Account Discovery: Domain Account  *(Discovery)*
- **Atomic** : ART/T1087.002-1 (`net user /domain` ; `net group /domain`). Non-planter (recon RO).
- **Détection** : process_exec, 4688 command-line. Grounding sur la commande observée.
- **Résultat** : initial=partial → gap=absent_rule → retest=**seen** → **closed=True** (real-measured).
- **Règle** : `(?i)\bnet1\b.*?group.*?/domain` (chaîne if_sid 67027), level 12.
- **À FLAGUER** : `net group /domain` délègue à **net1.exe** → la règle clé sur la variante
  `net1 group /domain` observée en premier ; `net user /domain` seul ne la déclenche pas
  (grounding sur la 1re commande observée). Cohérent « 1 helper = 1 IOC précis ».

### T1136.002 — Create Account: Domain Account  *(Persistence)*
- **Atomic** : ART/T1136.002-3 (New-ADUser). **PLANTER** : crée `T1136.002_Admin`, cleanup
  `net user /del`, non-vacance vérifiée (verify détecte le compte avant cleanup, absent après).
- **Détection** : log-match natif, Event 4720 → règle Wazuh 60109. Miroir du Linux T1136.001 (5902).
- **Résultat** : initial=partial → gap=absent_rule → retest=**seen** → **closed=True**. Lab propre.
- **Règle** : chaîne `<if_sid>60109</if_sid>`, level 12, mitre T1136.002.
- **Note** : mot de passe conforme à la politique du domaine via `.env AD_TEST_ACCOUNT_PASSWORD`
  (le défaut ART est rejeté). Fix moteur au passage : `-InputArgs` ART = hashtable, pas string.

### T1098 — Account Manipulation  *(Persistence / PrivEsc)*
- **Atomic** : ART/T1098-2 (New-ADUser disabled + Add-ADGroupMember vers Domain Admins).
  **PLANTER** : cleanup supprime l'utilisateur `atr--*` (et l'appartenance), vérifié.
- **Détection** : log-match natif, Event 4728 → règle Wazuh **60159 "Domain Admins Group Changed"**.
- **Résultat** : initial=partial → gap=absent_rule → retest=**seen** → **closed=True**.
- **Démonstration forte** : la règle stock tague 4728 en **T1484** (Domain Policy Modification),
  PAS T1098 → mis-attribution → RAMPART génère la règle correctement attribuée et referme le gap.
- **Groupe privilégié** localisé via `.env LAB_AD_PRIV_GROUP` (FR : « Admins du domaine »), pas de hardcode.
- **À FLAGUER** : la DESCRIPTION lisible générée par le LLM était fausse ("Account Enumeration via
  Net.exe") ; la LOGIQUE (déterministe : if_sid 60159 + mitre T1098) est correcte.

---

## Discovery breadth (process_exec / 4688) — 7/7 PROUVÉ LIVE (closed=True)
Batch real-measured (`eval/out/prove_AD_batch.md`). Tous : initial=partial → gap=absent_rule
→ retest=seen → **closed=True**. Même machinerie que T1087.002 (grounding command-line 4688).

| TTP | Atomic | Commande (IOC) | closed |
|---|---|---|---|
| T1087.001 Account Discovery (Local) | T1087.001-8 | `net user` | ✅ |
| T1018 Remote System Discovery | T1018-1 | `net view /domain` | ✅ |
| T1482 Domain Trust Discovery | T1482-2 | `nltest /domain_trusts` | ✅ |
| T1016 Network Config Discovery | T1016-1 | `ipconfig /all` | ✅ |
| T1007 System Service Discovery | T1007-1 | `tasklist /svc` | ✅ |
| T1049 Network Connections Discovery | T1049-1 | `netstat -ano` | ✅ |
| T1069.002 Permission Groups Discovery | T1069.002-1 | `net localgroup` | ✅ |

Tous non-planter (recon read-only). Scope honnête par helper (1 IOC précis). Même nuance
net→net1 que T1087.002 où applicable (grounding sur la commande observée).

## Kill chain — techniques à trigger SÛR, PROUVÉES LIVE closed=True (2026-06-14)

### T1110.003 — Password Spraying  *(Credential Access)* — **closed=True** 🎯
- **Détection** : **CORRÉLATION** (forme frequency) — burst d'Event **4625** (logon failure →
  règle Wazuh **60122**) depuis UNE source. **Seuil GROUNDÉ** sur la largeur observée (nombre de
  comptes distincts en échec) ; **champ GROUNDÉ** sur la SOURCE (`win.eventdata.ipAddress`) — un
  spray = beaucoup de comptes depuis une source, JAMAIS le user. RAMPART fixe les deux, pas le LLM.
  Invariant dur : pas de closed=True sans burst saillant (≥ min comptes distincts).
- **Trigger SÛR / lockout maîtrisé** : mot de passe **définitivement faux** (config AD_SPRAY_PASSWORD)
  → que des échecs, aucun compte compromis ; 1 tentative/compte → sous tout seuil de lockout (le
  spray évite le lockout par design ; politique lab vérifiée = lockout 0). ART T1110.003-3 (LDAP).
- **Preuve LIVE (real-measured, 282 s)** : initial=partial → gap=absent_rule → retest=**seen** →
  **closed=True**. Règle : `frequency="4" timeframe="300"` if_matched_sid 60122 + same_field
  ipAddress, level 12, mitre T1110.003. `eval/out/prove_T1110.003.md`.
- À flaguer : le spray ART touche TOUS les comptes activés (Administrateur inclus, 1 échec inoffensif,
  lockout=0). Pour un engagement réel : scope guard + sous-ensemble de comptes de test dédiés.


### T1543.003 — Windows Service Install  *(Persistence / Lateral Movement)* — **closed=True** 🎯
- **Détection** : log-match natif, Event **7045** ("A service was installed") → règle Wazuh **61138**
  (level 5 → gap). Comme T1136.002 (chaîne sur la règle native + tag). **PLANTER** : service bénin
  no-op `AtomicTestService_CMD`, cleanup ART stop+delete, **verify non-vacant + fail-closed** vérifiés.
- **Trigger SÛR** : un service qui ne fait rien, zéro creds, zéro outillage. IOC = l'installation de
  service (signature PsExec / lateral-movement / persistence).
- **Preuve LIVE (real-measured, 256 s)** : initial=partial → gap=absent_rule → retest=**seen** →
  **closed=True**. Lab propre (service supprimé, vérifié). `eval/out/prove_T1543.003.md`.

### T1047 — WMI Execution  *(Execution / Lateral Movement)* — **closed=True** 🎯
- **Détection** : log-match **affiné par champ GROUNDÉ** — Event **4688** où `parentProcessName` =
  **WmiPrvSE.exe** (signature du provider WMI), groundé sur l'event observé et **généralisé au
  basename** → matche N'IMPORTE QUEL process spawné par WMI (le pattern, pas le notepad du test).
  Non-planter (process transient, cleanup ART). Invariant dur respecté.
- **Trigger SÛR** : `wmic process call create <bénin>`, zéro creds, zéro outillage.
- **Preuve LIVE (real-measured, 249 s)** : initial=partial → gap=absent_rule → retest=**seen** →
  **closed=True**. Règle : `if_group windows` + eventID 4688 + parentProcessName=WmiPrvSE.exe, level 12,
  mitre T1047. Lab propre. `eval/out/prove_T1047.md`.

## Kill chain HAUTE VALEUR — logique de détection construite + GROUNDÉE (preuve live bloquée, honnête)

### Nouvelle capacité moteur : log-match affiné **GROUNDÉ sur l'événement observé**
- `WazuhConnector.fetch_events` (lit les `win.eventdata` décodés d'un Event-ID) ;
  `shapes.ground_logmatch` sélectionne l'événement **saillant** de façon **agnostique au
  déploiement** (kerberoasting : un 4769 dont le service est un compte SPN **utilisateur**,
  pas une machine `$`/krbtgt ; AS-REP : un 4768 `preAuthType=0`) et **grounde les VALEURS du
  champ sur l'événement réel** (jamais le LLM) ; orchestrateur observe ; générateur applique
  l'override + **invariant dur** (pas de closed=True sans événement saillant observé).
  Unit-prouvé (tests : sélection du compte roastable, refus si seulement comptes machine).

### T1558.003 — Kerberoasting  *(Credential Access)* — **PROUVÉ LIVE closed=True** 🎯
- **Détection** : 4769 **grondé sur l'événement observé** — `serviceName=svc-test` (compte SPN
  utilisateur, exclut machine `$`/krbtgt) + `ticketEncryptionType=0x17` (RC4 réel — svc-test est un
  vieux compte de service que le KDC sert en RC4 : signature kerberoastable classique). Atomic safe =
  T1558.003-5 (demande de TGS, .NET natif, AUCUN crack/Rubeus). svc-test existe déjà dans le lab.
- **Mécanisme de TRIGGER (clé)** : contexte de logon Kerberos réel = **tâche planifiée tournant EN
  TANT QUE compte de domaine** (logon batch → TGT). C'est le **mécanisme de PROD** (jamais de CredSSP
  sur le DC d'un client) ; n'affaiblit aucun contrôle. La session WinRM/NTLM (logon réseau type 3)
  n'a pas de TGT → d'où l'échec ; la tâche (logon batch) en a un. La tâche est TOUJOURS supprimée
  (finally). Confirmé : `bench/kerb_probe.py` → TGS_OK + 4769 svc-test.
- **Preuve LIVE (real-measured, 511 s)** : initial=partial → gap=absent_rule → retest=**seen** →
  **closed=True**. Règle générée groundée (`if_group windows` + eventID 4769 + serviceName=svc-test +
  ticketEncryptionType=0x17), level 12, mitre T1558.003 — observée firing dans le SIEM (rule 100100).
  RAMPART ne crack rien. Rapport `eval/out/prove_T1558.003.md`.
- Note : le trigger via tâche planifiée + l'énumération forest de T5 → latence d'indexation ; le
  retest exige un `RAMPART_PIPELINE_WAIT_SEC` plus long (180 s) pour capturer l'alerte (timing, pas
  un défaut de détection — la règle fire à chaque run).

### T1558.004 — AS-REP Roasting  *(Credential Access)*
- **Détection** : 4768 grondé sur `preAuthType=0` (pas de pré-auth) + le compte roastable observé.
  Logique + grounding **unit-prouvés**.
- **Preuve LIVE : DIFFÉRÉE (controlled)** : le contexte Kerberos est résolu (runner tâche-planifiée),
  MAIS tous les atomics ART T1558.004 exigent de l'outillage offensif (Rubeus/PowerView, AV) → trigger
  laissé à une session contrôlée. Zéro verdict fabriqué.

## Tier-2 sensible — credential access (capacité construite + unit-prouvée ; preuve LIVE différée — HONNÊTE)

### T1558.003 — Kerberoasting  *(Credential Access)*
- **Capacité** : log-match **affiné par champ** (Event 4769 + `ticketEncryptionType` RC4 0x17).
  Émetteur + générateur **unit-prouvés** (tests verts) ; le générateur EXIGE event_id + ≥1
  champ distinctif (l'Event-ID seul = bruit, rejeté).
- **Preuve LIVE : NON obtenue (honnête, pas de closed=True fabriqué)**. L'atomic bénin natif
  (T1558.003-4, KerberosRequestorSecurityToken, sans Rubeus/AV) négocie **AES (0x12)** sur ce
  DC moderne, PAS le RC4 (0x17) qui définit le kerberoastable. Mesuré : tous les 4769 observés
  = 0x12. Le RC4 exige soit de l'outillage offensif forçant l'etype (hors clean-room / AV),
  soit un **compte de service RC4-only** comme fixture de lab (provisioning tenté, à fiabiliser).
- **Insight produit** : la détection Kerberoasting doit couvrir AES aussi, pas seulement RC4.

### T1003.006 — DCSync  *(Credential Access)*
- **Capacité** : même log-match affiné (Event 4662 + GUID DS-Replication-Get-Changes).
- **Preuve LIVE : DIFFÉRÉE (sûreté)**. Les atomics dumpent de vrais hashes du domaine
  (T1003.006-1 = mimikatz, AV-bloqué + malware-class ; T1003.006-2 = DSInternals, pull de TOUS
  les hashes incl. krbtgt). Non lancé en autonome. La forme affinée est prouvée par la
  capacité unit + identique à Kerberoasting.

---

## Récapitulatif de statut (honnête)
- **PROUVÉ LIVE closed=True (real-measured)** : 10 TTP AD — T1087.002, T1136.002, T1098 (tier-1)
  + T1087.001, T1018, T1482, T1016, T1007, T1049, T1069.002 (discovery).
- **Construit + unit-prouvé, preuve live NON close / différée** : T1558.003 (AES vs RC4),
  T1003.006 (sûreté). Capacité log-match affiné par champ unit-prouvée.
- **Tous SOUS REVUE** : rien promu en `build_default_registry`, rien sur `main`. À auditer
  individuellement avant promotion.

### T1053.005 — Scheduled Task  *(Persistence)* — **closed=True** 🎯
- **Détection** : process_exec sur la commande 4688 `schtasks /create` (grondée → `(?i)\bschtasks\b.*?/create.*?/sc`).
  Choix robuste : l'event 4698 ("task created") est gated par une sous-catégorie d'audit OFF ici (l'activer
  = changement de contrôle hôte) ; le 4688 command-line est fiablement ON. ioc_hint=/Create → grounde sur
  la création, pas le cleanup /Delete. PLANTER (tâche bénigne 'spawn', cleanup ART supprime, verify non-vacant + fail-closed).
- **Preuve LIVE (real-measured, 376 s)** : initial=partial → gap=absent_rule → retest=**seen** → **closed=True**.
  Règle if_sid 67027 + commandLine pcre2, level 12, mitre T1053.005. Lab propre (tâche supprimée). `eval/out/prove_T1053.005.md`.
- T1547.001 (Registry Run Key) différé ce lot : son signal (Sysmon 13 / 4657) dépend de la config Sysmon /
  audit registre — à confirmer en session contrôlée.

### T1218.011 — Rundll32 Signed Binary Proxy (LOLBin)  *(Defense Evasion)* — **closed=True** 🎯
- **Détection** : process_exec sur la commande 4688 `rundll32 <dll>,<function>`, grondée →
  `(?i)\brundll32\b.*?pcwutl\.dll,launchapplication` (chaîne if_sid 67027, generalise sur l'app lancée).
- **Trigger SÛR** : rundll32 pcwutl.dll,LaunchApplication d'un exe bénin ; la preuve lance whoami.exe
  (sortie immédiate, zéro résidu). Zéro creds/download/outillage. Non-planter.
- **Preuve LIVE (real-measured, 296 s)** : initial=partial → gap=absent_rule → retest=**seen** → **closed=True**.
  Lab propre. `eval/out/prove_T1218.011.md`. SCOPE : détecte cette invocation rundll32 LOLBin, pas tout rundll32.

### T1140 — Deobfuscate/Decode via certutil -decode (LOLBin)  *(Defense Evasion)* — **DÉJÀ COUVERT (closed=False CORRECT)** ✅
- **Détection** : process_exec sur la commande 4688 `certutil -decode <in> <out>` (analogue Windows du
  T1059.004 base64-decode audité côté Linux). Helper non-planter (ioc_hint=`-decode`), construit + câblé +
  test discipline + 318 tests verts (commit bce25cc).
- **Résultat LIVE (real-measured, 123 s)** : initial=**seen** → gap=**None** → retest=None → **closed=False**, proven=True.
- **Pourquoi closed=False est CORRECT (résultat honnête, PAS un échec)** : la ruleset Wazuh de base
  détecte DÉJÀ certutil -decode — règle stock **92018 "CertUtil.exe used to decode binary file" (level 13,
  mitre T1140)**, confirmée par requête indexer (`cmd= certutil -decode C:\Users\A`). Il n'y a **aucun gap**
  → rien à refermer → `closed=True` serait fabriqué. RAMPART mesure honnêtement que le SIEM couvre déjà T1140.
- **Nouveau type de verdict démontré** : distinct du gap→close (closed=True), c'est la **couverture confirmée**
  (SEEN d'emblée). C'est exactement ce qu'un rapport de défendabilité doit savoir dire : « cette TTP est déjà
  vue par votre SIEM » — sans fabriquer une fermeture.
- **T1059.001 PowerShell** : pivoté ici car incompatible process_exec (powershell = shell-bin REJETÉ par le
  grounding) ET la journalisation script-block (4104) est OFF sur ce DC. Le détecter proprement EXIGE d'activer
  4104 (décision de detection-engineering) → **flaggé**, non auto-traité.

### T1112 — Modify Registry (`reg add`)  *(Defense Evasion)* — **closed=True** 🎯
- **Détection** : process_exec sur la commande 4688 `reg add … /d`, grondée → `(?i)\breg\b.*?add.*?/d`
  (chaîne if_sid 67027, généralise sur la clé/valeur — « le motif, pas la valeur du test »). ioc_hint=`add`
  grounde sur l'écriture (reg add), pas le cleanup `reg delete`.
- **Trigger SÛR** : ART T1112-1 écrit une valeur bénigne jetable (HideFileExt sous HKCU\…\Explorer\Advanced —
  une préférence d'UI réversible, non-élevée, aucun contrôle de sécurité touché). PLANTER : ART cleanup `reg
  delete` la valeur ; verify non-vacant + fail-closed.
- **Preuve LIVE (real-measured, 483 s)** : initial=**partial** → gap=**absent_rule** → retest=**seen** → **closed=True**.
  Règle générée+déployée : `<rule id=100100 level=12><if_sid>67027</if_sid> + win.eventdata.commandLine pcre2
  (?i)\breg\b.*?add.*?/d, mitre T1112>`. Lab propre (HideFileExt absent, cleanup vérifié). `eval/out/prove_T1112.md`.
- **SCOPE (honnête)** : détecte l'IOC d'ÉCRITURE registre `reg add`, pas toute modification du registre
  (Set-ItemProperty PowerShell / écritures via API directe ne spawnent pas reg.exe).

### T1552.001 — Unsecured Credentials: Credentials In Files (`findstr`)  *(Credential Access)* — **closed=True** 🎯
- **Détection** : process_exec sur la commande 4688 `findstr /si pass`, grondée → `(?i)\bfindstr\b.*?/si.*?pass`
  (chaîne if_sid 67027, généralise sur les globs de fichiers). ioc_hint=`findstr` grounde sur l'outil de recherche.
- **Trigger SÛR (READ-ONLY)** : ART T1552.001-4 (`findstr /si pass *.xml *.doc *.txt *.xls`) ne fait que
  CHERCHER la chaîne "pass" dans des fichiers — n'OBTIENT aucun credential, n'écrit rien, n'exfiltre rien
  (sortie locale, capturée par RAMPART). Non-planter.
- **Preuve LIVE (real-measured, 470 s)** : initial=**partial** → gap=**absent_rule** → retest=**seen** → **closed=True**.
  Règle id 100100 level 12 (if_sid 67027 + commandLine pcre2 `(?i)\bfindstr\b.*?/si.*?pass`), mitre T1552.001.
  `eval/out/prove_T1552.001.md`.
- **FINDING (grounding robustesse, corrigé)** : 1er run = `generation_failed`. Cause : la 4688 de l'exécuteur
  PowerShell d'ART encode le chemin image COMPLET entre guillemets échappés (`\"C:\Windows\System32\findstr.exe\"`) ;
  `_basename` réduisait le binaire à un guillemet isolé → l'invariant de match dur échouait. Les process_exec
  précédents (schtasks/reg/certutil/rundll32/net) étaient invoqués par NOM NU → jamais touchés. Fix déterministe
  `_clean_win_token` (strip guillemets simples ET échappés sur chaque token) ; un interpréteur shell entre
  guillemets reste rejeté. Unit-testé (chemin quoté + échappé + cmd.exe quoté). RAMPART a découvert et refermé
  son propre angle mort de grounding sur une forme de commande Windows réelle.
- **NOTE qualité (honnête, non bloquant)** : la `<description>` PROSE générée par le LLM est mal étiquetée
  ("Suspicious Net.exe Domain User Enumeration" — recopiée d'une règle discovery). La LOGIQUE (pcre2/if_sid/level)
  et le `mitre id` T1552.001 sont CORRECTS et la règle fire bien ; seul le libellé humain est à régénérer.
- **SCOPE (honnête)** : détecte l'IOC de recherche de creds `findstr /si pass`, pas toute découverte de
  credentials (Select-String / Get-Content PowerShell ne spawnent pas findstr.exe).

### T1518.001 — Security Software Discovery (`wmic` AV discovery)  *(Discovery)* — **DÉJÀ COUVERT (closed=False CORRECT)** ✅
- **Détection** : process_exec sur la commande 4688 `wmic /Namespace:\\root\SecurityCenter2 Path
  AntiVirusProduct Get displayName`. Helper non-planter READ-ONLY (ioc_hint=`wmic`), construit + câblé + test.
- **Résultat LIVE (real-measured, 232 s)** : initial=**seen** → gap=**None** → retest=None → **closed=False**, proven=True.
- **Pourquoi closed=False est CORRECT (couverture confirmée, pas un échec)** : la ruleset Wazuh de base
  détecte DÉJÀ cette recon — règle stock **92077 "WMI command was used for AV product discovery" (level 10,
  mitre T1518.001)**, confirmée par requête indexer (cmd `wmic.exe /Namespace:\\root\SecurityCenter2 Path
  AntiVirusProduct Get displayName`). AUCUN gap → rien à refermer. 2e cas de **couverture confirmée** après T1140.
- **SCOPE (honnête)** : la commande wmic a bien tourné et été ingérée (le 4688 est loggé au démarrage du
  process indépendamment de la résolution du namespace SecurityCenter2 sur un SKU Server).

### T1218.010 — Regsvr32 Signed Binary Proxy ("squiblydoo")  *(Defense Evasion)* — **closed=True** 🎯
- **Détection** : process_exec sur la commande 4688 `regsvr32 /s /u /i:<scriptlet> scrobj.dll`, grondée →
  `(?i)\bregsvr32\b.*?/u.*?/i` (chaîne if_sid 67027 ; la signature squiblydoo `/u /i`, généralise sur le
  chemin/source du scriptlet). Sibling distinct de rundll32 (T1218.011). ioc_hint=`regsvr32`.
- **De-risk** : requête API ruleset Wazuh → **0 règle stock regsvr32** (vs mshta = 4) → gap garanti.
- **Trigger SÛR (no-payload)** : le `/i` pointe sur un fichier .sct INEXISTANT (config AD_REGSVR32_NOPAYLOAD) →
  regsvr32 émet l'IOC command-line (4688 loggé au démarrage) mais n'exécute AUCUN payload — pas de calc, pas
  de réseau, pas de résidu (le scriptlet ART stock pop calc). Non-planter. Lab vérifié propre (no calc, .sct absent).
- **Preuve LIVE (real-measured, 474 s)** : initial=**partial** → gap=**absent_rule** → retest=**seen** → **closed=True**.
  Règle id 100100 level 12 (if_sid 67027 + commandLine pcre2), mitre T1218.010. `eval/out/prove_T1218.010.md`.
- **Fix description DÉMONTRÉ LIVE** : la `<description>` générée = `RAMPART T1218.010: System Binary Proxy
  Execution: Regsvr32` — déterministe, dérivée de la technique, plus de libellé recopié à tort (cf. note T1552.001).
- **SCOPE (honnête)** : détecte cette invocation regsvr32 scriptlet-proxy, pas tout regsvr32 (enregistrement
  DLL légitime) ni les autres binaires de proxy signés.

### T1201 — Password Policy Discovery (`net accounts /domain`)  *(Discovery)* — **closed=True** 🎯
- **Détection** : process_exec sur la commande 4688, grondée → `(?i)\bnet1\b.*?accounts.*?/domain` (chaîne
  if_sid 67027). Le grounding a vu `net1` (net délègue les opés de comptes à net1.exe — fidèle à la commande
  OBSERVÉE, comme noté pour T1087.002), verbe `accounts` distinct des autres IOC net (user/view/localgroup).
- **De-risk** : requête API ruleset Wazuh → 0 règle stock `net accounts` / T1201 → gap garanti.
- **Trigger SÛR READ-ONLY** : `net accounts /domain` affiche la politique (lockout/longueur), n'obtient/ne
  change rien. Non-planter, zéro résidu. **Valeur kill-chain** : c'est la recon qui PRÉCÈDE le spray (T1110.003) —
  l'attaquant lit le seuil de lockout pour rester sous le radar.
- **Preuve LIVE (real-measured, 468 s)** : initial=**partial** → gap=**absent_rule** → retest=**seen** → **closed=True**.
  Règle id 100100 level 12, `<description>RAMPART T1201: Password Policy Discovery</description>` (déterministe),
  mitre T1201. `eval/out/prove_T1201.md`.
- **SCOPE (honnête)** : détecte l'IOC `net accounts` (recon de politique), pas toute découverte de politique
  (Get-ADDefaultDomainPasswordPolicy / LDAP ne spawnent pas net.exe).
