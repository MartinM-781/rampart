# RAMPART — Démo slice 1 (offline, provider déterministe)

> SSH brute force `T1110.001` sur 4 configs Wazuh simulées. Généré par `scripts/run_slice1_demo.py` — provider LLM déterministe (stand-in de Mistral).


---

# Config A — baseline

# RAMPART — Rapport de défendabilité

> **⚪ SOURCE INCONNUE.**

Tenant `tenant__DEMO` · SIEM `config_A_baseline`

## Posture

- **Couverture prouvée : 100.0%** (1/1 TTP détectés et prouvés par un run)
- Sous le radar : **0** · vu 1 · partiel 0 · raté 0 · gaps refermés 0

## Heatmap de couverture *prouvée* (par tactique)

| Tactique | Prouvé | Gap | Total | Couverture |
|---|---|---|---|---|
| credential_access | 1 | 0 | 1 | 100.0% |

## Chemins d'attaque sous le radar

_Aucun : toute technique testée est détectée (couverture prouvée)._

## Remédiation priorisée

_Rien à remédier : couverture prouvée sur tout le périmètre testé._

## Détail par TTP

| TTP | Verdict initial | Gap | Re-test | Refermé | Prouvé |
|---|---|---|---|---|---|
| `T1110.001` Brute Force: Password Guessing (SSH) | ✅ vu | — | — | — | oui |

### T1110.001 — Brute Force: Password Guessing (SSH) (credential_access)

- Verdict initial : **✅ vu** · couverture prouvée : **oui**
- Remédiation : `none`
- Traçage `_meta.source` : llm, deterministic, deterministic, llm, deterministic, deterministic, deterministic, deterministic


---

# Config B — règle absente

# RAMPART — Rapport de défendabilité

> **⚪ SOURCE INCONNUE.**

Tenant `tenant__DEMO` · SIEM `config_B_missing_rule`

## Posture

- **Couverture prouvée : 100.0%** (1/1 TTP détectés et prouvés par un run)
- Sous le radar : **0** · vu 0 · partiel 0 · raté 1 · gaps refermés 1

## Heatmap de couverture *prouvée* (par tactique)

| Tactique | Prouvé | Gap | Total | Couverture |
|---|---|---|---|---|
| credential_access | 1 | 0 | 1 | 100.0% |

## Chemins d'attaque sous le radar

_Aucun : toute technique testée est détectée (couverture prouvée)._

## Remédiation priorisée

| Priorité | TTP | Type | Origine | Action | Statut |
|---|---|---|---|---|---|
| **P3** | `T1110.001` | detection_rule | IA · closed-loop LAB — règle IA auto-déployée puis re-testée (preuve). | Règle générée et déployée (re-test SEEN) — maintenir et surveiller la non-régression. | refermé |

## Détail par TTP

| TTP | Verdict initial | Gap | Re-test | Refermé | Prouvé |
|---|---|---|---|---|---|
| `T1110.001` Brute Force: Password Guessing (SSH) | ❌ raté | absent_rule | ✅ vu | oui | oui |

### T1110.001 — Brute Force: Password Guessing (SSH) (credential_access)

- Verdict initial : **❌ raté** · couverture prouvée : **oui**
- Gap : **absent_rule** — Aucune règle de détection ne couvre cette technique : le SIEM n'a rien à corréler, donc l'attaque passe sans alerte.
- Règle générée (Wazuh natif, ancrée sur le schéma) :

```xml
<group name="rampart,sshd_auth,attack.t1110.001,">
  <rule id="100100" level="12" frequency="5" timeframe="120">
    <if_matched_sid>5716</if_matched_sid>
    <same_source_ip />
    <description>RAMPART T1110.001: Brute Force: Password Guessing (SSH)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
</group>
```
- Remédiation : `deployed` · deploy_ok=True
- Re-test après déploiement : **✅ vu** → gap refermé : **oui**
- Traçage `_meta.source` : llm, deterministic, deterministic, llm, deterministic, deterministic, deterministic, deterministic, deterministic, llm, llm, deterministic, deterministic, deterministic, deterministic, deterministic


---

# Config C — seuil trop haut

# RAMPART — Rapport de défendabilité

> **⚪ SOURCE INCONNUE.**

Tenant `tenant__DEMO` · SIEM `config_C_high_threshold`

## Posture

- **Couverture prouvée : 100.0%** (1/1 TTP détectés et prouvés par un run)
- Sous le radar : **0** · vu 0 · partiel 1 · raté 0 · gaps refermés 1

## Heatmap de couverture *prouvée* (par tactique)

| Tactique | Prouvé | Gap | Total | Couverture |
|---|---|---|---|---|
| credential_access | 1 | 0 | 1 | 100.0% |

## Chemins d'attaque sous le radar

_Aucun : toute technique testée est détectée (couverture prouvée)._

## Remédiation priorisée

| Priorité | TTP | Type | Origine | Action | Statut |
|---|---|---|---|---|---|
| **P3** | `T1110.001` | detection_rule | IA · closed-loop LAB — règle IA auto-déployée puis re-testée (preuve). | Règle générée et déployée (re-test SEEN) — maintenir et surveiller la non-régression. | refermé |

## Détail par TTP

| TTP | Verdict initial | Gap | Re-test | Refermé | Prouvé |
|---|---|---|---|---|---|
| `T1110.001` Brute Force: Password Guessing (SSH) | 🟡 partiel | high_threshold | ✅ vu | oui | oui |

### T1110.001 — Brute Force: Password Guessing (SSH) (credential_access)

- Verdict initial : **🟡 partiel** · couverture prouvée : **oui**
- Gap : **high_threshold** — La règle existe mais son seuil (20 évènements) est au-dessus de l'activité observée (5) : une attaque low-and-slow reste sous le radar.
- Règle générée (Wazuh natif, ancrée sur le schéma) :

```xml
<group name="rampart,sshd_auth,attack.t1110.001,">
  <rule id="100100" level="12" frequency="5" timeframe="120">
    <if_matched_sid>5716</if_matched_sid>
    <same_source_ip />
    <description>RAMPART T1110.001: Brute Force: Password Guessing (SSH)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
</group>
```
- Remédiation : `deployed` · deploy_ok=True
- Re-test après déploiement : **✅ vu** → gap refermé : **oui**
- Traçage `_meta.source` : llm, deterministic, deterministic, llm, deterministic, deterministic, deterministic, deterministic, deterministic, llm, llm, deterministic, deterministic, deterministic, deterministic, deterministic


---

# Config D — schéma custom

# RAMPART — Rapport de défendabilité

> **⚪ SOURCE INCONNUE.**

Tenant `tenant__DEMO` · SIEM `config_D_custom_schema`

## Posture

- **Couverture prouvée : 100.0%** (1/1 TTP détectés et prouvés par un run)
- Sous le radar : **0** · vu 0 · partiel 0 · raté 1 · gaps refermés 1

## Heatmap de couverture *prouvée* (par tactique)

| Tactique | Prouvé | Gap | Total | Couverture |
|---|---|---|---|---|
| credential_access | 1 | 0 | 1 | 100.0% |

## Chemins d'attaque sous le radar

_Aucun : toute technique testée est détectée (couverture prouvée)._

## Remédiation priorisée

| Priorité | TTP | Type | Origine | Action | Statut |
|---|---|---|---|---|---|
| **P3** | `T1110.001` | detection_rule | IA · closed-loop LAB — règle IA auto-déployée puis re-testée (preuve). | Règle générée et déployée (re-test SEEN) — maintenir et surveiller la non-régression. | refermé |

## Détail par TTP

| TTP | Verdict initial | Gap | Re-test | Refermé | Prouvé |
|---|---|---|---|---|---|
| `T1110.001` Brute Force: Password Guessing (SSH) | ❌ raté | schema_mismatch | ✅ vu | oui | oui |

### T1110.001 — Brute Force: Password Guessing (SSH) (credential_access)

- Verdict initial : **❌ raté** · couverture prouvée : **oui**
- Gap : **schema_mismatch** — Une règle existe mais elle s'appuie sur un champ que le decoder n'émet pas avec ce schéma de logs : la corrélation ne s'amorce jamais.
- Règle générée (Wazuh natif, ancrée sur le schéma) :

```xml
<group name="rampart,ssh_auth,attack.t1110.001,">
  <rule id="100100" level="5">
    <program_name>ssh-authd</program_name>
    <match>authentication failure</match>
    <description>RAMPART: ssh authentication failure (base)</description>
  </rule>
  <rule id="100101" level="12" frequency="5" timeframe="120">
    <if_matched_sid>100100</if_matched_sid>
    <same_field>source_address</same_field>
    <description>RAMPART T1110.001: Brute Force: Password Guessing (SSH)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
</group>
```
- Remédiation : `deployed` · deploy_ok=True
- Re-test après déploiement : **✅ vu** → gap refermé : **oui**
- Traçage `_meta.source` : llm, deterministic, deterministic, llm, deterministic, deterministic, deterministic, deterministic, deterministic, llm, llm, deterministic, deterministic, deterministic, deterministic, deterministic
