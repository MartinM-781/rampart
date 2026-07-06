# RAMPART Console

FastAPI backend + **React (Vite)** UI. Montre le **rapport de défendabilité** et
lance une validation depuis un bouton **« Valider »**. Le scénario réel
(brute-force SSH → Wazuh config B) tourne **end-to-end live** et devient le centre
de la démo.

## Lancer (une commande)

```bash
bash scripts/console.sh        # build l'UI (Vite) puis sert sur http://127.0.0.1:8800
```

`scripts/console.sh` build le bundle React puis lance le backend (qui le sert).
Host/port via `.env` (`RAMPART_CONSOLE_HOST` / `RAMPART_CONSOLE_PORT`).

Sans `npm` : le backend sert la page de secours `console/static/index.html`
(même fonctions, sans build). Dev avec hot-reload : `cd console/web && npm run dev`
(proxy API → backend).

## Prérequis du mode LIVE (real-measured)
1. Stack Wazuh up **en config B** : `cd bench/wazuh && LAB_CONFIG=B docker compose up -d`
   puis `bash scripts/fix-filebeat-tls.sh`, agent `lab-ssh-01` Active.
2. `.env` rempli (`TARGET_HOST`, `WAZUH_*`, `MISTRAL_API_KEY`, `RAMPART_FRAMEWORK=ssh_brute`).
   Si le lab est éteint, le bouton live renvoie une erreur claire → relancer la stack
   (ou utiliser « Simulation »).

## Endpoints
- `POST /validate?mode=live` — run RÉEL (Wazuh) → `data_source=real-measured`.
- `POST /validate?mode=sim` — simulation hors-ligne → `data_source=sim`.
- `GET /report[.md]` · `GET /report/sample[.md]` (représentatif, exemple d'échelle).
- `GET /health` · `GET /` (SPA).

## Honnêteté des données (impératif, vérifié par tests)
Chaque rapport porte `data_source`, affiché en **bannière** :
🟢 `real-measured` (mesuré live) · 🟠 `sim` (hors-ligne, pas réel) ·
🔵 `representative` (exemple d'échelle, pas une mesure). Une simulation ou un
exemple n'est **jamais** présenté comme une couverture réelle.

---

## Mini-script de démo (pour un RSSI)

**Avant** : stack live up (config B), `bash scripts/console.sh`, ouvrir la page.

1. **Accroche** : « Vous avez des dizaines de règles de détection. Mais lesquelles
   marchent *vraiment* contre une vraie attaque ? On va le prouver, là, en live. »
2. **Clic « ▶ Valider (live, réel) »**.
3. **Pendant le run (~1–2 min)** : « RAMPART lance une vraie attaque brute-force SSH
   contre une cible, et regarde si votre SIEM la voit. »
4. **Résultat** — bannière 🟢 RÉEL + la narration raconte l'histoire :
   « Votre SIEM a **raté** l'attaque — angle mort **prouvé**. L'IA a diagnostiqué le
   trou, **généré** la règle manquante, l'a **déployée**, **re-testé** : désormais
   **détecté**. Refermé, prouvé. »
5. **Montrer** : la posture (couverture *prouvée*), la heatmap par tactique, la
   remédiation priorisée (la règle prête à déployer).
6. **Clôture (valeur)** : « Ce que vous venez de voir : la **preuve mesurée** d'un
   angle mort *et sa correction*, en un clic. Pas un audit de trois semaines. Pas
   un “on pense que c'est couvert”. **Prouvé.** »

**Si pas de lab live** (déplacement, poste client) : bouton **« Simulation »**
(même histoire, bannière 🟠 honnête) puis **« Exemple d'échelle »** (🔵) pour
montrer à quoi ressemble le rapport d'un déploiement peuplé.

## À venir
- `/validate` live câblé (fait) ; sweep multi-config + plus de TTPs réels = largeur.
- Auth/multi-tenant, export PDF, posture dans le temps en graphe.
