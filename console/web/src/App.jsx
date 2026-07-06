import React, { useState } from "react";
import { api } from "./api.js";

const pct = (x) => Math.round((x || 0) * 1000) / 10 + "%";

const BANNER = {
  "real-measured": ["real", "🟢 DONNÉES RÉELLES — mesurées end-to-end sur un SIEM live. Ce que vous voyez s'est vraiment produit."],
  sim: ["sim", "🟠 SIMULATION — exécutée hors-ligne (SIEM simulé). Démonstration du moteur, PAS une couverture réelle."],
  representative: ["representative", "🔵 EXEMPLE D'ÉCHELLE — cartes illustratives pour montrer la forme du rapport. PAS une mesure."],
  unknown: ["unknown", "⚪ Source de données inconnue."],
};

// Build the attack→proof story from the most illustrative card.
function storyCard(report) {
  const cards = report.cards || [];
  return cards.find((c) => c.closed) || cards.find((c) => c.under_radar) || cards[0] || null;
}

function Steps({ c }) {
  if (!c) return null;
  const seen = c.initial_verdict === "seen";
  // Derive the attack label from the card (no hardcoded technique) so the story is
  // truthful for whatever TTP ran — SSH brute, AD, AWS, etc.
  const attack = c.technique ? `${c.technique} (${c.technique_id})` : c.technique_id;
  const steps = [
    { lbl: "1 · Attaque", txt: `${attack} — framework établi`, ok: true },
    { lbl: "2 · SIEM", txt: seen ? "Détecté" : "RATÉ — angle mort", bad: !seen, ok: seen },
  ];
  if (c.gap) steps.push({ lbl: "3 · Diagnostic IA", txt: c.gap.kind });
  if (c.generated_rule) steps.push({ lbl: "4 · Règle générée", txt: "par l'IA, ancrée schéma" });
  if (c.retest_verdict) steps.push({ lbl: "5 · Re-test", txt: c.retest_verdict === "seen" ? "DÉTECTÉ" : c.retest_verdict, ok: c.retest_verdict === "seen" });
  steps.push({ lbl: "Verdict", txt: c.closed ? "PROUVÉ — refermé" : (seen ? "couvert" : "gap ouvert"), ok: c.closed || seen, bad: !c.closed && !seen });
  return (
    <div className="steps">
      {steps.map((s, i) => (
        <div key={i} className={"step " + (s.ok ? "ok" : s.bad ? "bad" : "")}>
          <span className="lbl">{s.lbl}</span>{s.txt}
        </div>
      ))}
    </div>
  );
}

function Narration({ report }) {
  const c = storyCard(report);
  const s = report.summary;
  const real = report.data_source === "real-measured";
  const sim = report.data_source === "sim";
  const proved = c && c.closed;
  const headline = proved
    ? (real ? "Votre SIEM a raté une attaque réelle — prouvé, puis corrigé en une boucle."
            : "Une attaque passe sous le radar — RAMPART le prouve et le corrige.")
    : (s.under_radar > 0 ? `${s.under_radar} angle(s) mort(s) sur le périmètre testé.` : "Couverture testée.");
  return (
    <div className="hero">
      <h3>{headline}</h3>
      <Steps c={c} />
      <p><b>Ce que ça prouve :</b> {s.under_radar > 0 || proved
        ? "des angles morts RÉELS de détection, mesurés sur votre propre SIEM — pas supposés."
        : "la couverture testée, démontrée par un run."}</p>
      <p className="gain">Ce que ça vous fait gagner : la preuve mesurée de vos trous + la règle de remédiation prête à déployer, en un clic — au lieu de semaines d'audit manuel et de détections qu'on croit en place sans jamais les avoir testées.</p>
      {sim && <p className="muted">(Simulation : démontre le moteur sans lab live. Le run live produit exactement le même rapport, étiqueté « données réelles ».)</p>}
    </div>
  );
}

function Report({ report }) {
  if (!report) return null;
  const s = report.summary, d = report.posture_delta;
  const [cls, txt] = BANNER[report.data_source] || BANNER.unknown;
  const measured = report.data_source === "real-measured" && report.generated_at
    ? new Date(report.generated_at * 1000).toLocaleString() : null;
  return (
    <div>
      <div className={"banner " + cls}>{txt}</div>
      {measured && <p className="muted">Mesuré le <b>{measured}</b> (dernier run réel — la posture reflète cette campagne).</p>}
      <Narration report={report} />

      <h2>Posture de défendabilité</h2>
      <div className="kpi">
        <div className="c"><b>{pct(s.proven_coverage_pct)}</b><span>couverture prouvée ({s.proven}/{s.total} TTP)</span></div>
        <div className="c"><b>{s.under_radar}</b><span>sous le radar</span></div>
        <div className="c"><b>{s.closed}</b><span>gaps refermés</span></div>
        <div className="c"><b>{s.seen}/{s.partial}/{s.missed}</b><span>vu / partiel / raté</span></div>
      </div>
      <div className="bar"><span style={{ width: pct(s.proven_coverage_pct) }} /></div>
      {d && <p className="muted">Évolution depuis le dernier run : couverture {d.proven_pct_change >= 0 ? "+" : ""}{d.proven_pct_change} ·
        nouveaux prouvés {(d.newly_proven || []).join(", ") || "—"} · régressions {(d.regressed_under_radar || []).join(", ") || "—"}</p>}

      <h2>Heatmap de couverture prouvée (par tactique)</h2>
      <table><thead><tr><th>Tactique</th><th>Prouvé</th><th>Gap</th><th>Total</th><th>Couverture</th></tr></thead>
        <tbody>{report.heatmap.map((h) => (
          <tr key={h.tactic}><td>{h.tactic}</td><td>{h.proven}</td><td>{h.gap}</td><td>{h.total}</td><td>{pct(h.proven_pct)}</td></tr>
        ))}</tbody></table>

      <h2>Chemins d'attaque sous le radar</h2>
      {report.under_radar.length === 0 ? <p className="muted">Aucun sur le périmètre testé.</p> :
        <ul>{report.under_radar.map((u) => (
          <li key={u.technique_id}><code>{u.technique_id}</code> {u.name} — <b>{u.initial_verdict}</b> · <span className="muted">{u.reason}</span></li>
        ))}</ul>}

      <h2>Remédiation priorisée</h2>
      {report.remediations.length === 0 ? <p className="muted">Rien à remédier sur le périmètre testé.</p> :
        <table><thead><tr><th>Prio</th><th>TTP</th><th>Type</th><th>Origine</th><th>Action</th><th>Statut</th></tr></thead>
          <tbody>{report.remediations.map((x, i) => (
            <tr key={i}><td className={x.priority.toLowerCase()}>{x.priority}</td><td><code>{x.technique_id}</code></td><td>{x.kind}</td>
              <td>{x.authored_by === "IA"
                ? <span title={x.audit_gate || ""}>🤖 IA → 👤 audit</span>
                : x.authored_by || "—"}</td>
              <td>{x.action}</td><td>{x.status}</td></tr>
          ))}</tbody></table>}
      {report.remediations.some((x) => x.authored_by === "IA") &&
        <p className="muted">Les fix marqués <b>🤖 IA → 👤 audit</b> sont rédigés par l'IA puis
          {report.data_source === "real-measured" ? " " : " (en prod) "}soumis au gate d'audit :
          {" "}{(report.remediations.find((x) => x.audit_gate) || {}).audit_gate || "audit expert avant déploiement"}</p>}

      <h2>Détail par TTP (traçable)</h2>
      <table><thead><tr><th>TTP</th><th>Initial</th><th>Gap</th><th>Re-test</th><th>Refermé</th><th>Prouvé</th></tr></thead>
        <tbody>{report.cards.map((c, i) => (
          <tr key={i}><td><code>{c.technique_id}</code> {c.technique}</td><td>{c.initial_verdict}</td>
            <td>{c.gap ? c.gap.kind : "—"}</td><td>{c.retest_verdict || "—"}</td>
            <td>{c.closed ? "oui" : "—"}</td><td>{c.proven_detected ? "oui" : "non"}</td></tr>
        ))}</tbody></table>
      {report.cards[0] && report.cards[0].trace && report.cards[0].trace.length > 0 &&
        <p className="trace">Traçabilité (_meta.source) : {report.cards[0].trace.map((t) => t._meta.source).join(" → ")}</p>}
    </div>
  );
}

export default function App() {
  const [report, setReport] = useState(null);
  const [busy, setBusy] = useState(null);
  const [err, setErr] = useState(null);

  const run = async (label, fn) => {
    setBusy(label); setErr(null);
    try { setReport(await fn()); }
    catch (e) { setErr(String(e.message || e)); }
    finally { setBusy(null); }
  };

  return (
    <div className="wrap">
      <h1>RAMPART — Console de défendabilité</h1>
      <p className="sub">Prouvez ce que votre SIEM détecte vraiment. Un bouton, un rapport mesuré.</p>
      <div className="row">
        <button disabled={!!busy} onClick={() => run("live", () => api.validate("live"))}>
          {busy === "live" ? "Validation live en cours… (attaque réelle + SIEM + IA)" : "▶ Valider (live, réel)"}
        </button>
        <button className="secondary" disabled={!!busy} onClick={() => run("sim", () => api.validate("sim"))}>
          {busy === "sim" ? "Simulation…" : "Simulation (hors-ligne)"}
        </button>
        <button className="secondary" disabled={!!busy} onClick={() => run("latest", () => api.latest())}>
          {busy === "latest" ? "Chargement…" : "📊 Dernier run réel"}
        </button>
        <button className="secondary" disabled={!!busy} onClick={() => run("sample", () => api.sample())}>
          Exemple d'échelle
        </button>
      </div>
      {err && <p className="err">Erreur : {err}{err.includes("lab") || err.includes("live") || err.includes("Wazuh")
        ? " — le lab live n'est peut-être pas démarré. Relancer la stack, ou utiliser « Simulation »." : ""}</p>}
      {!report && !err && !busy &&
        <p className="muted" style={{ marginTop: 18 }}>Cliquez « Valider » pour lancer une validation réelle de bout en bout
          (attaque → SIEM → diagnostic IA → règle → re-test → preuve).</p>}
      <Report report={report} />
    </div>
  );
}
