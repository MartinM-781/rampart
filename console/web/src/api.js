// Same-origin calls: in prod the FastAPI backend serves this bundle; in dev the
// Vite proxy forwards these paths to the backend. No hardcoded host.
async function call(method, url) {
  const res = await fetch(url, { method });
  let body = null;
  try { body = await res.json(); } catch { /* non-JSON */ }
  if (!res.ok) {
    const detail = (body && body.detail) || `HTTP ${res.status}`;
    throw new Error(detail);
  }
  return body;
}

export const api = {
  // mode: "live" (real Wazuh, real-measured) | "sim" (offline simulation)
  validate: (mode) => call("POST", `/validate?mode=${encodeURIComponent(mode)}`),
  sample: () => call("GET", "/report/sample"),
  latest: () => call("GET", "/report/latest"),     // latest persisted REAL run
  health: () => call("GET", "/health"),
};
