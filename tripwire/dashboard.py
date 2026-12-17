"""Self-contained dashboard page served at ``/dashboard``.

No external assets: inline CSS and a few lines of JS that poll ``/api/hits``.
All values are inserted with ``textContent`` so attacker-controlled fields
(user agents, paths) can never inject markup into the defender's browser.

The Content-Security-Policy allows exactly the inline ``<style>`` and
``<script>`` blocks below by SHA-256 hash (no ``'unsafe-inline'``), so even
if markup were somehow injected it could not run script or load resources.
"""

from __future__ import annotations

import base64
import hashlib
import re

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>tripwire - dashboard</title>
<style>
  :root { --bg:#0f1419; --panel:#171e26; --line:#26313d; --text:#d7dee6; --muted:#7f8c99;
          --hot:#ff5c57; --ok:#5af78e; --accent:#57c7ff; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text);
         font:14px/1.45 ui-monospace, SFMono-Regular, Consolas, monospace; }
  header { display:flex; align-items:baseline; gap:1rem; padding:1rem 1.5rem;
           border-bottom:1px solid var(--line); }
  header h1 { margin:0; font-size:1.15rem; letter-spacing:.04em; }
  header .status { color:var(--muted); margin-left:auto; }
  main { display:grid; grid-template-columns: minmax(0,1fr) minmax(0,1.3fr); gap:1rem; padding:1rem 1.5rem; }
  @media (max-width: 900px) { main { grid-template-columns: 1fr; } }
  section { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:1rem; }
  h2 { margin:0 0 .75rem; font-size:.9rem; text-transform:uppercase; color:var(--muted);
       letter-spacing:.08em; }
  .stats { display:flex; gap:1.5rem; margin-bottom:1rem; }
  .stat b { display:block; font-size:1.6rem; color:var(--accent); }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:.35rem .5rem; border-bottom:1px solid var(--line); vertical-align:top; }
  th { color:var(--muted); font-weight:normal; }
  td.count { text-align:right; }
  tr.hot td.count { color:var(--hot); font-weight:bold; }
  .kind { color:var(--accent); }
  ol.timeline { list-style:none; margin:0; padding:0; max-height:70vh; overflow:auto; }
  ol.timeline li { border-left:3px solid var(--hot); padding:.4rem .75rem; margin:0 0 .6rem;
                   background:#1d252f; }
  ol.timeline .meta { color:var(--muted); font-size:.85em; word-break:break-all; }
  .empty { color:var(--muted); font-style:italic; }
</style>
</head>
<body>
<header>
  <h1>tripwire // deception dashboard</h1>
  <span class="status" id="status">loading...</span>
</header>
<main>
  <section>
    <h2>Tokens</h2>
    <div class="stats">
      <div class="stat"><b id="n-tokens">0</b>active tokens</div>
      <div class="stat"><b id="n-tripped">0</b>tripped</div>
      <div class="stat"><b id="n-hits">0</b>total hits</div>
    </div>
    <table>
      <thead><tr><th>id</th><th>type</th><th>label</th><th>hits</th></tr></thead>
      <tbody id="tokens"></tbody>
    </table>
  </section>
  <section>
    <h2>Recent alerts</h2>
    <ol class="timeline" id="timeline"></ol>
  </section>
</main>
<script>
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
async function refresh() {
  try {
    const r = await fetch('/api/hits?limit=100', {cache: 'no-store'});
    const data = await r.json();
    const labels = {};
    const tbody = document.getElementById('tokens');
    tbody.replaceChildren();
    let tripped = 0, total = 0;
    for (const t of data.tokens) {
      labels[t.id] = t;
      total += t.trigger_count;
      if (t.trigger_count > 0) tripped++;
      const tr = el('tr', t.trigger_count > 0 ? 'hot' : '');
      tr.append(el('td', '', t.id), el('td', 'kind', t.kind), el('td', '', t.label),
                el('td', 'count', String(t.trigger_count)));
      tbody.append(tr);
    }
    if (!data.tokens.length) {
      const tr = el('tr'); const td = el('td', 'empty', 'no tokens yet - try `tripwire make url`');
      td.colSpan = 4; tr.append(td); tbody.append(tr);
    }
    document.getElementById('n-tokens').textContent = data.tokens.length;
    document.getElementById('n-tripped').textContent = tripped;
    document.getElementById('n-hits').textContent = total;
    const tl = document.getElementById('timeline');
    tl.replaceChildren();
    for (const h of data.hits) {
      const t = labels[h.token_id] || {label: '(revoked)', kind: '?'};
      const li = el('li');
      li.append(el('div', '', h.ts + '  ' + t.kind + '  "' + t.label + '"'));
      li.append(el('div', 'meta', (h.source_ip || '-') + '  ' + h.method + ' ' + h.path));
      if (h.detail) li.append(el('div', 'meta', h.detail));
      if (h.user_agent) li.append(el('div', 'meta', 'ua: ' + h.user_agent));
      tl.append(li);
    }
    if (!data.hits.length) tl.append(el('li', 'empty', 'quiet... nothing has been touched'));
    document.getElementById('status').textContent = 'updated ' + new Date().toLocaleTimeString();
  } catch (err) {
    document.getElementById('status').textContent = 'listener unreachable';
  }
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"""


def _csp_hash(tag: str) -> str:
    match = re.search(rf"<{tag}>(.*?)</{tag}>", DASHBOARD_HTML, re.DOTALL)
    if match is None:  # pragma: no cover - guarded by tests
        raise RuntimeError(f"dashboard has no <{tag}> block")
    digest = hashlib.sha256(match.group(1).encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


DASHBOARD_CSP = (
    "default-src 'none'; "
    f"script-src {_csp_hash('script')}; "
    f"style-src {_csp_hash('style')}; "
    "connect-src 'self'; img-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
