chrome.tabs.query({ active: true, currentWindow: true }, async ([tab]) => {
  const r = (await chrome.storage.session.get(`tab_${tab.id}`))[`tab_${tab.id}`];
  if (!r) return;
  const out = document.getElementById('out');
  out.textContent = '';
  for (const line of [r.url, `Verdict: ${r.verdict} (${r.score}/100, ${r.engine})`,
    `Channel: ${r.level}`, ...r.reasons.map((x) => `• ${x}`)]) {
    const p = document.createElement('p');
    p.textContent = line;
    out.append(p);
  }
});
