import { openSession, analyze } from './channel.js';

const SERVER = 'http://127.0.0.1:8000';
const pins = {
  get: async (l) => (await chrome.storage.local.get(`pin_${l}`))[`pin_${l}`],
  set: (l, k) => chrome.storage.local.set({ [`pin_${l}`]: k }),
};
let session = null;

async function check(url) {
  const level = session?.level ?? 'standard';
  try {
    session ??= await openSession(SERVER, level, pins);
    return await analyze(session, url);
  } catch (e) {
    if (e.message !== 'server 401') throw e;
    session = await openSession(SERVER, level, pins);
    return analyze(session, url);
  }
}

function banner(result) {
  document.getElementById('cybershield-banner')?.remove();
  const d = document.createElement('div');
  d.id = 'cybershield-banner';
  d.textContent = `CyberShield warning: ${result.verdict} (risk ${result.score}/100). `
    + `Do not enter passwords or payment details. ${result.reasons.join('; ')}`;
  d.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:2147483647;padding:14px;'
    + 'background:#b00020;color:#fff;font:15px sans-serif';
  d.onclick = () => d.remove();
  document.documentElement.append(d);
}

chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  if (info.status !== 'complete' || !/^https?:/.test(tab.url ?? '')) return;
  const u = new URL(tab.url);
  if (['127.0.0.1', 'localhost'].includes(u.hostname)) return;
  const url = u.origin + u.pathname; // query and fragment stay on the device
  try {
    const result = await check(url);
    // next check uses the stronger or weaker configuration
    if (result.recommended_level !== result.level) {
      session = await openSession(SERVER, result.recommended_level, pins);
    }
    await chrome.storage.session.set({ [`tab_${tabId}`]: { url, ...result } });
    chrome.action.setBadgeText({ tabId, text: result.verdict === 'safe' ? 'OK' : '!' });
    if (result.verdict !== 'safe') {
      await chrome.scripting.executeScript({ target: { tabId }, func: banner, args: [result] });
    }
  } catch (e) {
    console.warn('CyberShield:', e.message);
    chrome.action.setBadgeText({ tabId, text: '?' });
  }
});
