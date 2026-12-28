import { siteStatus, validateSites } from "../lib/sites.mjs";
import { ASK_AGAIN_MS, askPage, pageStatus, popupText } from "../lib/popup-text.mjs";

let open = true;
globalThis.addEventListener("pagehide", () => {
  open = false;
});

async function loadSites() {
  const response = await fetch(chrome.runtime.getURL("sites/sites.json"));
  if (!response.ok) {
    throw new Error("the site list could not be read");
  }
  return validateSites(await response.json());
}

function show(view) {
  const state = document.getElementById("state");
  const detail = document.getElementById("detail");
  if (state.dataset.state === view.code && state.textContent === view.state && detail.textContent === view.detail) {
    return;
  }
  state.textContent = view.state;
  state.dataset.state = view.code;
  detail.textContent = view.detail;
  document.getElementById("sites").textContent = view.sites;
}

async function start() {
  const manifest = chrome.runtime.getManifest();
  document.getElementById("release").textContent = `Pre-release / Non-official - ${manifest.version_name ?? manifest.version}`;
  let sites;
  try {
    sites = await loadSites();
  } catch {
    show(popupText({ state: "failed" }, []));
    return;
  }
  const wait = (time) => new Promise((resolve) => setTimeout(resolve, time));
  while (open) {
    let status;
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const listed = siteStatus(tab?.url ?? "", sites);
      const answer = listed.state === "checked" ? await askPage(chrome.tabs, tab.id, wait) : null;
      status = pageStatus(listed, answer, tab?.status === "loading");
    } catch {
      status = { state: "unknown" };
    }
    show(popupText(status, sites));
    await wait(ASK_AGAIN_MS);
  }
}

start();
