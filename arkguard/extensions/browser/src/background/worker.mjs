import { loadEngine } from "../engine/arkguard-engine.mjs";
import { createHandler } from "./handler.mjs";

async function readPackaged(path) {
  const response = await fetch(chrome.runtime.getURL(path));
  if (!response.ok) {
    throw new Error(`${path} could not be read from the extension package`);
  }
  return response;
}

const handle = createHandler({
  extensionId: chrome.runtime.id,
  loadEngine: async () => loadEngine(await (await readPackaged("engine/arkguard_wasm.wasm")).arrayBuffer()),
  loadSites: async () => (await readPackaged("sites/sites.json")).json(),
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handle(message, sender).then(sendResponse);
  return true;
});
