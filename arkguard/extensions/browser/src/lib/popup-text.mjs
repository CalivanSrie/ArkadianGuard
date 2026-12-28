export const ANSWER_LIMIT_MS = 4000;
export const ASK_AGAIN_MS = 1000;
const ANSWER_STATES = Object.freeze({ ready: "checked", "no-box": "no-box", "no-send": "no-send", empty: "empty", failed: "check-failed", blocked: "blocked" });

export function pageStatus(listed, answer, loading) {
  if (listed.state !== "checked") {
    return listed;
  }
  const known =
    answer !== null &&
    typeof answer === "object" &&
    answer.arkguard === 1 &&
    answer.op === "status" &&
    Object.hasOwn(ANSWER_STATES, answer.state) &&
    (answer.id === listed.id || answer.state === "blocked" || answer.state === "failed");
  return { ...listed, ...(known && answer.typing === true ? { typing: true } : {}), ...(known && answer.saves === true ? { saves: true } : {}), state: known ? ANSWER_STATES[answer.state] : loading ? "loading" : "not-running" };
}

export async function askPage(tabs, tabId, wait) {
  try {
    const answer = tabs.sendMessage(tabId, { arkguard: 1, op: "status" }, { frameId: 0 });
    return (await Promise.race([answer, wait(ANSWER_LIMIT_MS)])) ?? null;
  } catch {
    return null;
  }
}

export function popupText(status, sites) {
  const listed =
    sites.length === 0
      ? "No sites are listed yet. Sites are added only after the owner lists them and each one is checked live."
      : `Sites checked: ${sites.map((site) => site.name).join(", ")}.`;
  const typing = "This site also sends what you type to its suggestion service before you press send, and ArkadianGuard cannot stop that. Do not type secrets here. Pasted text is checked before it enters the chat box.";
  const saving = `Another text box is open on this page, such as a writing box. ${status.name} can save what is in it to its server while you write, before you send anything, and ArkadianGuard cannot stop that. Do not type or paste secrets there.`;
  const notes = [...(status.typing === true ? [typing] : []), ...(status.saves === true ? [saving] : [])].map((note) => ` ${note}`).join("");
  if (status.state === "checked" && status.saves === true) {
    return {
      code: "send-only",
      state: `Only the chat box is checked: ${status.name}`,
      detail: `${saving} Text you send or paste in the chat box itself is scanned on this device before it leaves the page. Files that are not plain text are not scanned.${status.typing === true ? ` ${typing}` : ""}`,
      sites: listed,
    };
  }
  if (status.state === "checked" && status.typing === true) {
    return {
      code: "send-only",
      state: `Checked on send only: ${status.name}`,
      detail: typing,
      sites: listed,
    };
  }
  if (status.state === "empty") {
    return {
      code: "empty",
      state: "Chat box found: type a word to confirm",
      detail: `The chat box is empty and this page shows no send button that ArkadianGuard knows. Some sites show it only after you type. Type a harmless word, keep it in the box and open this popup again. Do not rely on the check before it says that the page is checked.${notes}`,
      sites: listed,
    };
  }
  if (status.state === "no-send") {
    return {
      code: "no-send",
      state: "Send button not recognised yet",
      detail: `The chat box holds text, but ArkadianGuard knows no send button for it. The site may have changed. Every button press is checked while the box holds text, but do not rely on it for secrets.${notes}`,
      sites: listed,
    };
  }
  if (status.state === "checked") {
    return {
      code: "checked",
      state: `Checked here: ${status.name}`,
      detail: "Text you send or paste in the chat box is scanned on this device before it leaves the page. Files that are not plain text are not scanned. Files a site picks without a file field on the page are not seen.",
      sites: listed,
    };
  }
  if (status.state === "no-box") {
    return {
      code: "no-box",
      state: "No chat box seen yet",
      detail: `ArkadianGuard is running on this page but sees no chat box. That is normal on a sign-in or settings page, or while the page loads. If you can see a chat box, treat it as not checked and do not send secrets in it.${status.saves === true ? ` ${saving}` : ""}`,
      sites: listed,
    };
  }
  if (status.state === "loading") {
    return {
      code: "loading",
      state: "Not checked here yet",
      detail: "This page is still loading. Wait until this popup says that the page is checked.",
      sites: listed,
    };
  }
  if (status.state === "not-running") {
    return {
      code: "not-running",
      state: "Not checked here yet",
      detail: "ArkadianGuard did not answer on this page, so treat it as not checked. Reload the page. A tab that was open before the extension was installed or updated always needs a reload.",
      sites: listed,
    };
  }
  if (status.state === "check-failed") {
    return {
      code: "check-failed",
      state: "Not checked: the check does not work",
      detail: "ArkadianGuard runs on this page, but a test check failed. Reload the page. If this stays, reinstall the extension.",
      sites: listed,
    };
  }
  if (status.state === "blocked") {
    return {
      code: "blocked",
      state: "Not checked: sending is stopped",
      detail: "Something on this page got in the way of ArkadianGuard, so it stops sending, pasting and attaching here. Reload the page.",
      sites: listed,
    };
  }
  if (status.state === "failed") {
    return {
      code: "failed",
      state: "ArkadianGuard could not read its site list",
      detail: "Nothing is checked until this is fixed. Reinstall the extension.",
      sites: "",
    };
  }
  if (status.state === "unknown") {
    return {
      code: "unknown",
      state: "Not checked here",
      detail: "ArkadianGuard could not tell which site this tab shows, so nothing here is checked.",
      sites: listed,
    };
  }
  return {
    code: "not-checked-here",
    state: "Not checked here",
    detail: "This site is not on the ArkadianGuard list. Nothing you type, paste or attach here is scanned.",
    sites: listed,
  };
}
