import {
  SCAN_LEVEL,
  validateRequest,
  refusal,
  reasonForEngineError,
  scanAnswer,
  redactAnswer,
} from "../lib/protocol.mjs";
import { checkFindings, summarizeKinds, buildRedacted, fillPlaceholders, findingsBesidePlaceholders, widen } from "../lib/replace.mjs";
import { validateSites, findSite } from "../lib/sites.mjs";

const REPLACE_ROUNDS = 4;

function lazy(load) {
  let pending = null;
  return () => {
    if (pending === null) {
      pending = Promise.resolve()
        .then(load)
        .catch((error) => {
          pending = null;
          throw error;
        });
    }
    return pending;
  };
}

function senderIsListedTab(sender, extensionId, sites) {
  if (sender === null || typeof sender !== "object" || sender.id !== extensionId) {
    return false;
  }
  if (sender.tab === undefined || sender.tab === null || typeof sender.url !== "string") {
    return false;
  }
  if (sender.frameId !== undefined && sender.frameId !== 0) {
    return false;
  }
  return findSite(sender.url, sites) !== null;
}

export function createHandler({ extensionId, loadEngine, loadSites }) {
  if (typeof extensionId !== "string" || extensionId === "") {
    throw new TypeError("the handler needs the extension id");
  }
  const engine = lazy(loadEngine);
  const sites = lazy(async () => validateSites(await loadSites()));

  async function scanWith(text) {
    const current = await engine();
    const scan = await current.scan(text, SCAN_LEVEL);
    const plain = checkFindings(text, scan.findings);
    const filled = [];
    let complete = scan.truncated !== true;
    for (const copy of fillPlaceholders(text)) {
      const beside = await current.scan(copy, SCAN_LEVEL);
      filled.push(checkFindings(text, beside.findings));
      complete &&= beside.truncated !== true;
    }
    const marked = filled.length > 0;
    return { current, findings: marked ? findingsBesidePlaceholders(text, plain, filled) : plain, marked, complete };
  }

  async function redactUntilClean(text, first) {
    let findings = first;
    for (let round = 0; round < REPLACE_ROUNDS; round += 1) {
      const built = buildRedacted(text, findings, findings.map((finding) => finding.rule_id));
      const again = await scanWith(built.text);
      if (!again.complete) {
        return null;
      }
      if (again.findings.length === 0) {
        return built;
      }
      findings = widen(findings, built.edits, again.findings);
    }
    return null;
  }

  async function answer(message, sender) {
    const checked = validateRequest(message);
    if (!checked.ok) {
      return checked.answer;
    }
    if (sender?.id !== extensionId) {
      return refusal("bad-request");
    }
    let listed;
    try {
      listed = await sites();
    } catch {
      return refusal("not-checked-here");
    }
    if (!senderIsListedTab(sender, extensionId, listed)) {
      return refusal("not-checked-here");
    }
    const { request } = checked;
    try {
      const { current, findings, marked, complete } = await scanWith(request.text);
      if (request.op === "scan") {
        return scanAnswer(summarizeKinds(findings), complete);
      }
      if (!complete) {
        return refusal("not-complete");
      }
      const present = new Set(findings.map((finding) => finding.rule_id));
      let built = buildRedacted(request.text, findings, request.rules);
      if (present.size > 0 && [...present].every((rule) => request.rules.includes(rule))) {
        if (marked) {
          built = await redactUntilClean(request.text, findings);
          if (built === null) {
            return refusal("mismatch");
          }
        } else {
          const whole = await current.redact(request.text, SCAN_LEVEL);
          if (whole.withheld === true || whole.text !== built.text) {
            return refusal("mismatch");
          }
        }
      }
      return redactAnswer(built.text, built.replaced, built.edits);
    } catch (error) {
      if (error?.name === "FindingError") {
        return refusal("mismatch");
      }
      return refusal(reasonForEngineError(error));
    }
  }

  return async function handle(message, sender) {
    try {
      return await answer(message, sender);
    } catch {
      return refusal("engine-failed");
    }
  };
}
