(function (root) {
  "use strict";
  const PROTOCOL_VERSION = 1;
  const MAX_FILE_BYTES = 1024 * 1024;
  const TEXT_EXTENSIONS = new Set([
    "txt", "text", "md", "markdown", "csv", "tsv", "json", "jsonl", "ndjson", "log", "yaml", "yml", "toml",
    "ini", "cfg", "conf", "env", "properties", "xml", "html", "htm", "css", "js", "mjs", "cjs", "ts", "tsx",
    "jsx", "py", "rb", "go", "rs", "java", "kt", "c", "h", "cpp", "hpp", "cs", "php", "sh", "bash", "zsh",
    "ps1", "psm1", "bat", "cmd", "sql", "swift", "r", "lua", "pl", "tex", "srt", "vtt", "diff", "patch",
  ]);
  const TEXT_TYPES = new Set([
    "application/json", "application/x-ndjson", "application/xml", "application/javascript",
    "application/x-javascript", "application/ecmascript", "application/x-sh", "application/x-yaml",
    "application/yaml", "application/toml", "application/sql", "application/x-httpd-php",
  ]);
  const TEXT_DOT_NAMES = new Set([".env", ".npmrc", ".pypirc", ".netrc", ".gitconfig", ".bashrc", ".zshrc", ".profile", ".pgpass"]);
  const CATEGORY_LABELS = { secret: "Secret", pii: "Personal data", environment: "Environment value" };
  const RULE_LABELS = {
    "secret-assignment": "password, key or code",
    "secret-label": "password or code after a label",
    "assigned-secret": "password or key in code",
    "private-key-block": "private key",
    "private-key-unterminated": "part of a private key",
    "license-key": "license key",
    "aws-access-key-id": "AWS access key",
    "github-token": "GitHub token",
    "github-fine-grained-token": "GitHub token (fine-grained)",
    "gitlab-token": "GitLab token",
    "slack-token": "Slack token",
    "slack-webhook": "Slack webhook address",
    "discord-webhook": "Discord webhook address",
    "telegram-bot-token": "Telegram bot token",
    "stripe-key": "Stripe key",
    "google-api-key": "Google API key",
    "anthropic-api-key": "Anthropic API key",
    "openai-style-api-key": "AI service API key",
    "huggingface-token": "Hugging Face token",
    "npm-token": "npm token",
    "pypi-token": "PyPI token",
    "sendgrid-key": "SendGrid key",
    "azure-storage-key": "Azure storage key",
    "url-credentials": "password in a web address",
    "authorization-header": "sign-in header",
    "authorization-value": "sign-in value",
    jwt: "sign-in token (JWT)",
    "thai-national-id": "Thai national ID number",
    "payment-card": "payment card number",
    "bank-account": "bank account number",
    "email-address": "email address",
    "thai-phone-number": "Thai phone number",
    "ip-address": "IP address",
    "ipv6-address": "IPv6 address",
    "ipv6-short": "IPv6 address (short form)",
    "home-directory": "folder of a user on a computer",
    "computer-name": "computer name",
    hostname: "computer name (host name)",
    "username-label": "user name",
  };
  const VERBS = {
    send: { act: "send", done: "Send" },
    paste: { act: "paste", done: "Paste" },
    press: { act: "continue", done: "Continue" },
  };

  function scanRequest(text) {
    return { arkguard: PROTOCOL_VERSION, op: "scan", text };
  }

  function redactRequest(text, rules) {
    return { arkguard: PROTOCOL_VERSION, op: "redact", text, rules: [...rules] };
  }

  function failure(reason, message) {
    return { arkguard: PROTOCOL_VERSION, ok: false, reason, message };
  }

  function checkAnswer(answer, op) {
    const broken = failure("engine-failed", "ArkadianGuard got an answer it could not read. Nothing was checked.");
    if (answer === null || typeof answer !== "object" || answer.arkguard !== PROTOCOL_VERSION) {
      return broken;
    }
    if (answer.ok === false) {
      return typeof answer.reason === "string" && typeof answer.message === "string" ? answer : broken;
    }
    if (answer.ok !== true || answer.op !== op) {
      return broken;
    }
    if (op === "scan") {
      const kindsFit =
        Array.isArray(answer.kinds) &&
        answer.kinds.every(
          (kind) =>
            kind !== null &&
            typeof kind === "object" &&
            typeof kind.rule === "string" &&
            typeof kind.category === "string" &&
            Number.isSafeInteger(kind.count) &&
            kind.count > 0,
        );
      if (answer.checked !== true || typeof answer.complete !== "boolean" || !kindsFit) {
        return broken;
      }
      return answer;
    }
    if (typeof answer.text !== "string" || !Array.isArray(answer.replaced) || !Array.isArray(answer.edits)) {
      return broken;
    }
    return answer;
  }

  function kindLabel(kind) {
    const category = CATEGORY_LABELS[kind.category] ?? "Finding";
    return `${category}: ${Object.hasOwn(RULE_LABELS, kind.rule) ? RULE_LABELS[kind.rule] : kind.rule}`;
  }

  function scanDialog(answer, purpose) {
    const verb = VERBS[purpose] ?? VERBS.send;
    if (answer.ok !== true) {
      if (answer.reason === "not-checked-here") {
        return {
          state: "not-checked-here",
          title: "Not checked here",
          message: answer.message,
          kinds: [],
          actions: [
            { id: "pass", label: `${verb.done} without checking` },
            { id: "cancel", label: "Cancel" },
          ],
          defaultAction: "cancel",
        };
      }
      return {
        state: "failed",
        title: "ArkadianGuard could not check this text",
        message: `${answer.message} The text was not checked.`,
        kinds: [],
        actions: [
          { id: "pass", label: `${verb.done} without checking` },
          { id: "cancel", label: "Cancel" },
        ],
        defaultAction: "cancel",
      };
    }
    const kinds = answer.kinds.map((kind) => ({ rule: kind.rule, label: kindLabel(kind), count: kind.count }));
    if (answer.complete !== true) {
      return {
        state: "incomplete",
        title: "This text was not fully checked",
        message:
          "The text has more findings than ArkadianGuard can check at once, so nothing can be replaced. Shorten it and try again.",
        kinds,
        actions: [
          { id: "pass", label: `${verb.done} unchanged` },
          { id: "cancel", label: "Cancel" },
        ],
        defaultAction: "cancel",
      };
    }
    if (answer.total === 0 || kinds.length === 0) {
      return { state: "clean", kinds: [], actions: [], defaultAction: "pass" };
    }
    return {
      state: "found",
      title: "Secrets or personal data found",
      message:
        purpose === "press"
          ? "ArkadianGuard found these kinds of data in text on this page, and this button may send it. Replace them with placeholders, continue with the text unchanged, or choose Keep editing to stop here."
          : purpose === "paste"
          ? `ArkadianGuard found these kinds of data before you ${verb.act}. Replace them with placeholders, ${verb.act} the text unchanged, or cancel the paste.`
          : `ArkadianGuard found these kinds of data before you ${verb.act}. Replace them with placeholders and then press send again, ${verb.act} the text unchanged, or choose Keep editing to send nothing.`,
      kinds,
      selectable: true,
      selectionAction: "replace",
      actions: [
        { id: "replace", label: purpose === "press" ? "Replace" : purpose === "paste" ? `Replace and ${verb.act}` : "Replace, then press send" },
        { id: "pass", label: `${verb.done} unchanged` },
        { id: "cancel", label: purpose === "paste" ? "Cancel paste" : "Keep editing" },
      ],
      defaultAction: "replace",
    };
  }

  function decide(dialog, actionId, unticked) {
    if (dialog.state === "clean") {
      return { do: "pass" };
    }
    if (!dialog.actions.some((action) => action.id === actionId)) {
      return { do: "stop" };
    }
    if (actionId === "cancel") {
      return { do: "stop" };
    }
    if (actionId === "pass") {
      return { do: "pass" };
    }
    if (actionId === "replace" && dialog.state === "found") {
      const skip = new Set(unticked ?? []);
      const rules = dialog.kinds.map((kind) => kind.rule).filter((rule) => !skip.has(rule));
      return rules.length === 0 ? { do: "stop" } : { do: "redact", rules };
    }
    if (actionId === "attach") {
      return { do: "pass" };
    }
    return { do: "stop" };
  }

  function fileExtension(name) {
    const base = String(name ?? "").split(/[\\/]/).pop();
    const dot = base.lastIndexOf(".");
    return dot > 0 ? base.slice(dot + 1).toLowerCase() : "";
  }

  function classifyFile(file) {
    const name = String(file?.name ?? "");
    const type = String(file?.type ?? "").toLowerCase().split(";")[0].trim();
    const size = Number(file?.size);
    const extension = fileExtension(name);
    const textByType = type.startsWith("text/") || TEXT_TYPES.has(type);
    const base = name.split(/[\\/]/).pop().toLowerCase();
    const textByName = TEXT_EXTENSIONS.has(extension) || TEXT_DOT_NAMES.has(base) || base.startsWith(".env.");
    if (!(textByType || (type === "" && textByName) || (textByName && type === "application/octet-stream"))) {
      return { name, scan: false, reason: "ArkadianGuard reads plain text only; this file was not scanned" };
    }
    if (!Number.isSafeInteger(size) || size < 0) {
      return { name, scan: false, reason: "the file size is unknown, so it was not scanned" };
    }
    if (size > MAX_FILE_BYTES) {
      return { name, scan: false, reason: "the file is larger than 1 MB, so it was not scanned" };
    }
    return { name, scan: true, reason: "" };
  }

  function readableText(text) {
    return typeof text === "string" && !text.includes("\u0000") && !text.includes("\ufffd");
  }

  function fileDialog(results) {
    const unscanned = results.filter((result) => result.outcome === "not-scanned");
    const failed = results.filter((result) => result.outcome === "failed");
    const found = results.filter((result) => result.outcome === "found");
    if (unscanned.length === 0 && failed.length === 0 && found.length === 0) {
      return { state: "clean", kinds: [], files: [], actions: [], defaultAction: "pass" };
    }
    const files = results.map((result) => ({
      name: result.name,
      note:
        result.outcome === "not-scanned"
          ? `Not scanned: ${result.reason}.`
          : result.outcome === "failed"
            ? `Not checked: ${result.reason}`
            : result.outcome === "found"
              ? `Scanned: ${result.kinds.map((kind) => `${kindLabel(kind)} (${kind.count})`).join(", ")}.`
              : "Scanned: nothing found.",
    }));
    const notChecked = unscanned.length + failed.length;
    const title =
      found.length > 0
        ? "Secrets or personal data found in a file"
        : notChecked === 1
          ? "A file was not scanned"
          : "Files were not scanned";
    const message =
      `ArkadianGuard does not change files. ${notChecked > 0 ? "Files that were not scanned may hold secrets or personal data. " : ""}Attach only if you are sure.`;
    return {
      state: found.length > 0 ? "file-found" : "not-scanned",
      title,
      message,
      kinds: [],
      files,
      actions: [
        { id: "attach", label: notChecked > 0 ? "Attach without full checking" : "Attach anyway" },
        { id: "cancel", label: "Do not attach" },
      ],
      defaultAction: "cancel",
    };
  }

  const api = Object.freeze({
    PROTOCOL_VERSION,
    MAX_FILE_BYTES,
    scanRequest,
    redactRequest,
    failure,
    checkAnswer,
    kindLabel,
    scanDialog,
    decide,
    classifyFile,
    readableText,
    fileDialog,
  });
  const KEY = Symbol.for("arkadianguard.space");

  function sharedSpace() {
    if (Object.hasOwn(root, KEY)) {
      const known = root[KEY];
      const fits =
        known !== null &&
        typeof known === "object" &&
        Object.getPrototypeOf(known) === Object.prototype &&
        known[KEY] === true &&
        Object.hasOwn(root, "ArkadianGuard") &&
        root.ArkadianGuard === known;
      return fits ? known : null;
    }
    if (Object.hasOwn(root, "ArkadianGuard")) {
      return null;
    }
    const created = { adapters: [], [KEY]: true };
    Object.defineProperty(root, KEY, { value: created });
    Object.defineProperty(root, "ArkadianGuard", { value: created });
    return created;
  }

  const space = sharedSpace();
  if (space !== null) {
    space.core = api;
  }
})(globalThis);
