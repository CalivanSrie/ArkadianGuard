const COMPOUND = /^([a-z][a-z0-9-]*|\*)?((?:#[\w-]+|\.[\w-]+|\[[\w-]+(?:="[^"]*")?\])*)$/i;
const PART = /#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]/g;

function splitList(list) {
  const out = [];
  let depth = 0;
  let quoted = false;
  let current = "";
  for (const char of list) {
    if (char === '"') {
      quoted = !quoted;
    } else if (!quoted && char === "[") {
      depth += 1;
    } else if (!quoted && char === "]") {
      depth -= 1;
    }
    if (char === "," && depth === 0 && !quoted) {
      out.push(current.trim());
      current = "";
    } else {
      current += char;
    }
  }
  out.push(current.trim());
  return out;
}

function splitSpaces(selector) {
  const out = [];
  let depth = 0;
  let quoted = false;
  let current = "";
  for (const char of selector) {
    if (char === '"') {
      quoted = !quoted;
    } else if (!quoted && char === "[") {
      depth += 1;
    } else if (!quoted && char === "]") {
      depth -= 1;
    }
    if (/\s/.test(char) && depth === 0 && !quoted) {
      if (current !== "") {
        out.push(current);
      }
      current = "";
    } else {
      current += char;
    }
  }
  if (current !== "") {
    out.push(current);
  }
  return out;
}

function parseCompound(text) {
  const found = COMPOUND.exec(text);
  if (!found || text === "") {
    throw new SyntaxError(`minidom cannot read the selector part ${text}`);
  }
  const compound = { tag: found[1] && found[1] !== "*" ? found[1].toLowerCase() : null, id: null, classes: [], attrs: [] };
  for (const part of found[2].matchAll(PART)) {
    if (part[1] !== undefined) {
      compound.id = part[1];
    } else if (part[2] !== undefined) {
      compound.classes.push(part[2]);
    } else {
      compound.attrs.push({ name: part[3], value: part[4] ?? null });
    }
  }
  return compound;
}

const cache = new Map();

export function parseSelector(list) {
  if (!cache.has(list)) {
    cache.set(list, splitList(list).map((selector) => splitSpaces(selector).map(parseCompound)));
  }
  return cache.get(list);
}

function fits(element, compound) {
  if (compound.tag !== null && element.localName !== compound.tag) {
    return false;
  }
  if (compound.id !== null && element.getAttribute("id") !== compound.id) {
    return false;
  }
  const classes = (element.getAttribute("class") ?? "").split(/\s+/);
  if (!compound.classes.every((name) => classes.includes(name))) {
    return false;
  }
  return compound.attrs.every(({ name, value }) => element.hasAttribute(name) && (value === null || element.getAttribute(name) === value));
}

function fitsChain(element, chain) {
  if (!fits(element, chain[chain.length - 1])) {
    return false;
  }
  let index = chain.length - 2;
  let node = element.parentNode;
  while (index >= 0 && node instanceof Element) {
    if (fits(node, chain[index])) {
      index -= 1;
    }
    node = node.parentNode;
  }
  return index < 0;
}

export class TextNode {
  constructor(data) {
    this.nodeType = 3;
    this.data = data;
    this.parentNode = null;
  }

  get text() {
    return this.data;
  }
}

export class Element {
  constructor(tag, attributes = {}, children = []) {
    this.localName = tag.toLowerCase();
    this.tagName = tag.toUpperCase();
    this.attributes = new Map(Object.entries(attributes).map(([name, value]) => [name, String(value)]));
    this.parentNode = null;
    this.childNodes = [];
    this.events = [];
    this.clicks = 0;
    this.listeners = [];
    for (const child of children) {
      this.append(child);
    }
  }

  append(child) {
    const node = typeof child === "string" ? new TextNode(child) : child;
    node.parentNode = this;
    this.childNodes.push(node);
    return node;
  }

  get children() {
    return this.childNodes.filter((node) => node instanceof Element);
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  hasAttribute(name) {
    return this.attributes.has(name);
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  get disabled() {
    return ["button", "input", "textarea", "select"].includes(this.localName) ? this.hasAttribute("disabled") : undefined;
  }

  get isContentEditable() {
    let node = this;
    while (node instanceof Element) {
      const value = node.getAttribute("contenteditable");
      if (value !== null) {
        return value === "true";
      }
      node = node.parentNode;
    }
    return false;
  }

  get ownerDocument() {
    let node = this;
    while (node.parentNode instanceof Element) {
      node = node.parentNode;
    }
    return node.document ?? null;
  }

  get isConnected() {
    return this.ownerDocument !== null;
  }

  get innerText() {
    return this.childNodes.map((node) => (node instanceof Element ? node.innerText : node.text)).join("");
  }

  get textContent() {
    return this.childNodes.map((node) => (node instanceof Element ? node.textContent : node.text)).join("");
  }

  set innerText(value) {
    this.childNodes = [];
    this.append(String(value));
  }

  matches(list) {
    return parseSelector(list).some((chain) => fitsChain(this, chain));
  }

  closest(list) {
    let node = this;
    while (node instanceof Element) {
      if (node.matches(list)) {
        return node;
      }
      node = node.parentNode;
    }
    return null;
  }

  descendants() {
    return this.children.flatMap((child) => [child, ...child.descendants()]);
  }

  querySelectorAll(list) {
    return this.descendants().filter((element) => element.matches(list));
  }

  querySelector(list) {
    return this.querySelectorAll(list)[0] ?? null;
  }

  contains(node) {
    let current = node;
    while (current) {
      if (current === this) {
        return true;
      }
      current = current.parentNode;
    }
    return false;
  }

  remove() {
    if (this.parentNode instanceof Element) {
      this.parentNode.childNodes = this.parentNode.childNodes.filter((node) => node !== this);
    }
    this.parentNode = null;
  }

  focus() {
    const doc = this.ownerDocument;
    if (doc) {
      doc.activeElement = this;
    }
  }

  addEventListener(type, listener) {
    this.listeners.push({ type, listener });
  }

  dispatchEvent(event) {
    this.events.push(event);
    for (const entry of this.listeners.filter((item) => item.type === event.type)) {
      entry.listener(event);
    }
    return true;
  }

  click() {
    this.clicks += 1;
    this.dispatchEvent({ type: "click", target: this });
  }
}

export class TextArea extends Element {
  constructor(attributes = {}, initial = "") {
    super("textarea", attributes);
    this.stored = initial;
  }

  get value() {
    return this.stored;
  }

  set value(next) {
    this.stored = String(next);
  }
}

export function h(tag, attributes, ...children) {
  return tag === "textarea" ? new TextArea(attributes ?? {}, children.join("")) : new Element(tag, attributes ?? {}, children);
}

export function makeDocument(body, { decorate = (text) => text } = {}) {
  const root = new Element("html", {}, [body]);
  const doc = {
    activeElement: null,
    documentElement: root,
    querySelectorAll: (list) => [root, ...root.descendants()].filter((element) => element.matches(list)),
    querySelector: (list) => doc.querySelectorAll(list)[0] ?? null,
    execCommand(command, ui, value) {
      const target = doc.activeElement;
      if (!target?.isContentEditable) {
        return false;
      }
      if (command === "selectAll") {
        doc.selectedAll = true;
        return true;
      }
      if (command === "insertText") {
        target.innerText = decorate(doc.selectedAll ? value : target.innerText + value);
        doc.selectedAll = false;
        return true;
      }
      return false;
    },
    addEventListener() {},
  };
  root.document = doc;
  return doc;
}
