const SITE_ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const PATTERN = /^https:\/\/((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9])(\/[^*\s]*)\*$/;
const CHECKED_DATE = /^\d{4}-\d{2}-\d{2}$/;
const SITE_KEYS = ["id", "name", "matches", "checked"];

export const CONTENT_SCRIPTS = Object.freeze(["content/core.js", "content/dom.js"]);
export const CONTENT_MAIN = "content/main.js";

export class SiteListError extends Error {
  constructor(message) {
    super(message);
    this.name = "SiteListError";
  }
}

export function parsePattern(pattern) {
  const found = typeof pattern === "string" ? PATTERN.exec(pattern) : null;
  if (!found) {
    return null;
  }
  return { host: found[1], pathPrefix: found[2] };
}

export function validateSites(list) {
  if (!Array.isArray(list)) {
    throw new SiteListError("the site list is not a list");
  }
  const ids = new Set();
  for (const site of list) {
    if (site === null || typeof site !== "object" || Array.isArray(site)) {
      throw new SiteListError("a site entry is not an object");
    }
    const keys = Object.keys(site);
    if (keys.length !== SITE_KEYS.length || !keys.every((key) => SITE_KEYS.includes(key))) {
      throw new SiteListError(`a site entry must have exactly ${SITE_KEYS.join(", ")}`);
    }
    if (typeof site.id !== "string" || !SITE_ID.test(site.id) || ids.has(site.id)) {
      throw new SiteListError("a site id is missing, repeated or not lower-case words with dashes");
    }
    ids.add(site.id);
    if (typeof site.name !== "string" || site.name.trim() === "" || site.name.length > 60) {
      throw new SiteListError(`site ${site.id} has no usable name`);
    }
    if (typeof site.checked !== "string" || !CHECKED_DATE.test(site.checked)) {
      throw new SiteListError(`site ${site.id} has no date of its live check`);
    }
    if (!Array.isArray(site.matches) || site.matches.length === 0) {
      throw new SiteListError(`site ${site.id} has no address pattern`);
    }
    for (const pattern of site.matches) {
      if (parsePattern(pattern) === null) {
        throw new SiteListError(`site ${site.id} has a pattern that is not one https site: ${pattern}`);
      }
    }
  }
  return list;
}

export function matchesUrl(url, pattern) {
  const parsed = parsePattern(pattern);
  if (parsed === null) {
    return false;
  }
  let address;
  try {
    address = new URL(url);
  } catch {
    return false;
  }
  if (address.protocol !== "https:" || address.port !== "" || address.username !== "" || address.password !== "") {
    return false;
  }
  return address.hostname === parsed.host && address.pathname.startsWith(parsed.pathPrefix);
}

export function findSite(url, sites) {
  return sites.find((site) => site.matches.some((pattern) => matchesUrl(url, pattern))) ?? null;
}

export function siteStatus(url, sites) {
  if (typeof url !== "string" || url === "") {
    return { state: "unknown" };
  }
  const site = findSite(url, sites);
  if (site === null) {
    return { state: "not-checked-here" };
  }
  return { state: "checked", id: site.id, name: site.name };
}

export function manifestFor(base, sites) {
  validateSites(sites);
  const manifest = structuredClone(base);
  delete manifest.content_scripts;
  delete manifest.host_permissions;
  if (sites.length > 0) {
    manifest.content_scripts = sites.map((site) => ({
      matches: [...site.matches],
      js: [...CONTENT_SCRIPTS, `sites/${site.id}.js`, CONTENT_MAIN],
      run_at: "document_start",
      all_frames: false,
      world: "ISOLATED",
    }));
  }
  return manifest;
}
