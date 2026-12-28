"use strict";

const fs = require("node:fs/promises");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

function loadError(message) {
  const error = new Error(message);
  error.kind = "load";
  return error;
}

function within(root, target) {
  const relative = path.relative(root, target);
  return relative !== "" && relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

class EngineHost {
  constructor({ root, loader, wasm }) {
    this.paths = { root, loader, wasm };
    this.loading = null;
  }

  async realInside(root, target, what) {
    let real;
    try {
      real = await fs.realpath(target);
    } catch (error) {
      throw loadError(`the ${what} could not be read from ${target} (${error.code ?? error.message})`);
    }
    if (!within(root, real)) {
      throw loadError(`the ${what} at ${target} is outside the extension folder ${root}, so it was not loaded`);
    }
    return real;
  }

  async load() {
    if (typeof this.paths.root !== "string" || this.paths.root === "") {
      throw loadError("the extension folder is not known, so the engine was not loaded");
    }
    let root;
    try {
      root = await fs.realpath(this.paths.root);
    } catch (error) {
      throw loadError(`the extension folder ${this.paths.root} could not be read (${error.code ?? error.message})`);
    }
    const loader = await this.realInside(root, this.paths.loader, "engine loader");
    const wasm = await this.realInside(root, this.paths.wasm, "engine file");
    let loaderModule;
    try {
      loaderModule = await import(pathToFileURL(loader).href);
    } catch (error) {
      throw loadError(`the engine loader could not be read from ${this.paths.loader} (${error.message})`);
    }
    let bytes;
    try {
      bytes = await fs.readFile(wasm);
    } catch (error) {
      throw loadError(`the engine file could not be read from ${this.paths.wasm} (${error.code ?? error.message})`);
    }
    try {
      return await loaderModule.loadEngine(bytes);
    } catch (error) {
      throw loadError(`the engine did not start (${error.message})`);
    }
  }

  engine() {
    if (this.loading === null) {
      this.loading = this.load().catch((error) => {
        this.loading = null;
        throw error;
      });
    }
    return this.loading;
  }

  async scan(text, level) {
    return (await this.engine()).scan(text, level);
  }

  async checkText(text) {
    return (await this.engine()).checkText(text);
  }

  async redact(text, level) {
    return (await this.engine()).redact(text, level);
  }
}

module.exports = { EngineHost, within };
