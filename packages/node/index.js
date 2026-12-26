import { readFileSync } from "node:fs";
import { call as run, initSync } from "./pkg/openkeri.js";

initSync({ module: readFileSync(new URL("./pkg/openkeri_bg.wasm", import.meta.url)) });

export class OpenkeriError extends Error {
  name = "OpenkeriError";
}

export function callJson(operation, args) {
  if (typeof operation !== "string" || typeof args !== "string") {
    throw new TypeError("callJson takes two strings");
  }
  return run(operation, args);
}

export function call(operation, args = {}) {
  const { ok, ...answer } = JSON.parse(callJson(operation, JSON.stringify(args)));
  if (!ok) throw new OpenkeriError(answer.error);
  return answer;
}

export class Party {
  number;
  pre;

  constructor(args = {}) {
    const opened = call("party.open", args);
    this.number = opened.party;
    this.pre = opened.pre ?? undefined;
  }

  call(operation, args = {}) {
    return call(`party.${operation}`, { ...args, party: this.number });
  }

  close() {
    this.call("close");
  }

  toJSON() {
    return this.number;
  }

  [Symbol.dispose ?? Symbol.for("Symbol.dispose")]() {
    this.close();
  }
}

export class Table {
  number;

  constructor(records) {
    this.number = call("tsp.table.open", records === undefined ? {} : { records }).table;
  }

  call(operation, args = {}) {
    return call(`tsp.table.${operation}`, { ...args, table: this.number });
  }

  close() {
    this.call("close");
  }

  toJSON() {
    return this.number;
  }

  [Symbol.dispose ?? Symbol.for("Symbol.dispose")]() {
    this.close();
  }
}
