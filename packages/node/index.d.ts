/** What JSON can hold. */
export type Json = string | number | boolean | null | Json[] | { [name: string]: Json };

/** The arguments of an operation, by name. A Party stands for its number. */
export type Arguments = { [name: string]: unknown };

/** An operation was refused. The message says why. */
export class OpenkeriError extends Error {
  name: "OpenkeriError";
}

/**
 * Runs one operation and gives what it answers, without `ok`. The operations and their arguments
 * are listed at https://docs.rs/openkeri/latest/openkeri/api/.
 *
 * The order of the fields is kept, since a digest is taken over it, but for names that are whole
 * numbers: JavaScript puts those first. Use `callJson` for data that has them.
 *
 * @throws {OpenkeriError} where the operation is refused
 */
export function call(operation: string, args?: Arguments): { [name: string]: any };

/** Runs one operation on JSON text and gives its answer as it came, refusals too. */
export function callJson(operation: string, args: string): string;

/** A party that keeps state: a controller, a witness, a watcher or a registrar. */
export class Party {
  /** Opens a party, as `party.open` does. */
  constructor(args?: Arguments);
  /** The number the library knows this party by. */
  readonly number: number;
  /** The party's identifier, where it has one. */
  readonly pre: string | undefined;
  /** Runs `party.<operation>` on this party. */
  call(operation: string, args?: Arguments): { [name: string]: any };
  /** Forgets the party and what it holds. */
  close(): void;
  toJSON(): number;
}

/**
 * A table of relationships of the Trust Spanning Protocol, from `tsp.table.open` to
 * `tsp.table.close`. It belongs to the thread that opened it, as a party does.
 */
export class Table {
  /** Opens a table: an empty one, or one that goes on from the `records` that `export` gave. */
  constructor(records?: { [name: string]: Json });
  /** The number the library knows this table by. */
  readonly number: number;
  /** Runs `tsp.table.<operation>` on this table. */
  call(operation: string, args?: Arguments): { [name: string]: any };
  /** Forgets the table and what it holds. */
  close(): void;
  toJSON(): number;
}
