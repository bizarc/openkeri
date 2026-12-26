// Compiled and not run: the declarations fit how the package is used.
import { call, callJson, OpenkeriError, Party, Table } from "@bizarc/openkeri";

const salt: string = call("salt.new").salt;
const text: string = callJson("salt.new", "{}");
const watcher = new Party({ kind: "watcher", seed: salt });
const pre: string | undefined = watcher.pre;
watcher.call("poll", { parties: [watcher], pre, quorum: 1 });
watcher.close();
const table = new Table();
const again = new Table(table.call("export").records);
const open: number = again.number;
table.close();
void open;
const refused: Error = new OpenkeriError(text);
void refused;
// @ts-expect-error: the arguments are a map
call("salt.new", "{}");
