// What the worker of openkeri.test.js runs: it asks for a party of the thread that started it.
import { call } from "@bizarc/openkeri";
import { parentPort, workerData } from "node:worker_threads";

try {
  parentPort.postMessage(JSON.stringify(call("party.log", workerData)));
} catch (e) {
  parentPort.postMessage(e.message);
}
