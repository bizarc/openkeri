// A Signify wallet in KERIA takes over an identifier after its exit rotation.
//
// The identifier was made with this crate's command line, with this crate's witness, and commits
// to two next keys: a passkey's and a recovery code's. The wallet gives the digest of its own next
// key; the recovery code signs the exit rotation to it; the wallet's agent takes the log from the
// witness; and the wallet signs the next rotation, then an interaction.
//
// Signify-TS makes identifiers and has no call for one made elsewhere. KERIA's `POST
// /identifiers` takes an inception with its signatures and the wallet's key parameters, and does
// not ask who made it. So the wallet resolves the whole log first, and then sends the inception
// the log starts with, under its own key parameters. Everything after that is Signify-TS's own
// `rotate` and `interact`.
//
// Settings, from the environment:
//   KERIA_URL, KERIA_BOOT, WITNESS_URL, WITNESS_ID   as for flow.mjs
//   OPENKERI       this crate's command line, with OPENKERI_STORE naming a store that holds the
//                  identifier
//   ALIAS          the identifier's alias in that store
//   CODE_FILE      the file with its recovery code
//   OUT            the file the result is written to, as JSON

import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { Algos, randomPasscode, ready, SignifyClient, Tier } from 'signify-ts';

function setting(name, fallback) {
    const value = process.env[name] ?? fallback;
    if (value === undefined || value === '') {
        throw new Error(`${name} is not set`);
    }
    return value;
}

const keriaUrl = setting('KERIA_URL', 'http://127.0.0.1:3901');
const keriaBoot = setting('KERIA_BOOT', 'http://127.0.0.1:3903');
const witnessUrl = setting('WITNESS_URL', 'http://127.0.0.1:5652').replace(/\/$/, '');
const witness = setting('WITNESS_ID');
const cli = setting('OPENKERI');
const alias = setting('ALIAS');
const codeFile = setting('CODE_FILE');
const out = setting('OUT');

const LIMIT = 90_000;

function check(condition, message) {
    if (!condition) {
        throw new Error(`check failed: ${message}`);
    }
}

function openkeri(...args) {
    return JSON.parse(execFileSync(cli, [...args, '--json'], { encoding: 'utf8' }));
}

async function done(client, op) {
    const finished = await client
        .operations()
        .wait(op, { signal: AbortSignal.timeout(LIMIT), maxSleep: 1000 });
    await client.operations().delete(finished.name);
}

async function state(client, pre) {
    const [found] = await client.keyStates().get(pre);
    check(found !== undefined, `a key state of ${pre}`);
    return found;
}

// The first message of a stream, a JSON event, and the controller signatures after it: a group
// `-A` with a count of two Base64 digits, each signature 88 characters long.
function inceptionOf(stream) {
    const size = parseInt(stream.slice(16, 22), 16);
    const icp = JSON.parse(stream.slice(0, size));
    check(icp.t === 'icp' && icp.s === '0', 'the log starts with an inception');
    const rest = stream.slice(size);
    check(rest.startsWith('-AAB'), 'the inception carries one controller signature');
    return { icp, sigs: [rest.slice(4, 92)] };
}

await ready();
const client = new SignifyClient(keriaUrl, randomPasscode(), Tier.low, keriaBoot);
const booted = await client.boot();
check(booted.ok, `boot: ${booted.status}`);
await client.connect();
await done(client, await client.oobis().resolve(`${witnessUrl}/oobi/${witness}/controller`, 'witness'));

// The wallet's keys for the identifier: a first key it never uses, and the next key that the
// exit rotation commits to.
const keeper = client.manager.new(Algos.salty, client.pidx, { transferable: true });
const [, [next]] = await keeper.incept(true);
client.pidx += 1;

const exit = openkeri('recovery', 'rotate', alias, '--code-file', codeFile, '--next', next, '--wait', '20');
check(exit.outcome === 'accepted' && exit.receipts.witnessed, 'the exit rotation holds');
console.log('exit rotation', exit.pre, 'at', exit.sn, 'to the wallet key', next);
const pre = exit.pre;

// The wallet's agent takes the log, through the exit rotation, from the witness.
await done(client, await client.oobis().resolve(`${witnessUrl}/oobi/${pre}/witness/${witness}`, 'before'));
const taken = await state(client, pre);
check(parseInt(taken.s, 16) === exit.sn, `KERIA holds the exit rotation, not ${taken.s}`);
check(taken.n[0] === next, "the identifier commits to the wallet's key");

// The identifier becomes one of the wallet's.
const log = await (await fetch(`${witnessUrl}/query?typ=kel&pre=${pre}`)).text();
const { icp, sigs } = inceptionOf(log);
check(icp.i === pre, "the log is the identifier's");
const added = await client.fetch('/identifiers', 'POST', {
    name: 'mine',
    icp,
    sigs,
    [Algos.salty]: keeper.params(),
});
await done(client, await added.json());
const mine = await client.identifiers().get('mine');
check(mine.prefix === pre, 'the wallet lists the identifier');
check(parseInt(mine.state.s, 16) === exit.sn, 'at the exit rotation');

const rotated = await client.identifiers().rotate('mine');
await done(client, await rotated.op());
const after = await state(client, pre);
check(parseInt(after.s, 16) === exit.sn + 1, `the wallet's rotation is at ${exit.sn + 1}, not ${after.s}`);
check(after.k[0] !== exit.keys[0], "the recovery code's key is out of use");
console.log("the wallet's rotation holds at", after.s, 'with', after.k[0]);

const made = await client.identifiers().interact('mine', { d: 'the wallet controls the identifier' });
await done(client, await made.op());
const last = await state(client, pre);
check(parseInt(last.s, 16) === exit.sn + 2, 'the interaction holds');

writeFileSync(
    out,
    JSON.stringify({ pre, sn: parseInt(last.s, 16), key: last.k[0], next: last.n[0] }, null, 2) + '\n'
);
console.log('the wallet controls', pre);
process.exit(0);
