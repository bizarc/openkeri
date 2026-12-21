// KERIA and Signify-TS against this crate's witness: the flow of a vLEI issuer.
//
// Two agents in one KERIA, an issuer and a holder, each with this crate's witness as its only
// witness (toad 1). The issuer incepts, rotates and interacts; creates a registry; issues a
// credential; grants it to the holder over IPEX; sees the holder's admit; and revokes it.
// Each step waits for its operation, with a time limit, and the script stops at the first
// error with a non-zero exit.
//
// The script also serves the schema at `/oobi/{said}`, as the vLEI server does, and writes
// what the job then checks from this crate's side into OUT:
//
// - summary.json: the identifiers, the registry, the credential and the issuer's last
//   sequence number;
// - keria-issued.cesr, keria-revoked.cesr: the credential as KERIA exports it
//   (`GET /credentials/{said}` as CESR), after the issuance and after the revocation;
// - witness-issued.cesr, witness-revoked.cesr: the issuer's log and the registry's events as
//   this crate's witness serves them, followed by the credential and its attachment.
//
// Settings, from the environment:
//   KERIA_URL      KERIA's admin interface (http://127.0.0.1:3901)
//   KERIA_BOOT     KERIA's boot interface (http://127.0.0.1:3903)
//   WITNESS_URL    this crate's witness (http://127.0.0.1:5652)
//   WITNESS_ID     the witness's identifier
//   SCHEMA_FILE    the schema, whose `$id` is its SAID
//   SCHEMA_PORT    the port the schema is served on (7723)
//   OUT            the directory the files above are written to

import { createServer } from 'node:http';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomPasscode, ready, Serder, SignifyClient, Tier } from 'signify-ts';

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
const schemaFile = setting('SCHEMA_FILE');
const schemaPort = Number(setting('SCHEMA_PORT', '7723'));
const out = setting('OUT');

// The time one operation or one poll may take.
const LIMIT = 90_000;
const LEI = '5493001KJTIIGC8Y1R17';

mkdirSync(out, { recursive: true });

function log(...words) {
    console.log(new Date().toISOString(), ...words);
}

async function step(name, body) {
    log(`step: ${name}`);
    try {
        return await body();
    } catch (error) {
        throw new Error(`step "${name}" failed: ${error?.stack ?? error}`);
    }
}

function check(condition, message) {
    if (!condition) {
        throw new Error(`check failed: ${message}`);
    }
}

// Waits for a long-running operation of KERIA's, and removes it once done. `wait` throws
// where the operation ends in an error.
async function done(client, op) {
    const finished = await client
        .operations()
        .wait(op, { signal: AbortSignal.timeout(LIMIT), maxSleep: 1000 });
    await client.operations().delete(finished.name);
    return finished;
}

// Tries `body` until it returns a value that is not undefined, or the time limit passes.
async function until(what, body) {
    const end = Date.now() + LIMIT;
    let last;
    while (Date.now() < end) {
        try {
            const value = await body();
            if (value !== undefined) {
                return value;
            }
        } catch (error) {
            last = error;
        }
        await new Promise((resolve) => setTimeout(resolve, 1000));
    }
    throw new Error(`timed out waiting for ${what}${last ? `: ${last}` : ''}`);
}

function timestamp() {
    return new Date().toISOString().replace('Z', '000+00:00');
}

async function client() {
    const bran = randomPasscode();
    const made = new SignifyClient(keriaUrl, bran, Tier.low, keriaBoot);
    const booted = await made.boot();
    if (!booted.ok) {
        throw new Error(`boot: ${booted.status} ${await booted.text()}`);
    }
    await made.connect();
    log('agent', made.agent?.pre, 'controller', made.controller.pre);
    return made;
}

async function resolve(client, oobi, alias) {
    log('resolving', oobi);
    await done(client, await client.oobis().resolve(oobi, alias));
}

async function incept(client, name) {
    const made = await client.identifiers().create(name, { toad: 1, wits: [witness] });
    await done(client, await made.op());
    const added = await client.identifiers().addEndRole(name, 'agent', client.agent.pre);
    await done(client, await added.op());
    const hab = await client.identifiers().get(name);
    log(name, hab.prefix);
    return hab;
}

async function state(client, pre) {
    const [found] = await client.keyStates().get(pre);
    check(found !== undefined, `a key state of ${pre}`);
    return found;
}

async function note(client, route, said) {
    return until(`a notification ${route} of ${said}`, async () => {
        const { notes } = await client.notifications().list();
        return notes.find((n) => n.a.r === route && n.a.d === said);
    });
}

async function fetched(url) {
    const response = await fetch(url);
    if (!response.ok) {
        throw new Error(`GET ${url}: ${response.status} ${await response.text()}`);
    }
    return response.text();
}

// The issuer's log and the registry's events as the witness serves them, and the credential
// with its attachment: what a verifier that knows the witness and was handed the credential
// holds. `ilk` is the registry event to wait for.
async function fromWitness(issuer, registry, credential, ilk) {
    const tel = await until(`the witness to hold the credential's "${ilk}"`, async () => {
        const text = await fetched(
            `${witnessUrl}/query?typ=tel&reg=${registry}&vcid=${credential.sad.d}`
        );
        return text.includes(`"t":"${ilk}"`) ? text : undefined;
    });
    const kel = await fetched(`${witnessUrl}/query?typ=kel&pre=${issuer}`);
    return kel + tel + JSON.stringify(credential.sad) + credential.atc;
}

// The schema, served at `/oobi/{said}` with the content type keripy takes a schema by.
const schema = readFileSync(schemaFile);
const schemaSaid = JSON.parse(schema.toString('utf8'))['$id'];
const server = createServer((request, response) => {
    if (request.url === `/oobi/${schemaSaid}`) {
        response.writeHead(200, { 'Content-Type': 'application/schema+json' });
        response.end(schema);
    } else {
        response.writeHead(404);
        response.end();
    }
});
await new Promise((resolve) => server.listen(schemaPort, '127.0.0.1', resolve));
const schemaOobi = `http://127.0.0.1:${schemaPort}/oobi/${schemaSaid}`;

try {
    await ready();

    const [issuerClient, holderClient] = await step('boot and connect two agents', () =>
        Promise.all([client(), client()])
    );

    await step("resolve the witness's introduction", () =>
        Promise.all(
            [issuerClient, holderClient].map((c) =>
                resolve(c, `${witnessUrl}/oobi/${witness}/controller`, 'witness')
            )
        )
    );

    const [issuer, holder] = await step('incept the issuer and the holder with the witness', () =>
        Promise.all([incept(issuerClient, 'issuer'), incept(holderClient, 'holder')])
    );
    check(issuer.state.b.includes(witness), "the witness is the issuer's");
    check(holder.state.b.includes(witness), "the witness is the holder's");

    await step('rotate the issuer', async () => {
        const before = await state(issuerClient, issuer.prefix);
        const rotated = await issuerClient.identifiers().rotate('issuer');
        await done(issuerClient, await rotated.op());
        const after = await state(issuerClient, issuer.prefix);
        check(after.s === '1', `the issuer is at 1 after its rotation, not ${after.s}`);
        check(after.k[0] !== before.k[0], 'the rotation changes the key');
    });

    await step('an interaction of the issuer', async () => {
        const made = await issuerClient
            .identifiers()
            .interact('issuer', { d: 'EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B' });
        await done(issuerClient, await made.op());
        const after = await state(issuerClient, issuer.prefix);
        check(after.s === '2', `the issuer is at 2 after its interaction, not ${after.s}`);
    });

    // The holder takes the issuer's log from the witness alone, through the rotation.
    await step("the holder resolves the issuer's witness introduction", async () => {
        await resolve(
            holderClient,
            `${witnessUrl}/oobi/${issuer.prefix}/witness/${witness}`,
            'issuer-witness'
        );
        await until('the holder to hold the issuer at sequence number 2', async () => {
            const seen = await state(holderClient, issuer.prefix);
            return seen.s === '2' ? seen : undefined;
        });
    });

    // IPEX goes between agents: an admit sent by way of the witness waits in its mailbox,
    // which KERIA does not read. So each party resolves the other's agent introduction.
    await step("each party resolves the other's agent introduction", async () => {
        const issuerOobi = (await issuerClient.oobis().get('issuer', 'agent')).oobis[0];
        const holderOobi = (await holderClient.oobis().get('holder', 'agent')).oobis[0];
        check(issuerOobi && holderOobi, 'both agent introductions');
        await Promise.all([
            resolve(holderClient, issuerOobi, 'issuer'),
            resolve(issuerClient, holderOobi, 'holder'),
        ]);
    });

    await step('resolve the schema', async () => {
        await Promise.all([
            resolve(issuerClient, schemaOobi, 'schema'),
            resolve(holderClient, schemaOobi, 'schema'),
        ]);
        const held = await issuerClient.schemas().get(schemaSaid);
        check(held.$id === schemaSaid, 'the issuer holds the schema');
    });

    const registry = await step('create a registry', async () => {
        const made = await issuerClient
            .registries()
            .create({ name: 'issuer', registryName: 'ci' });
        await done(issuerClient, await made.op());
        const all = await issuerClient.registries().list('issuer');
        check(all.length === 1, `one registry, not ${all.length}`);
        return all[0].regk;
    });

    const said = await step('issue a credential', async () => {
        const made = await issuerClient.credentials().issue('issuer', {
            ri: registry,
            s: schemaSaid,
            a: { i: holder.prefix, LEI },
        });
        await done(issuerClient, made.op);
        const said = made.acdc.sad.d;
        const held = await issuerClient.credentials().get(said);
        check(held.status.s === '0', `the credential is issued, not at ${held.status.s}`);
        const exported = await issuerClient.credentials().get(said, true);
        writeFileSync(join(out, 'keria-issued.cesr'), exported);
        writeFileSync(
            join(out, 'witness-issued.cesr'),
            await fromWitness(issuer.prefix, registry, held, 'iss')
        );
        return said;
    });

    const grantSaid = await step('grant the credential to the holder', async () => {
        const held = await issuerClient.credentials().get(said);
        const [grant, sigs, end] = await issuerClient.ipex().grant({
            senderName: 'issuer',
            recipient: holder.prefix,
            acdc: new Serder(held.sad),
            anc: new Serder(held.anc),
            iss: new Serder(held.iss),
            ancAttachment: held.ancatc.join(''),
            datetime: timestamp(),
        });
        const op = await issuerClient
            .ipex()
            .submitGrant('issuer', grant, sigs, end, [holder.prefix]);
        await done(issuerClient, op);
        return grant.said;
    });

    const admitSaid = await step('the holder admits', async () => {
        const granted = await note(holderClient, '/exn/ipex/grant', grantSaid);
        const [admit, sigs, end] = await holderClient.ipex().admit({
            senderName: 'holder',
            recipient: issuer.prefix,
            message: '',
            grantSaid,
            datetime: timestamp(),
        });
        const op = await holderClient
            .ipex()
            .submitAdmit('holder', admit, sigs, end, [issuer.prefix]);
        await done(holderClient, op);
        await holderClient.notifications().mark(granted.i);
        return admit.said;
    });

    await step("the issuer sees the holder's admit", async () => {
        const admitted = await note(issuerClient, '/exn/ipex/admit', admitSaid);
        await issuerClient.notifications().mark(admitted.i);
    });

    await step('the holder holds the credential', async () => {
        const held = await until('the holder to hold the credential', async () =>
            holderClient.credentials().get(said)
        );
        check(held.sad.i === issuer.prefix, 'the issuer issued it');
        check(held.status.s === '0', `the holder sees it issued, not at ${held.status.s}`);
    });

    await step('revoke the credential', async () => {
        const made = await issuerClient.credentials().revoke('issuer', said);
        await done(issuerClient, made.op);
        const held = await issuerClient.credentials().get(said);
        check(held.status.s === '1', `the credential is revoked, not at ${held.status.s}`);
        const exported = await issuerClient.credentials().get(said, true);
        writeFileSync(join(out, 'keria-revoked.cesr'), exported);
        writeFileSync(
            join(out, 'witness-revoked.cesr'),
            await fromWitness(issuer.prefix, registry, held, 'rev')
        );
    });

    const last = await state(issuerClient, issuer.prefix);
    const summary = {
        witness,
        issuer: issuer.prefix,
        holder: holder.prefix,
        registry,
        credential: said,
        schema: schemaSaid,
        issuerSn: parseInt(last.s, 16),
    };
    writeFileSync(join(out, 'summary.json'), JSON.stringify(summary, null, 2) + '\n');
    log('summary', JSON.stringify(summary));
    log('the flow passed');
} finally {
    server.close();
}
