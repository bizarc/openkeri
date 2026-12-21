// Test plan item 6.1, the same keys everywhere: the checks that Node and each browser run over
// tests/data/same-keys/vectors.json. The module uses only what both have: WebCrypto
// (`crypto.subtle`), TextEncoder, and the crate's WebAssembly `call`.
//
// Each vector is checked through the WebAssembly, and where WebCrypto can make the key, in
// WebCrypto alone too: HKDF-SHA-256 for the seed, then Ed25519 from the seed by a PKCS#8
// import, the public key read from the exported JWK's `x`. Argon2id is not in WebCrypto, so a
// salt's seed comes from the WebAssembly only; WebCrypto then checks its Ed25519 step. The
// Blake3 digests of the next keys, and the inception event, come from the WebAssembly only.
// Where an engine has no Ed25519 in WebCrypto, the HKDF seeds are still checked in WebCrypto,
// the Ed25519 step goes through the WebAssembly, and the result says so.

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// URL-safe Base64 with no padding, as the crate reads it: unused bits are zero.
function b64decode(text) {
  if (text.length % 4 === 1) throw new Error("Base64 text of this length encodes no whole bytes");
  const out = [];
  for (let at = 0; at < text.length; at += 4) {
    const chunk = text.slice(at, at + 4);
    let n = 0;
    for (let i = 0; i < chunk.length; i++) {
      const v = ALPHABET.indexOf(chunk[i]);
      if (v < 0) throw new Error(`'${chunk[i]}' is not a Base64 URL-safe character`);
      n |= v << (18 - 6 * i);
    }
    const whole = chunk.length - 1;
    for (let i = 0; i < whole; i++) out.push((n >>> (16 - 8 * i)) & 255);
    if (whole < 3 && (n & ((1 << (8 * (3 - whole))) - 1)) !== 0) {
      throw new Error("Base64 text has non-zero unused bits");
    }
  }
  return new Uint8Array(out);
}

function b64encode(bytes) {
  let out = "";
  for (let at = 0; at < bytes.length; at += 3) {
    const chunk = bytes.subarray(at, at + 3);
    const n = (chunk[0] << 16) | ((chunk[1] ?? 0) << 8) | (chunk[2] ?? 0);
    for (let i = 0; i <= chunk.length; i++) out += ALPHABET[(n >>> (18 - 6 * i)) & 63];
  }
  return out;
}

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (text) => new Uint8Array(text.match(/../g).map((h) => parseInt(h, 16)));

/// A 32-byte primitive with a one-character code: the code over the first character of the
/// Base64 of a zero byte and the 32 bytes.
const primitive = (code, raw) => code + b64encode(new Uint8Array([0, ...raw])).slice(1);

/// The crate leaves out every character that is white space in Unicode (Rust's
/// `char::is_whitespace`, the White_Space property). JavaScript's `\s` is another set: it
/// takes U+FEFF and leaves out U+0085.
const unspaced = (text) => text.replace(/\p{White_Space}/gu, "");

// PKCS#8 for an Ed25519 private key (RFC 8410): this prefix, then the 32-byte seed.
const PKCS8 = unhex("302e020100300506032b657004220420");

async function hkdf(subtle, secret, info) {
  const key = await subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: new TextEncoder().encode(info) },
    key,
    256,
  );
  return new Uint8Array(bits);
}

async function ed25519Public(subtle, seed) {
  const key = await subtle.importKey("pkcs8", new Uint8Array([...PKCS8, ...seed]), { name: "Ed25519" }, true, ["sign"]);
  const jwk = await subtle.exportKey("jwk", key);
  return b64decode(jwk.x);
}

/// Whether this engine's WebCrypto makes Ed25519 keys, tried on RFC 8032's first test key.
async function hasEd25519(subtle) {
  try {
    const seed = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const pub = await ed25519Public(subtle, seed);
    return hex(pub) === "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
  } catch {
    return false;
  }
}

/// Checks every vector. `call(operation, argumentsText)` is the WebAssembly export.
export async function check(vectors, { call, subtle }) {
  const failures = [];
  const counts = {};
  const tally = (kind, via) => {
    counts[kind] ??= {};
    counts[kind][via] = (counts[kind][via] ?? 0) + 1;
  };
  const same = (kind, name, via, what, got, want) => {
    if (got !== want) failures.push({ kind, name, via, what, got, want });
  };
  const ask = (operation, text) => {
    const answer = JSON.parse(call(operation, text));
    if (!answer.ok) throw new Error(`${operation}: ${answer.error}`);
    return answer;
  };
  // A place as the interface takes it: a JSON number, written from the decimal text, since
  // numbers past 2^53 have no exact JavaScript number.
  const place = (text) => {
    if (!/^(0|[1-9][0-9]*)$/.test(text)) throw new Error(`'${text}' is not a place`);
    return text;
  };
  const ed25519 = await hasEd25519(subtle);
  // The Ed25519 public key of a seed: WebCrypto where the engine has it, else the WebAssembly.
  const publicOf = async (seed) =>
    ed25519
      ? hex(await ed25519Public(subtle, seed))
      : hex(b64decode("A" + ask("key", JSON.stringify({ seed: primitive("A", seed) })).key.slice(1)).slice(1));
  const cryptoVia = ed25519 ? "webcrypto" : "webcrypto-hkdf+wasm-ed25519";

  const run = async (kind, name, via, body) => {
    try {
      await body();
    } catch (e) {
      failures.push({ kind, name, via, what: "error", got: String(e?.message ?? e), want: "" });
    }
    tally(kind, via);
  };

  for (const v of vectors.salt) {
    await run("salt", v.name, "wasm", async () => {
      const args = `{"salt":${JSON.stringify(v.salt)},"stem":${JSON.stringify(v.stem)},"tier":${JSON.stringify(v.tier)},"ridx":${place(v.ridx)},"kidx":${place(v.kidx)},"transferable":${v.transferable}}`;
      const made = ask("keep.key", args);
      same("salt", v.name, "wasm", "path", made.path, v.path);
      same("salt", v.name, "wasm", "seed", made.seed, v.seed);
      same("salt", v.name, "wasm", "key", made.key, v.key);
      const key = ask("key", JSON.stringify({ seed: made.seed, transferable: v.transferable }));
      same("salt", v.name, "wasm", "key from seed", key.key, v.key);
      same("salt", v.name, "wasm", "digest", key.digest, v.digest);
    });
    // Argon2id is not in WebCrypto: the Ed25519 step from the seed only.
    await run("salt", v.name, cryptoVia, async () => {
      const pub = await publicOf(unhex(v.seed_hex));
      same("salt", v.name, cryptoVia, "public key", pub, v.public_hex);
      same("salt", v.name, cryptoVia, "key", primitive(v.transferable ? "D" : "B", unhex(pub)), v.key);
      same("salt", v.name, cryptoVia, "seed", primitive("A", unhex(v.seed_hex)), v.seed);
    });
  }

  for (const v of vectors.passcode) {
    await run("passcode", v.name, "wasm", async () => {
      const made = ask("keep.passcode", JSON.stringify({ passcode: v.passcode, tier: v.tier }));
      same("passcode", v.name, "wasm", "seed", made.seed, v.seed);
      same("passcode", v.name, "wasm", "key", made.key, v.key);
    });
    await run("passcode", v.name, cryptoVia, async () => {
      const pub = await publicOf(unhex(v.seed_hex));
      same("passcode", v.name, cryptoVia, "public key", pub, v.public_hex);
      same("passcode", v.name, cryptoVia, "key", primitive("B", unhex(pub)), v.key);
    });
  }

  for (const v of vectors.passkey) {
    await run("passkey", v.name, "wasm", async () => {
      const args = `{"secret":${JSON.stringify(v.secret)},"stem":${JSON.stringify(v.stem)},"ridx":${place(v.ridx)},"kidx":${place(v.kidx)}}`;
      const made = ask("keep.derive", args);
      same("passkey", v.name, "wasm", "path", made.path, v.path);
      same("passkey", v.name, "wasm", "seed", made.seed, v.seed);
      same("passkey", v.name, "wasm", "key", made.key, v.key);
      same("passkey", v.name, "wasm", "digest", made.digest, v.digest);
    });
    await run("passkey", v.name, cryptoVia, async () => {
      const secret = b64decode(unspaced(v.secret));
      same("passkey", v.name, cryptoVia, "secret", hex(secret), v.secret_hex);
      const path = `${v.stem}/${v.ridx}/${v.kidx}`;
      same("passkey", v.name, cryptoVia, "path", path, v.path);
      const seed = await hkdf(subtle, secret, path);
      same("passkey", v.name, cryptoVia, "seed", hex(seed), v.seed_hex);
      const pub = await publicOf(seed);
      same("passkey", v.name, cryptoVia, "public key", pub, v.public_hex);
      same("passkey", v.name, cryptoVia, "key", primitive("D", unhex(pub)), v.key);
    });
  }

  for (const v of vectors.recovery) {
    await run("recovery", v.name, "wasm", async () => {
      const made = ask("recovery.key", JSON.stringify({ secret: v.code }));
      same("recovery", v.name, "wasm", "key", made.key, v.key);
      same("recovery", v.name, "wasm", "digest", made.digest, v.digest);
      same("recovery", v.name, "wasm", "no seed", made.seed, undefined);
    });
    await run("recovery", v.name, cryptoVia, async () => {
      const secret = b64decode(unspaced(v.code));
      same("recovery", v.name, cryptoVia, "secret", hex(secret), v.secret_hex);
      const seed = await hkdf(subtle, secret, "keri-recovery-v1/0/0");
      same("recovery", v.name, cryptoVia, "seed", hex(seed), v.seed_hex);
      const pub = await publicOf(seed);
      same("recovery", v.name, cryptoVia, "public key", pub, v.public_hex);
      same("recovery", v.name, cryptoVia, "key", primitive("D", unhex(pub)), v.key);
    });
  }

  for (const v of vectors.inception) {
    await run("inception", v.name, "wasm", async () => {
      const key = ask("keep.derive", JSON.stringify({ secret: v.secret }));
      const next = ask("keep.derive", JSON.stringify({ secret: v.secret, ridx: 1 }));
      const recovery = ask("recovery.key", JSON.stringify({ secret: v.code }));
      same("inception", v.name, "wasm", "keys", JSON.stringify([key.key]), JSON.stringify(v.keys));
      same("inception", v.name, "wasm", "next", JSON.stringify([next.digest, recovery.digest]), JSON.stringify(v.next));
      const made = ask("incept", JSON.stringify({ keys: [key.key], next: [next.digest, recovery.digest], next_threshold: v.next_threshold }));
      same("inception", v.name, "wasm", "pre", made.pre, v.pre);
      same("inception", v.name, "wasm", "said", made.said, v.said);
      same("inception", v.name, "wasm", "event", made.event, v.event);
    });
    // The signing key alone: the next-key digests are Blake3, which WebCrypto does not have.
    await run("inception", v.name, cryptoVia, async () => {
      const seed = await hkdf(subtle, b64decode(unspaced(v.secret)), "keri-passkey-v1/0/0");
      const pub = await publicOf(seed);
      same("inception", v.name, cryptoVia, "keys", JSON.stringify([primitive("D", unhex(pub))]), JSON.stringify(v.keys));
    });
  }

  const checks = Object.values(counts).reduce((n, c) => n + Object.values(c).reduce((a, b) => a + b, 0), 0);
  return { ed25519: ed25519 ? "webcrypto" : "wasm", checks, counts, failures };
}
