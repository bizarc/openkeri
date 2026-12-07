#!/usr/bin/env node
// A small gate on the site's prose: the chapters, the concept pages and the
// words of the browser samples. It holds them to rules a machine can check:
// no contractions, US spellings, no sales words, and a few words this site
// does not use. Code spans and code blocks are not read.
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const site = resolve(import.meta.dirname, "..");
const RULES = [
  [/\b(?:can|don|doesn|didn|won|isn|aren|wasn|weren|couldn|shouldn|wouldn|hasn|haven)'t\b/i, "a contraction"],
  [/\b(?:it|that|there|here|what|let)'s\b|\b\w+'(?:re|ve|ll)\b|\b(?:I|you|we|they)'d\b/i, "a contraction"],
  [/\b(?:behaviour|colour|licence|serialis|organis|recognis|favour|centre)\w*/i, "a spelling that is not US English"],
  [/\b(?:blazing|seamless|revolutionary|powerful|world-class|cutting-edge|best-in-class|effortless|simply|easily|robust)\b/i, "a sales word"],
  [/\bestate\b/i, "the word 'estate'"],
  [/\bsource[- ]available\b|\bopen[- ]source\b/i, "license wording other than 'Apache-2.0'"],
];

function prose(text) {
  return text
    .replace(/^---[\s\S]*?\n---/, (m) => m.replace(/^(?!title:|description:).*$/gm, ""))
    .replace(/```[\s\S]*?```/g, "")
    .replace(/`[^`\n]*`/g, "");
}

const found = [];
function read(label, text) {
  text.split("\n").forEach((line, i) => {
    for (const [rule, name] of RULES) {
      const match = rule.exec(line);
      if (match) found.push(`${label}:${i + 1}: ${name}: "${match[0]}"`);
    }
  });
}

for (const collection of ["concepts", "chapters"]) {
  const dir = join(site, "content", collection);
  for (const name of readdirSync(dir).filter((n) => n.endsWith(".mdx"))) {
    read(`content/${collection}/${name}`, prose(readFileSync(join(dir, name), "utf8")));
  }
}
const samples = join(site, "samples", "browser");
for (const name of readdirSync(samples).filter((n) => n.endsWith(".json"))) {
  const sample = JSON.parse(readFileSync(join(samples, name), "utf8"));
  const words = [sample.title, ...sample.steps.flatMap((s) => [s.title, s.note])].join("\n");
  read(`samples/browser/${name}`, prose(words));
}

if (found.length) {
  for (const line of found) console.error(line);
  console.error(`check-prose: ${found.length} finding(s)`);
  process.exit(1);
}
console.log("check-prose: the prose holds");
