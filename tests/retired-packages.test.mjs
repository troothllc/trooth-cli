// CA-D-003, CA-D-004, CA-D-005 (cli79): the two retired npm names ship a README that says
// they are retired and points to the trooth package, and the Python package reports the
// version it is. Publishing waits on the GitHub outage; the steps are in
// docs/release/retired-packages.md.
//
//   node tests/retired-packages.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");
const pkg = (p) => JSON.parse(read(`${p}/package.json`));
let n = 0;
const ok = (c, m) => { assert.ok(c, m); n++; };

for (const [dir, name, version] of [
  ["packages/retired/trooth-verifier", "@trooth/verifier", "0.0.2"],
  ["packages/retired/trooth-preflight", "trooth-preflight", "1.1.1"],
]) {
  const p = pkg(dir);
  const readme = read(`${dir}/README.md`);
  ok(p.name === name && p.version === version, `${dir}: ${name} ${version}`);
  ok(/retired/i.test(p.description) && /retired/i.test(readme), `${dir}: the description and README say retired`);
  ok(/npx trooth (verify|lint)/.test(readme) && /trooth\.co\/docs\/cli/.test(readme), `${dir}: the README points to the trooth command and its docs`);
  ok(p.repository && p.repository.url === "git+https://github.com/troothllc/trooth-cli.git", `${dir}: the repository is one that exists`);
  ok(!/ships[^.]*August 2, 2026/.test(readme), `${dir}: no past ship date (CA-D-003)`);
  // Every claim the old README made is either gone or named as withdrawn.
  for (const claim of [/audit-ready evidence/i, /SOC 2/, /ISO 27001/, /\bSilver\b/, /\bGold\b/]) {
    if (claim.test(readme)) ok(/withdrawn/i.test(readme), `${dir}: ${claim} appears only where the README withdraws it`);
  }
  const packed = JSON.parse(execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: new URL(`../${dir}`, import.meta.url), encoding: "utf8" }))[0];
  ok(packed.name === name && packed.version === version, `${dir}: npm pack builds ${name}@${version}`);
  ok(packed.files.some((f) => f.path === "README.md"), `${dir}: the README is in the tarball`);
}

const v = pkg("packages/retired/trooth-verifier");
assert.throws(() => { const m = { exports: {} }; new Function("module", "exports", read("packages/retired/trooth-verifier/index.js"))(m, m.exports); m.exports(); }, /retired name[\s\S]*npx trooth verify/);
n++;
ok(v.main === "index.js", "@trooth/verifier: requiring it says where to go");

// CA-D-005: pyproject and the fallback __version__ agree, and the package reads its own metadata first.
const pyproject = read("sdk/python/pyproject.toml").match(/^version = "([^"]+)"/m)[1];
const init = read("sdk/python/trooth_verify/__init__.py");
ok(pyproject === "0.4.1", `trooth-verify pyproject is ${pyproject}`);
ok([...init.matchAll(/__version__ = "([^"]+)"/g)].every((m) => m[1] === pyproject), "every fallback __version__ matches pyproject.toml");
ok(/_dist_version\("trooth-verify"\)/.test(init), "__version__ comes from the installed metadata first");

// The trooth package itself never ships the retired packages.
ok(!JSON.parse(read("package.json")).files.some((f) => f.startsWith("packages")), "the trooth tarball leaves packages/ out");

console.log(`retired-packages: ${n} checks passed`);
