// Static checks on the app bundle. Needs only Node (no installs):
//   node tests/check_bundle.cjs
// It checks what Anna's reviewers test by hand: every button does something,
// every element the script looks up exists, and the store text makes no claims
// the engine does not back.
"use strict";
const fs = require("fs");
const path = require("path");
const assert = require("assert");

const root = path.join(__dirname, "..");
const read = rel => fs.readFileSync(path.join(root, rel), "utf8");

function buttonIds(html) {
  const ids = [...html.matchAll(/<button\b[^>]*\bid="([^"]+)"/g)].map(m => m[1]);
  assert.ok(ids.length > 0, "index.html should contain buttons");
  return ids;
}

function checkButtonsWired(html, js) {
  const unwired = buttonIds(html).filter(id => !js.includes(`"${id}"`));
  assert.ok(Array.isArray(unwired), "unwired must be a list");
  assert.deepStrictEqual(unwired, [], `buttons with no handler: ${unwired.join(", ")}`);
}

function checkLookupsExist(html, js) {
  const created = new Set([...js.matchAll(/id="([^"$]+)"/g)].map(m => m[1]));
  const looked = [...js.matchAll(/getElementById\("([^"]+)"\)/g)].map(m => m[1]);
  const missing = [...new Set(looked)].filter(id => !html.includes(`id="${id}"`) && !created.has(id));
  assert.ok(looked.length > 0, "app.js should look up elements");
  assert.deepStrictEqual(missing, [], `ids looked up but never defined: ${missing.join(", ")}`);
}

function checkHonestText() {
  const banned = [/honeypot detection/i, /ai-native/i, /real-time/i, /protected:\s*\$/i];
  const files = ["app.json", "manifest.json", "bundle/index.html",
    "executas/sentinel-risk-scanner/executa.json", "executas/sentinel-risk-scanner/manifest.json"];
  const hits = [];
  for (const f of files) for (const re of banned) if (re.test(read(f))) hits.push(`${f}: ${re}`);
  assert.ok(files.length === 5, "all store-facing files are checked");
  assert.deepStrictEqual(hits, [], `misleading claims found: ${hits.join("; ")}`);
}

function checkVersionsMatch() {
  const versions = ["app.json", "executas/sentinel-risk-scanner/executa.json",
    "executas/sentinel-risk-scanner/manifest.json"].map(f => JSON.parse(read(f)).version);
  assert.ok(versions[0], "app.json must have a version");
  assert.ok(versions.every(v => v === versions[0]), `versions differ: ${versions.join(", ")}`);
}

function checkStoreAssets() {
  const app = JSON.parse(read("app.json"));
  const files = [app.logo_file, ...(app.screenshots || [])];
  assert.ok(app.logo_file, "app.json needs a logo_file");
  assert.ok((app.screenshots || []).length > 0, "app.json needs screenshots");
  for (const f of files) assert.ok(fs.existsSync(path.join(root, f)), `missing store asset: ${f}`);
}

// Anna's App Publishing Standards: any action that spends Energy shows an
// upfront estimate, and deprecated host APIs that display nothing are not used.
function checkEnergyAndHostApis(html, js) {
  const usesLlm = js.includes("anna.llm.complete");
  assert.ok(typeof usesLlm === "boolean", "usesLlm must be boolean");
  if (usesLlm) assert.ok(/Estimated cost: up to \d+ Energy/.test(html) && js.includes("Energy"), "AI actions need an upfront Energy estimate");
  assert.ok(!js.includes("chat.write_message"), "chat.write_message is deprecated and displays nothing");
}

const html = read("bundle/index.html");
const js = read("bundle/app.js");
checkButtonsWired(html, js);
checkLookupsExist(html, js);
checkHonestText();
checkVersionsMatch();
checkStoreAssets();
checkEnergyAndHostApis(html, js);
console.log("bundle checks passed");
