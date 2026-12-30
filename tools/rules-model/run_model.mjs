import fs from "fs";
import { parseRules, evaluate, listAllows } from "./rules_eval.mjs";
import { scenarios } from "./scenarios.mjs";
const rulesPath = process.argv[2] || new URL("../../firestore.rules", import.meta.url).pathname;
const rules = parseRules(fs.readFileSync(rulesPath, "utf8"));
let pass = 0, failN = 0; const used = new Set(), names = new Set();
for (const sc of scenarios) {
  if (names.has(sc.name)) { console.log("DUPLICATE NAME " + sc.name); failN++; }
  names.add(sc.name);
  if (sc.auth && ["adm", "mod"].includes(sc.auth.uid) && !(sc.seed && sc.seed["admins/" + sc.auth.uid])) { console.log("BAD SCENARIO (staff actor without seeded admins doc): " + sc.name); failN++; continue; }
  let r; try { r = evaluate(rules, { auth: sc.auth, op: sc.op, path: sc.path, data: sc.data, patch: sc.patch, docs: sc.seed, now: sc.now }); } catch (e) { r = { allowed: null, reason: "MODEL ERROR " + e.message }; }
  if (r.allowed === sc.expect) { pass++; if (r.allowed) used.add(r.reason); } else { failN++; console.log(`FAIL  ${sc.name}\n      expected ${sc.expect ? "ALLOW" : "DENY"}, got ${r.allowed ? "ALLOW" : "DENY"} (${r.reason})`); }
}
const all = listAllows(rules);
console.log(`\n${pass} passed, ${failN} failed of ${scenarios.length} scenarios`);
const notAllowedYet = all.filter((a) => !used.has(a));
console.log(`allow-rules exercised by at least one ALLOW scenario: ${all.length - notAllowedYet.length}/${all.length}`);
if (notAllowedYet.length) console.log("never exercised as ALLOW:\n  " + notAllowedYet.join("\n  "));
process.exit(failN ? 1 : 0);
