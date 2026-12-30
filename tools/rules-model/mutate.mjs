// Mutation test of the scenario suite: weaken each `&& clause` of the rules (replace it with `&& true`) and check that some scenario fails.
// A surviving mutant = a security constraint that no scenario verifies.
import fs from "fs";
import { parseRules, evaluate } from "./rules_eval.mjs";
import { scenarios } from "./scenarios.mjs";
const path = new URL("../../firestore.rules", import.meta.url).pathname;
const lines = fs.readFileSync(path, "utf8").split("\n");
function suiteFails(src) {
  let rules; try { rules = parseRules(src); } catch { return null; }          // invalid mutant
  for (const sc of scenarios) {
    let r; try { r = evaluate(rules, { auth: sc.auth, op: sc.op, path: sc.path, data: sc.data, patch: sc.patch, docs: sc.seed, now: sc.now }); } catch { return true; }
    if (r.allowed !== sc.expect) return true;
  }
  return false;
}
// Mutants that cannot change behaviour because a neighbouring expression already errors (= denies) on the same input.
const EQUIVALENT = [
  "request.resource.data.xp is int",                     // a non-int xp makes the next comparison a type error -> deny
  "request.resource.data.guardianUids is list",          // a non-list fails `in` / hasAll with a type error -> deny
  "optStr(request.resource.data, 'email', 254)",           // the following clause pins email to the (length-limited) authenticated e-mail
];
let killed = 0, survived = [], invalid = 0, total = 0, equivalent = 0;
const mutants = [];
lines.forEach((ln, i) => {
  const m = /^(\s*&&\s*)(.*?)(;?)(\s*\/\/.*)?$/.exec(ln);
  if (m && !/^\s*&&\s*true\b/.test(ln)) mutants.push({ i, why: `drop clause: ${m[2].slice(0, 90)}`, text: ln.replace(m[0], `${m[1]}true${m[3]}`) });
  const g = /(isAdmin\(\))/.exec(ln); if (g && /allow|\|\||&&/.test(ln) && !/function/.test(ln)) mutants.push({ i, why: `isAdmin -> isStaff: ${ln.trim().slice(0, 80)}`, text: ln.replace("isAdmin()", "isStaff()") });
  if (/allow .*: if isStaff\(\)/.test(ln)) mutants.push({ i, why: `isStaff -> signedIn: ${ln.trim().slice(0, 80)}`, text: ln.replace("isStaff()", "signedIn()") });
  if (/notSuspended\(\)/.test(ln) && !/function/.test(ln)) mutants.push({ i, why: `drop notSuspended: ${ln.trim().slice(0, 80)}`, text: ln.replace(/ && notSuspended\(\)/, "") });
});
for (const mu of mutants) {
  const src = lines.map((l, k) => (k === mu.i ? mu.text : l)).join("\n");
  const r = suiteFails(src);
  if (r === null) { invalid++; continue; }
  if (!r && EQUIVALENT.some((e) => mu.why.includes(e))) { equivalent++; continue; }
  total++; if (r) killed++; else survived.push(`line ${mu.i + 1}: ${mu.why}`);
}
console.log(`(${equivalent} mutants documented as behaviour-equivalent)`);
console.log(`mutants: ${total} valid (${invalid} skipped as unparsable); killed by the suite: ${killed}; SURVIVED: ${survived.length}`);
for (const s of survived) console.log("  survivor -> " + s);
process.exit(survived.length ? 1 : 0);
