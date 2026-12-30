// Replays tools/rules-model/scenarios.mjs on Google's REAL Firestore emulator.
// Run in CI (needs Java 11+ and network for the emulator download):  cd backend/rules-tests && npm install && npm test
// A scenario that passes in the model but fails here means the home-made model in tools/rules-model is wrong: fix the model, not the scenario.
import fs from "node:fs";
import test, { before, after } from "node:test";
import { initializeTestEnvironment, assertSucceeds, assertFails } from "@firebase/rules-unit-testing";
import { doc, getDoc, getDocs, collection, setDoc, updateDoc, deleteDoc, serverTimestamp, increment, arrayUnion, deleteField, Timestamp } from "firebase/firestore";
import { scenarios } from "../../tools/rules-model/scenarios.mjs";

const conv = (v) => {
  if (Array.isArray(v)) return v.map(conv);
  if (v && typeof v === "object") {
    if ("$ts" in v) return Timestamp.fromDate(new Date(v.$ts));
    if ("$serverTimestamp" in v) return serverTimestamp();
    if ("$inc" in v) return increment(v.$inc);
    if ("$arrayUnion" in v) return arrayUnion(...v.$arrayUnion);
    if ("$delete" in v) return deleteField();
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, conv(x)]));
  }
  return v;
};
// Seeds are plain data: no sentinels, so the same conversion works (timestamps only).
let env;
before(async () => { env = await initializeTestEnvironment({ projectId: "safesage-rules-test", firestore: { rules: fs.readFileSync(new URL("../../firestore.rules", import.meta.url), "utf8") } }); });
after(async () => { await env.cleanup(); });

for (const sc of scenarios) {
  test(sc.name, async () => {
    await env.clearFirestore();
    await env.withSecurityRulesDisabled(async (ctx) => { for (const [p, d] of Object.entries(sc.seed || {})) await setDoc(doc(ctx.firestore(), p), conv(d)); });
    const db = sc.auth ? env.authenticatedContext(sc.auth.uid, { email: sc.auth.email, email_verified: true }).firestore() : env.unauthenticatedContext().firestore();
    const ref = doc(db, sc.path);
    const run = () => {
      switch (sc.op) {
        case "get": return getDoc(ref);
        case "list": return getDocs(collection(db, sc.path.split("/")[0]));
        case "create": return setDoc(ref, conv(sc.data));
        case "set_merge": return setDoc(ref, conv(sc.data), { merge: true });
        case "update": return updateDoc(ref, conv(sc.patch));
        case "delete": return deleteDoc(ref);
        default: throw new Error("unknown op " + sc.op);
      }
    };
    await (sc.expect ? assertSucceeds(run()) : assertFails(run()));
  });
}
