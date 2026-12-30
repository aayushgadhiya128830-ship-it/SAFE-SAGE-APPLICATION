// A STRICT MODEL of the subset of Firestore Security Rules that SafeSage uses. It is NOT Google's engine.
// Purpose: run the scenario suite in seconds anywhere; CI replays the same scenarios on the real emulator and reports any disagreement.
// Unsupported syntax throws (never guessed). Errors inside a rule make that rule deny, like the real engine.

class RulesError extends Error {}
const fail = (m) => { throw new RulesError(m); };
class Path { constructor(s) { this.s = s; } }
class Ts { constructor(ms) { this.ms = ms; } }
class Dur { constructor(ms) { this.ms = ms; } }
class SetV { constructor(a) { this.a = new Set(a); } }
class MapDiff { constructor(newer, older) { this.n = newer; this.o = older; } }

// ---------------------------------------------------------------- parser
export function parseRules(src) {
  let i = 0;
  const ws = () => { for (;;) { while (/\s/.test(src[i] || "")) i++; if (src.startsWith("//", i)) { while (i < src.length && src[i] !== "\n") i++; } else break; } };
  const peek = (s) => { ws(); return src.startsWith(s, i); };
  const eat = (s) => { ws(); if (!src.startsWith(s, i)) fail(`expected "${s}" at ${line()}: ...${src.slice(i, i + 30).replace(/\n/g, " ")}`); i += s.length; };
  const tryEat = (s) => { ws(); if (src.startsWith(s, i) && !(/[A-Za-z0-9_]/.test(s[s.length - 1]) && /[A-Za-z0-9_]/.test(src[i + s.length] || ""))) { i += s.length; return true; } return false; };
  const line = () => src.slice(0, i).split("\n").length;
  const ident = () => { ws(); const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i)); if (!m) fail(`identifier expected at line ${line()}`); i += m[0].length; return m[0]; };

  function primary() {
    ws();
    const c = src[i];
    if (c === "(") { i++; const e = expr(); eat(")"); return e; }
    if (c === "[") { i++; const items = []; while (!peek("]")) { items.push(expr()); if (!tryEat(",")) break; } eat("]"); return { t: "list", items }; }
    if (c === "'" || c === '"') { let j = i + 1, out = ""; while (src[j] !== c) { if (src[j] === "\\") { out += src[j + 1]; j += 2; } else out += src[j++]; } i = j + 1; return { t: "lit", v: out }; }
    if (/[0-9]/.test(c)) { const m = /^[0-9]+(\.[0-9]+)?/.exec(src.slice(i)); i += m[0].length; return { t: "lit", v: Number(m[0]) }; }
    if (c === "/") {                                   // path literal with $(expr) interpolation
      const parts = []; let seg = "";
      while (i < src.length && !/[\s,;)\]}]/.test(src[i])) {
        if (src.startsWith("$(", i)) { parts.push({ t: "lit", v: seg }); seg = ""; i += 2; parts.push(expr()); eat(")"); }
        else seg += src[i++];
      }
      parts.push({ t: "lit", v: seg }); return { t: "path", parts };
    }
    if (tryEat("true")) return { t: "lit", v: true };
    if (tryEat("false")) return { t: "lit", v: false };
    if (tryEat("null")) return { t: "lit", v: null };
    return { t: "var", name: ident() };
  }
  function postfix() {
    let e = primary();
    for (;;) {
      ws();
      if (src[i] === ".") { i++; const name = ident(); if (peek("(")) { i++; const args = []; while (!peek(")")) { args.push(expr()); if (!tryEat(",")) break; } eat(")"); e = { t: "call", obj: e, name, args }; } else e = { t: "mem", obj: e, name }; }
      else if (src[i] === "[") { i++; const k = expr(); eat("]"); e = { t: "idx", obj: e, k }; }
      else if (src[i] === "(" && e.t === "var") { i++; const args = []; while (!peek(")")) { args.push(expr()); if (!tryEat(",")) break; } eat(")"); e = { t: "fn", name: e.name, args }; }
      else return e;
    }
  }
  const unary = () => (tryEatOp("!") ? { t: "not", e: unary() } : tryEatOp("-") ? { t: "neg", e: unary() } : postfix());
  const tryEatOp = (op) => { ws(); if (src.startsWith(op, i) && src[i + op.length] !== "=" ) { i += op.length; return true; } return false; };
  const mul = () => { let l = unary(); for (;;) { ws(); const c = src[i]; if (c === "*" || c === "%") { i++; l = { t: "bin", op: c, l, r: unary() }; } else if (c === "/" ) fail("the division operator is not supported by this model (line " + line() + ")"); else return l; } };
  const add = () => { let l = mul(); for (;;) { ws(); const c = src[i]; if (c === "+" || c === "-") { i++; l = { t: "bin", op: c, l, r: mul() }; } else return l; } };
  function rel() {
    let l = add();
    for (;;) {
      ws();
      const op = [">=", "<=", "<", ">"].find((o) => src.startsWith(o, i));
      if (op) { i += op.length; l = { t: "bin", op, l, r: add() }; continue; }
      if (tryEat("in")) { l = { t: "in", l, r: add() }; continue; }
      if (tryEat("is")) { l = { t: "is", l, type: ident() }; continue; }
      return l;
    }
  }
  const eq = () => { let l = rel(); for (;;) { ws(); const op = ["==", "!="].find((o) => src.startsWith(o, i)); if (!op) return l; i += 2; l = { t: "bin", op, l, r: rel() }; } };
  const and = () => { let l = eq(); while (tryEat("&&")) l = { t: "and", l, r: eq() }; return l; };
  const or = () => { let l = and(); while (tryEat("||")) l = { t: "or", l, r: and() }; return l; };
  function expr() { const c = or(); if (tryEat("?")) { const a = expr(); eat(":"); return { t: "cond", c, a, b: expr() }; } return c; }

  function matchPath() {
    ws(); let s = "";
    while (i < src.length && !/\s/.test(src[i])) {
      if (src[i] === "{" && src[i - 1] !== "/") break;                       // start of the match block
      if (src[i] === "{") { while (src[i] !== "}") s += src[i++]; }          // wildcard like {uid} or {path=**}
      s += src[i++];
    }
    return s.split("/").filter(Boolean).map((seg) => { const m = /^\{(\w+)(=\*\*)?\}$/.exec(seg); return m ? { wild: m[1], rest: !!m[2] } : { lit: seg }; });
  }
  function block(into) {
    while (!peek("}")) {
      if (tryEat("match")) { const path = matchPath(); eat("{"); const node = { path, funcs: {}, allows: [], kids: [] }; block(node); eat("}"); into.kids.push(node); }
      else if (tryEat("allow")) {
        const ops = []; do { ops.push(ident()); } while (tryEat(","));
        let cond = { t: "lit", v: true };
        if (tryEat(":")) { if (!tryEat("if")) fail("only 'allow ...: if' is supported"); cond = expr(); }
        eat(";"); for (const o of ops) if (!["read", "write", "get", "list", "create", "update", "delete"].includes(o)) fail("unknown op " + o);
        into.allows.push({ ops, cond });
      } else if (tryEat("function")) {
        const name = ident(); eat("("); const params = []; while (!peek(")")) { params.push(ident()); if (!tryEat(",")) break; } eat(")"); eat("{");
        const stmts = []; while (!peek("}")) { if (tryEat("let")) { const n = ident(); eat("="); stmts.push({ let: n, e: expr() }); eat(";"); } else if (tryEat("return")) { stmts.push({ ret: expr() }); eat(";"); } else fail("bad function body at line " + line()); }
        eat("}"); into.funcs[name] = { params, stmts };
      } else fail(`unsupported statement at line ${line()}: ${src.slice(i, i + 25).replace(/\n/g, " ")}`);
    }
  }
  eat("rules_version"); eat("="); primary(); eat(";"); eat("service"); eat("cloud.firestore"); eat("{");
  const root = { path: [], funcs: {}, allows: [], kids: [] }; block(root); eat("}"); ws();
  if (i < src.length) fail("trailing text after the service block");
  return root;
}

// ---------------------------------------------------------------- values
const isMap = (v) => v && typeof v === "object" && !Array.isArray(v) && !(v instanceof Ts) && !(v instanceof Dur) && !(v instanceof SetV) && !(v instanceof Path) && !(v instanceof MapDiff);
const typeOf = (v) => v === null ? "null" : typeof v === "boolean" ? "bool" : typeof v === "string" ? "string" : typeof v === "number" ? (Number.isInteger(v) ? "int" : "float") : Array.isArray(v) ? "list" : v instanceof Ts ? "timestamp" : v instanceof Dur ? "duration" : v instanceof Path ? "path" : v instanceof SetV ? "set" : "map";
const num = (v) => { if (typeof v !== "number") fail("number expected"); return v; };
const asSet = (v) => v instanceof SetV ? v.a : Array.isArray(v) ? new Set(v) : fail("list/set expected");

function methodCall(o, name, a) {
  if (typeof o === "string") {
    if (name === "size") return o.length;
    if (name === "lower") return o.toLowerCase(); if (name === "upper") return o.toUpperCase(); if (name === "trim") return o.trim();
    if (name === "matches") { if (typeof a[0] !== "string") fail("matches needs a string"); return new RegExp("^(?:" + a[0] + ")$", "s").test(o); }   // RE2 full match
    if (name === "split") return o.split(a[0]);
  }
  if (Array.isArray(o)) {
    if (name === "size") return o.length;
    if (name === "hasAny") return a[0].some((x) => o.some((y) => eqv(x, y)));
    if (name === "hasAll") return a[0].every((x) => o.some((y) => eqv(x, y)));
    if (name === "hasOnly") return o.every((x) => a[0].some((y) => eqv(x, y)));
  }
  if (o instanceof SetV) {
    if (name === "hasOnly") return [...o.a].every((x) => asSet(a[0]).has(x));
    if (name === "hasAll") return [...asSet(a[0])].every((x) => o.a.has(x));
    if (name === "hasAny") return [...asSet(a[0])].some((x) => o.a.has(x));
    if (name === "size") return o.a.size;
  }
  if (isMap(o)) {
    if (name === "get") return Object.prototype.hasOwnProperty.call(o, a[0]) ? o[a[0]] : a[1];
    if (name === "keys") return new SetV(Object.keys(o));
    if (name === "size") return Object.keys(o).length;
    if (name === "diff") return new MapDiff(o, a[0]);
  }
  if (o instanceof MapDiff) {
    const keys = new Set([...Object.keys(o.n), ...Object.keys(o.o)]);
    const changed = [...keys].filter((k) => k in o.n && k in o.o && !eqv(o.n[k], o.o[k]));
    const added = [...keys].filter((k) => k in o.n && !(k in o.o)), removed = [...keys].filter((k) => k in o.o && !(k in o.n));
    if (name === "affectedKeys") return new SetV([...changed, ...added, ...removed]);
    if (name === "changedKeys") return new SetV(changed); if (name === "addedKeys") return new SetV(added); if (name === "removedKeys") return new SetV(removed);
  }
  if (o instanceof Ts) {
    const d = new Date(o.ms);
    if (name === "year") return d.getUTCFullYear(); if (name === "month") return d.getUTCMonth() + 1; if (name === "day") return d.getUTCDate();
    if (name === "toMillis") return o.ms;
  }
  fail(`unsupported method ${typeOf(o)}.${name}()`);
}
function eqv(a, b) {
  if (a instanceof Ts && b instanceof Ts) return a.ms === b.ms;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => eqv(x, b[i]));
  if (isMap(a) && isMap(b)) { const ka = Object.keys(a), kb = Object.keys(b); return ka.length === kb.length && ka.every((k) => k in b && eqv(a[k], b[k])); }
  return a === b;
}

// ---------------------------------------------------------------- evaluation
function ev(n, env) {
  switch (n.t) {
    case "lit": return n.v;
    case "list": return n.items.map((x) => ev(x, env));
    case "var": { for (let e = env; e; e = e.up) if (n.name in e.vars) return e.vars[n.name]; if (env.root.globals && n.name in env.root.globals) return env.root.globals[n.name]; return fail("unknown variable " + n.name); }
    case "path": return new Path(n.parts.map((p) => (p.t === "lit" ? p.v : String(ev(p, env)))).join(""));
    case "mem": { const o = ev(n.obj, env); if (o === null || o === undefined) fail("member of null: " + n.name); if (isMap(o)) { if (!(n.name in o)) fail("missing key " + n.name); return o[n.name]; } return fail("member access on " + typeOf(o)); }
    case "idx": { const o = ev(n.obj, env), k = ev(n.k, env); if (Array.isArray(o)) { if (!Number.isInteger(k) || k < 0 || k >= o.length) fail("index out of range"); return o[k]; } if (isMap(o)) { if (!(k in o)) fail("missing key " + k); return o[k]; } return fail("index on " + typeOf(o)); }
    case "not": { const v = ev(n.e, env); if (typeof v !== "boolean") fail("! needs bool"); return !v; }
    case "neg": return -num(ev(n.e, env));
    case "and": { const l = ev(n.l, env); if (typeof l !== "boolean") fail("&& needs bool"); if (!l) return false; const r = ev(n.r, env); if (typeof r !== "boolean") fail("&& needs bool"); return r; }
    case "or": { const l = ev(n.l, env); if (typeof l !== "boolean") fail("|| needs bool"); if (l) return true; const r = ev(n.r, env); if (typeof r !== "boolean") fail("|| needs bool"); return r; }
    case "cond": return ev(n.c, env) ? ev(n.a, env) : ev(n.b, env);
    case "in": { const l = ev(n.l, env), r = ev(n.r, env); if (Array.isArray(r)) return r.some((x) => eqv(x, l)); if (r instanceof SetV) return r.a.has(l); if (isMap(r)) return typeof l === "string" && l in r; return fail("'in' needs list/map/set"); }
    case "is": { const v = ev(n.l, env), t = typeOf(v); return n.type === "number" ? t === "int" || t === "float" : t === n.type; }
    case "bin": {
      const l = ev(n.l, env), r = ev(n.r, env);
      if (n.op === "==") return eqv(l, r); if (n.op === "!=") return !eqv(l, r);
      if (l instanceof Ts && r instanceof Dur) return n.op === "+" ? new Ts(l.ms + r.ms) : n.op === "-" ? new Ts(l.ms - r.ms) : fail("bad timestamp op");
      if (l instanceof Ts && r instanceof Ts) { const d = l.ms - r.ms; return { "<": d < 0, "<=": d <= 0, ">": d > 0, ">=": d >= 0 }[n.op] ?? fail("bad timestamp op"); }
      if (typeof l === "string" && typeof r === "string" && n.op === "+") return l + r;
      if (typeof l === "number" && typeof r === "number") switch (n.op) { case "+": return l + r; case "-": return l - r; case "*": return l * r; case "/": return r === 0 ? fail("div by zero") : l / r; case "%": return l % r; case "<": return l < r; case "<=": return l <= r; case ">": return l > r; case ">=": return l >= r; }
      if (typeof l === "string" && typeof r === "string") switch (n.op) { case "<": return l < r; case "<=": return l <= r; case ">": return l > r; case ">=": return l >= r; }
      return fail(`type error: ${typeOf(l)} ${n.op} ${typeOf(r)}`);
    }
    case "call": { const o = ev(n.obj, env); if (n.obj.t === "var" && n.obj.name === "duration" && n.name === "value") return new Dur(ev(n.args[0], env) * ({ s: 1000, m: 60000, h: 3600000, d: 86400000 })[ev(n.args[1], env)]); return methodCall(o, n.name, n.args.map((a) => ev(a, env))); }
    case "fn": {
      const args = n.args.map((a) => ev(a, env));
      const root = env.root;
      if (n.name === "exists") { root.accesses++; return args[0] instanceof Path ? root.docs.has(norm(args[0].s)) : fail("exists needs a path"); }
      if (n.name === "get") { root.accesses++; const d = root.docs.get(norm(args[0].s)); if (!d) fail("get() of a missing document"); return { data: structuredCloneSafe(d), id: norm(args[0].s).split("/").pop() }; }
      if (n.name === "string") return String(args[0]); if (n.name === "int") return Math.trunc(Number(args[0]));
      const f = lookupFn(env, n.name); if (!f) fail("unknown function " + n.name);
      if (f.params.length !== args.length) fail("arity mismatch for " + n.name);
      const scope = { vars: Object.fromEntries(f.params.map((p, k) => [p, args[k]])), up: f.defEnv, root };
      for (const s of f.stmts) { if (s.let) scope.vars[s.let] = ev(s.e, scope); else return ev(s.ret, scope); }
      return fail("function without return");
    }
  }
  return fail("unsupported node " + n.t);
}
const structuredCloneSafe = (o) => JSON.parse(JSON.stringify(o, (k, v) => v instanceof Ts ? { __ts: v.ms } : v), (k, v) => v && typeof v === "object" && "__ts" in v ? new Ts(v.__ts) : v);
const norm = (p) => p.replace(/^\/databases\/[^/]+\/documents\//, "").replace(/^\/+/, "");
const lookupFn = (env, name) => { for (let e = env; e; e = e.up) if (e.funcs && name in e.funcs) return { ...e.funcs[name], defEnv: e }; return null; };

/** Convert scenario JSON values into model values ({"$ts": iso}, {"$serverTimestamp":true}, {"$inc": n}, {"$arrayUnion":[...]}). */
export function materialise(v, ctx) {
  if (Array.isArray(v)) return v.map((x) => materialise(x, ctx));
  if (v && typeof v === "object") {
    if ("$ts" in v) return new Ts(Date.parse(v.$ts));
    if ("$serverTimestamp" in v) return new Ts(ctx.now);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, materialise(x, ctx)]));
  }
  return v;
}

/** Evaluate one operation. Returns {allowed, reason}. docs: Map path -> data (model values). */
export function evaluate(rules, { auth, op, path, data, patch, docs, now }) {
  const nowMs = now ? Date.parse(now) : Date.parse("2026-12-19T10:00:00Z"), ctx = { now: nowMs };
  const store = new Map(Object.entries(docs || {}).map(([p, d]) => [norm(p), materialise(d, ctx)]));
  const existing = store.get(norm(path)) ?? null;
  let opKind = op, incoming = null;
  if (op === "set_merge") opKind = existing ? "update" : "create";
  if (opKind === "create") incoming = materialise(data, ctx);
  if (opKind === "update") {
    incoming = { ...(existing || {}) };
    const p = op === "set_merge" ? data : patch;
    for (const [k, v] of Object.entries(p)) {
      if (v && typeof v === "object" && "$inc" in v) incoming[k] = (typeof incoming[k] === "number" ? incoming[k] : 0) + v.$inc;
      else if (v && typeof v === "object" && "$arrayUnion" in v) { const cur = Array.isArray(incoming[k]) ? incoming[k] : []; incoming[k] = [...cur, ...v.$arrayUnion.filter((x) => !cur.includes(x))]; }
      else if (v && typeof v === "object" && "$delete" in v) delete incoming[k];
      else incoming[k] = materialise(v, ctx);
    }
  }
  if (op === "set_merge" && opKind === "create") {      // increments / arrayUnion on a new doc start from empty
    incoming = {}; for (const [k, v] of Object.entries(data)) incoming[k] = v && typeof v === "object" && "$inc" in v ? v.$inc : v && typeof v === "object" && "$arrayUnion" in v ? v.$arrayUnion : materialise(v, ctx);
  }
  const reqAuth = auth ? { uid: auth.uid, token: { email: auth.email, email_verified: auth.email_verified ?? true } } : null;
  const request = { auth: reqAuth, time: new Ts(nowMs), ...(incoming ? { resource: { data: incoming } } : {}), method: opKind, path: new Path("/" + path) };
  const seg = norm(path).split("/");
  const root = { docs: store, accesses: 0, globals: { request, resource: existing === null ? null : { data: existing, id: seg[seg.length - 1] } } };
  let allowed = false, reason = "no matching allow rule", errors = [];
  const ruleOps = { get: ["read", "get"], list: ["read", "list"], create: ["write", "create"], update: ["write", "update"], delete: ["write", "delete"] }[opKind];
  const walk = (node, idx, vars, up) => {
    const env = { vars: { ...vars }, funcs: node.funcs, up, root };
    let k = idx;
    for (const p of node.path) {                                   // match the node's own path segments
      if (p.lit !== undefined) { if (seg[k] !== p.lit && !(p.lit === "databases" || p.lit === "documents")) return; if (p.lit !== "databases" && p.lit !== "documents") k++; }
      else if (p.rest) { env.vars[p.wild] = seg.slice(k).join("/"); k = seg.length; }
      else { if (p.wild === "database") { env.vars.database = "(default)"; continue; } if (k >= seg.length) return; env.vars[p.wild] = seg[k++]; }
    }
    for (const a of node.allows) {
      if (k !== seg.length || !a.ops.some((o) => ruleOps.includes(o))) continue;
      const scope = { vars: {}, up: env, root };
      try { if (ev(a.cond, scope) === true) { allowed = true; reason = "allowed by: " + a.ops.join(",") + " at " + node.path.map((p) => p.lit ?? "{" + p.wild + "}").join("/"); } }
      catch (e) { if (e instanceof RulesError) errors.push(e.message); else throw e; }
    }
    for (const kid of node.kids) walk(kid, k, env.vars, env);
  };
  walk(rules, 0, {}, null);
  if (!allowed && errors.length) reason = "denied (rule error: " + errors[0] + ")";
  if (root.accesses > 10) return { allowed: false, reason: `denied: ${root.accesses} document access calls (limit is 10)` };
  return { allowed, reason, accesses: root.accesses };
}

/** All `allow` statements of a parsed rule set, formatted like the `reason` strings of evaluate() (for coverage reports). */
export function listAllows(node, out = []) {
  for (const a of node.allows) if (!(a.cond.t === "lit" && a.cond.v === false)) out.push("allowed by: " + a.ops.join(",") + " at " + node.path.map((p) => p.lit ?? "{" + p.wild + "}").join("/"));
  for (const k of node.kids) listAllows(k, out);
  return out;
}
