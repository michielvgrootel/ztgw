/**
 * Behavioural checks for the admin dashboard's client-side logic.
 *
 * The page is one `<script>` embedded in `admin.rs` as a raw string. Rust
 * tests cannot reach it: the compiler sees inert bytes, so everything the page
 * does with `fetch`, every prompt it asks and every payload it builds had no
 * test at all. The two bugs that hid there were both silent — a form that
 * dropped a route's `host` matcher when the operator edited something else,
 * and a save that sent no `If-Match`, which the plane now refuses outright.
 *
 * So this extracts the script, runs it against a stubbed DOM and a stubbed
 * `fetch`, and drives it the way a browser would.
 *
 *   node crates/ztgw-gateway/tests/dashboard.mjs
 *
 * Node builtins only: no dependencies, no package.json, no build step.
 * `cargo test` is unaffected, so CI runs this as its own step.
 */

import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const ADMIN_RS = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../src/admin.rs"
);

let failures = 0;
function check(name, ok, detail) {
  console.log((ok ? "  ok   " : "  FAIL ") + name + (detail ? "  -> " + detail : ""));
  if (!ok) failures++;
}
function abort(message) {
  console.error("FATAL: " + message);
  process.exit(1);
}

// The doc comment above the page mentions `<script>` inline; anchoring on the
// newline is what separates the real tag from the prose, and requiring exactly
// one match means a second block added later fails loudly instead of being
// silently ignored.
const source = fs.readFileSync(ADMIN_RS, "utf8");
const blocks = [...source.matchAll(/<script>\n([\s\S]*?)<\/script>/g)];
if (blocks.length !== 1) {
  abort(`expected exactly one <script> block in admin.rs, found ${blocks.length}`);
}
const page = blocks[0][1];

// A stand-in for an element that remembers what was assigned to it, so a test
// can read back a status message the page wrote rather than only that it wrote
// something.
function makeEl() {
  const store = { textContent: "", className: "", value: "", children: [] };
  const children = new Map();
  return new Proxy(function () {}, {
    get(_t, prop) {
      if (Object.prototype.hasOwnProperty.call(store, prop)) return store[prop];
      if (prop === "classList") {
        return { add() {}, remove() {}, toggle() {}, contains: () => false };
      }
      if (prop === "style") return {};
      if (prop === "querySelector") {
        return (selector) => {
          if (!children.has(selector)) children.set(selector, makeEl());
          return children.get(selector);
        };
      }
      if (prop === "querySelectorAll") return () => [];
      if (prop === "cloneNode") return () => makeEl();
      if (prop === Symbol.toPrimitive) return () => "";
      if (typeof prop === "symbol") return undefined;
      // Everything else resolves to another element. The proxies are callable,
      // so invoking a DOM method on one (`row.append(button(...))`) lands in the
      // apply trap and behaves the same way, while a chained property read like
      // `.content.firstElementChild` yields an element rather than undefined.
      return makeEl();
    },
    set(_t, prop, value) {
      store[prop] = value;
      return true;
    },
    apply() {
      return makeEl();
    },
  });
}

// --- The environment the page runs in ------------------------------------

let asked = []; // every prompt, as { message, def }
let answers = []; // queued replies; the string "__default__" accepts the default
let confirmReply = true;

const win = makeEl();
win.prompt = (message, def) => {
  asked.push({ message, def });
  if (answers.length === 0) return null;
  const next = answers.shift();
  return next === "__default__" ? (def === undefined ? "" : def) : next;
};
win.confirm = () => confirmReply;
win.location = { href: "" };

const byId = new Map();
const doc = makeEl();
doc.getElementById = (id) => {
  if (!byId.has(id)) byId.set(id, makeEl());
  return byId.get(id);
};
doc.createElement = () => makeEl();

/** Requests the page made, in order, as { path, init }. */
let requests = [];
/** Set to make the next fetch fail; `{ status, body }`. */
let failNext = null;
/** Set to have the next successful fetch return this view instead of `{}`. */
let nextView = null;

const ctx = vm.createContext({
  document: doc,
  window: win,
  console,
  setTimeout,
  clearTimeout,
  fetch: async (target, init) => {
    requests.push({ path: target, init: init || {} });
    if (failNext) {
      const planned = failNext;
      failNext = null;
      return {
        ok: false,
        status: planned.status,
        text: async () => JSON.stringify({ error: planned.body }),
      };
    }
    if (nextView) {
      const view = nextView;
      nextView = null;
      return { ok: true, status: 200, text: async () => JSON.stringify(view) };
    }
    return { ok: true, status: 200, text: async () => "{}" };
  },
});
ctx.globalThis = ctx;

try {
  vm.runInContext(page, ctx, { filename: "dashboard.js" });
} catch (e) {
  abort("the page threw while loading: " + e.message);
}

// `promptRoute` fires `mutate` without awaiting it, so the request may not have
// been issued when the call returns. Drain the microtask queue.
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

/** Give the page a view to work from, the way a successful GET would. */
function seed(view) {
  requests = [];
  asked = [];
  answers = [];
  vm.runInContext(`adopt(${JSON.stringify({ routes: [], policies: [], revision: 0, writable: true, ...view })})`, ctx);
  requests = [];
}

const lastRequest = () => requests[requests.length - 1];
const lastBody = () => JSON.parse(lastRequest().init.body || "{}");
const header = (name) => (lastRequest().init.headers || {})[name];

console.log("dashboard client checks\n");

console.log("The If-Match contract");

seed({ revision: 7 });
await vm.runInContext(`call("PUT", "/api/routes", { a: 1 })`, ctx);
check(
  "a write names the revision the page is holding",
  header("if-match") === '"7"',
  "sent " + JSON.stringify(header("if-match"))
);

seed({ revision: 3 });
await vm.runInContext(`call("DELETE", "/api/routes", { name: "x" })`, ctx);
check(
  "a delete names it too",
  header("if-match") === '"3"',
  "sent " + JSON.stringify(header("if-match"))
);

seed({ revision: 3 });
await vm.runInContext(`call("GET", "/api/config")`, ctx);
check(
  "a read sends none: there is nothing to match against yet",
  header("if-match") === undefined,
  "sent " + JSON.stringify(header("if-match"))
);

seed({ revision: 7 });
failNext = { status: 409, body: "stale revision" };
let conflict = null;
try {
  await vm.runInContext(`call("PUT", "/api/routes", { a: 1 })`, ctx);
} catch (e) {
  conflict = e;
}
check(
  "a refusal carries its status, so a conflict is distinguishable from a typo",
  !!conflict && conflict.status === 409,
  conflict ? "status " + conflict.status : "nothing thrown"
);

console.log("\nRecovering from a conflict");

seed({ revision: 7 });
failNext = { status: 409, body: "stale revision" };
// The reload has to hand back the *live* view rather than the empty `{}` the
// stub returns by default, or the retry would carry the spent number again.
nextView = { routes: [], policies: [], revision: 11, writable: true };
await vm.runInContext(`mutate(() => call("PUT", "/api/routes", { a: 1 }), "saved")`, ctx);
await flush();
check(
  "a conflict reloads before it reports, so the table shows what is live",
  requests.length === 2 && requests[1].path === "/api/config",
  requests.map((r) => r.init.method + " " + r.path).join(", ")
);

await vm.runInContext(`call("PUT", "/api/routes", { a: 2 })`, ctx);
check(
  "the next write carries the reloaded revision, not the spent one",
  header("if-match") === '"11"',
  "sent " + JSON.stringify(header("if-match"))
);

console.log("\nPre-filling the route form");

// A write replaces the whole route, so a form that started blank silently
// deleted every field the operator did not retype. This is the regression test
// for that: the host matcher is the costly one to lose, because a route pinned
// to a host becomes host-agnostic and starts answering for every Host header.
const PINNED = {
  routes: [
    {
      name: "internal",
      upstream: "http://127.0.0.1:3000",
      strip_prefix: true,
      match: { host: "api.example.com", path_prefix: "/internal" },
    },
  ],
  policies: [],
  revision: 4,
};

seed(PINNED);
answers = ["internal", "__default__", "__default__", "__default__", "__default__"];
vm.runInContext("promptRoute()", ctx);
await flush();
const accepted = lastBody().route || {};
check(
  "accepting the defaults keeps the host matcher",
  (accepted.match || {}).host === "api.example.com",
  JSON.stringify(accepted.match)
);
check(
  "and the path prefix and the strip setting",
  (accepted.match || {}).path_prefix === "/internal" && accepted.strip_prefix === true,
  JSON.stringify({ match: accepted.match, strip_prefix: accepted.strip_prefix })
);
check(
  "the operator is offered the live values rather than blank fields",
  asked[1].def === "http://127.0.0.1:3000" &&
    asked[2].def === "api.example.com" &&
    asked[3].def === "/internal" &&
    asked[4].def === "yes",
  asked.map((a) => JSON.stringify(a.def)).join(" ")
);

// The exact sequence from ADR 0007: change the upstream, touch nothing else.
seed(PINNED);
answers = ["internal", "http://new:4000", "__default__", "__default__", "no"];
vm.runInContext("promptRoute()", ctx);
await flush();
const edited = lastBody().route || {};
check(
  "editing only the upstream leaves the matcher alone",
  edited.upstream === "http://new:4000" && (edited.match || {}).host === "api.example.com",
  JSON.stringify(edited)
);

seed({
  routes: [{ name: "open", upstream: "http://127.0.0.1:3001", strip_prefix: false, match: {} }],
  policies: [],
  revision: 4,
});
answers = ["open", "__default__", "__default__", "__default__", "__default__"];
vm.runInContext("promptRoute()", ctx);
await flush();
const opened = (lastBody().route || {}).match || {};
check(
  "a route that never had a host does not acquire one",
  !("host" in opened) && !("path_prefix" in opened),
  JSON.stringify(opened)
);

seed(PINNED);
answers = ["internal", "http://127.0.0.1:3000", null];
vm.runInContext("promptRoute()", ctx);
await flush();
check(
  "cancelling a prompt sends nothing at all",
  requests.length === 0,
  requests.length + " request(s)"
);

seed(PINNED);
answers = ["internal", "http://127.0.0.1:3000", "", "", "maybe"];
vm.runInContext("promptRoute()", ctx);
await flush();
check(
  "a strip answer that is neither yes nor no is refused before the round trip",
  requests.length === 0 && byId.get("status").textContent.indexOf("Strip must be") !== -1,
  byId.get("status").textContent
);

console.log("\nPre-filling the policy form");

// Same hazard as the route form, and wider: subjects, groups, route and posture
// are all replaced wholesale, so a blank form would clear every one of them.
seed({
  routes: [],
  policies: [
    {
      name: "block-contractors",
      effect: "deny",
      route: "api",
      subjects: ["alice", "bob"],
      groups: ["contractors"],
      require: { managed_device: true, disk_encrypted: true, mfa: false, compliant: false },
    },
  ],
  revision: 4,
});
answers = ["block-contractors", "__default__", "__default__", "__default__", "__default__", "__default__"];
vm.runInContext("promptPolicy()", ctx);
await flush();
const policy = lastBody().policy || {};
check(
  "accepting the defaults keeps subjects, groups and route",
  JSON.stringify(policy.subjects) === '["alice","bob"]' &&
    JSON.stringify(policy.groups) === '["contractors"]' &&
    policy.route === "api",
  JSON.stringify({ subjects: policy.subjects, groups: policy.groups, route: policy.route })
);
check(
  "and the posture requirement, with the off keys still sent as false",
  JSON.stringify(policy.require) ===
    '{"managed_device":true,"disk_encrypted":true,"mfa":false,"compliant":false}',
  JSON.stringify(policy.require)
);
check(
  "the posture prompt lists the accepted keys",
  asked[5].def === "managed_device, disk_encrypted" &&
    asked[5].message.indexOf("managed_device") !== -1,
  JSON.stringify(asked[5].def)
);

// Posture is the one field where a typo would make the rule *more* permissive,
// so an unrecognised key has to be caught here rather than dropped.
seed({
  routes: [],
  policies: [{ name: "p", effect: "allow", route: "", subjects: [], groups: [], require: {} }],
  revision: 4,
});
answers = ["p", "allow", "", "", "", "telepathy"];
vm.runInContext("promptPolicy()", ctx);
await flush();
check(
  "an unknown posture key is refused locally, never sent",
  requests.length === 0 && byId.get("status").textContent.indexOf("Unknown posture") !== -1,
  byId.get("status").textContent
);

seed({
  routes: [],
  policies: [{ name: "p", effect: "deny", route: "api", subjects: ["a"], groups: [], require: {} }],
  revision: 4,
});
answers = ["p", "maybe", "__default__", "__default__", "__default__", "__default__"];
vm.runInContext("promptPolicy()", ctx);
await flush();
check(
  "an effect that is neither allow nor deny is refused locally",
  requests.length === 0 && byId.get("status").textContent.indexOf("Effect must be") !== -1,
  byId.get("status").textContent
);

console.log(
  failures === 0
    ? "\nAll dashboard checks passed"
    : "\n" + failures + " dashboard check(s) FAILED"
);
process.exitCode = failures === 0 ? 0 : 1;