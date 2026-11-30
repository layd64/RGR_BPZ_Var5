"use strict";

// Security regression tests for the RGR audit of OWASP NodeGoat.
// Each test reproduces one confirmed vulnerability through the real Express
// stack (routes, sessions, swig templates) on top of an in-memory database.
// On the vulnerable baseline every test FAILS; after the fixes every test PASSES.
// Run: npm run test:security   (node --test test/security)

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const http = require("http");
const { FakeDb } = require("./fake-db");
const { createApp } = require("../../app/app");

const PASSWORD = "Str0ngPassw0rd";
let db;
let server;
let base;

// ---- tiny HTTP client with a cookie jar ------------------------------------
const client = () => {
    let cookie = "";
    const request = async (method, path, form) => {
        const headers = { cookie };
        let body;
        if (form) {
            body = new URLSearchParams(form).toString();
            headers["content-type"] = "application/x-www-form-urlencoded";
        }
        const res = await fetch(base + path, { method, headers, body, redirect: "manual" });
        const set = res.headers.get("set-cookie");
        if (set) cookie = set.split(";")[0];
        return { status: res.status, location: res.headers.get("location"), text: await res.text() };
    };
    return {
        get: (p) => request("GET", p),
        post: (p, f) => request("POST", p, f),
        cookie: () => cookie
    };
};

const signup = async (c, userName, firstName) => {
    const r = await c.post("/signup", {
        userName, firstName, lastName: "Test", password: PASSWORD, verify: PASSWORD, email: ""
    });
    assert.equal(r.status, 200, `signup of ${userName} failed`);
    await new Promise((ok) => setTimeout(ok, 30)); // allocations are written asynchronously
};

const login = (c, userName, password) => c.post("/login", { userName, password });
const userDoc = (userName) => db.collection("users").docs.find((u) => u.userName === userName);

before(async () => {
    db = new FakeDb();
    const app = createApp(db);
    server = http.createServer(app);
    await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
    base = `http://127.0.0.1:${server.address().port}`;
    // two ordinary employees: alice (id 1) and bob (id 2)
    await signup(client(), "alice", "Alice");
    await signup(client(), "bob", "Bob");
});

after(() => server.close());

// V1 — CWE-95 Server-side JavaScript injection via eval() in /contributions
test("V1: contribution fields are not evaluated as JavaScript", async () => {
    const c = client();
    await login(c, "alice", PASSWORD);
    delete global.__rgrInjected;
    const r = await c.post("/contributions", {
        preTax: "(global.__rgrInjected = 1, 1)", afterTax: "1", roth: "1"
    });
    assert.equal(global.__rgrInjected, undefined, "payload was executed on the server");
    assert.equal(r.status, 200);
});

// V2 — CWE-943 NoSQL ($where) injection via ?threshold= in /allocations
test("V2: threshold cannot inject into the $where query", async () => {
    const c = client();
    await login(c, "alice", PASSWORD);
    const payload = encodeURIComponent("0'; return true; var x='");
    const r = await c.get(`/allocations/1?threshold=${payload}`);
    assert.ok(!r.text.includes("Bob"), "other users' allocations were returned");
    const where = db.collection("allocations").findCalls
        .map((q) => q.$where).filter(Boolean).pop() || "";
    assert.ok(!where.includes("return true"), "user input reached the $where expression");
});

// V3 — CWE-639 IDOR: /allocations/:userId trusts the URL instead of the session
test("V3: a user cannot read another user's allocations by changing the id", async () => {
    const c = client();
    await login(c, "alice", PASSWORD);
    const r = await c.get("/allocations/2");
    assert.ok(!r.text.includes("Bob"), "Bob's allocations were shown to Alice");
});

// V4 — CWE-285 Missing function-level access control on /benefits
test("V4: non-admin users cannot open or change /benefits", async () => {
    const c = client();
    await login(c, "alice", PASSWORD);
    const view = await c.get("/benefits");
    assert.notEqual(view.status, 200, "non-admin got the admin benefits page");
    const before = userDoc("bob").benefitStartDate;
    await c.post("/benefits", { userId: "2", benefitStartDate: "2000-01-01" });
    assert.equal(userDoc("bob").benefitStartDate, before, "non-admin changed benefits");
});

// V5 — CWE-79 Stored XSS: profile fields rendered without escaping
test("V5: profile first name is HTML-escaped when rendered", async () => {
    const c = client();
    await login(c, "bob", PASSWORD);
    const xss = "<script>alert(1)</script>";
    await c.post("/profile", {
        firstName: xss, lastName: "Test", ssn: "", dob: "", address: "",
        bankAcc: "", bankRouting: "123456#"
    });
    const r = await c.get("/dashboard");
    assert.ok(!r.text.includes(xss), "script tag rendered verbatim");
    assert.ok(r.text.includes("&lt;script&gt;"), "value should be present but escaped");
});

// V6 — CWE-601 Open redirect in /learn?url=
test("V6: /learn does not redirect to arbitrary external hosts", async () => {
    const c = client();
    await login(c, "alice", PASSWORD);
    const r = await c.get("/learn?url=" + encodeURIComponent("https://evil.example/phish"));
    assert.ok(!(r.location || "").includes("evil.example"), `redirected to ${r.location}`);
});

// V7 — CWE-918 SSRF in /research?url=&symbol=
test("V7: /research cannot be pointed at internal addresses", async () => {
    let hits = 0;
    const canary = http.createServer((req, res) => { hits += 1; res.end("INTERNAL-SECRET"); });
    await new Promise((ok) => canary.listen(0, "127.0.0.1", ok));
    try {
        const c = client();
        await login(c, "alice", PASSWORD);
        const internal = `http://127.0.0.1:${canary.address().port}/admin?x=`;
        const r = await c.get(`/research?symbol=AAPL&url=${encodeURIComponent(internal)}`);
        assert.equal(hits, 0, "server made a request to an attacker-chosen internal URL");
        assert.ok(!r.text.includes("INTERNAL-SECRET"));
    } finally {
        canary.close();
    }
});

// V8 — CWE-256 / CWE-204 / CWE-384 broken authentication
test("V8a: passwords are not stored in plaintext", () => {
    assert.notEqual(userDoc("alice").password, PASSWORD);
});

test("V8b: login errors do not reveal whether the user exists", async () => {
    const unknown = await login(client(), "nosuchuser", "whatever1A");
    const wrongPw = await login(client(), "alice", "wrongPassw0rd");
    const msg = (t) => (t.match(/alert-danger">[\s\S]*?<\/button>([\s\S]*?)<\/div>/) || [])[1];
    assert.ok(msg(unknown.text), "error message expected");
    assert.equal(msg(unknown.text).trim(), msg(wrongPw.text).trim());
});

test("V8c: session id is regenerated on login (no session fixation)", async () => {
    const c = client();
    await c.get("/login");
    const pre = c.cookie();
    await login(c, "alice", PASSWORD);
    assert.ok(pre, "a pre-login session cookie is issued");
    assert.notEqual(c.cookie(), pre, "session id was not rotated after login");
});

// V9 — CWE-1333 ReDoS in the bankRouting validation regex of /profile
test("V9: crafted bankRouting value does not block the event loop", async () => {
    const c = client();
    await login(c, "alice", PASSWORD);
    const started = Date.now();
    await c.post("/profile", {
        firstName: "Alice", lastName: "Test", ssn: "", dob: "", address: "",
        bankAcc: "", bankRouting: "1".repeat(27) + "!"
    });
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 300, `request took ${elapsed} ms (catastrophic backtracking)`);
});

// ---- functional checks: the fixes must not break legitimate use -------------
test("F1: a user still sees their own allocations", async () => {
    const c = client();
    await login(c, "alice", PASSWORD);
    const r = await c.get("/allocations/1");
    assert.equal(r.status, 200);
    assert.ok(r.text.includes("Alice"));
});

test("F2: valid contribution percentages are accepted", async () => {
    const c = client();
    await login(c, "alice", PASSWORD);
    const r = await c.post("/contributions", { preTax: "5", afterTax: "5", roth: "5" });
    assert.equal(r.status, 200);
    assert.ok(r.text.includes("Contributions updated successfully"));
});

test("F3: allowed learning resources are still redirected", async () => {
    const c = client();
    await login(c, "alice", PASSWORD);
    const url = "https://www.khanacademy.org/economics-finance-domain";
    const r = await c.get("/learn?url=" + encodeURIComponent(url));
    assert.equal(r.status, 302);
    assert.equal(r.location, url);
});

test("F4: correct credentials still log the user in", async () => {
    const r = await login(client(), "alice", PASSWORD);
    assert.equal(r.status, 302);
    assert.equal(r.location, "/dashboard");
});
