"use strict";
// Starts the real NodeGoat Express app (createApp) on 127.0.0.1 over the in-memory
// Mongo emulation, seeded like artifacts/db-reset.js. Isolated: no external network,
// no real database. Used only to capture evidence screenshots for the RGR.
const http = require("http");
const path = require("path");
const bcrypt = require("bcryptjs");
const { FakeDb } = require("../test/security/fake-db");

const FIXED = process.env.FIXED === "1";
const appPath = path.join(__dirname, "..", "app", "app.js");
const { createApp } = require(appPath);

const db = new FakeDb();

// seed three users as in artifacts/db-reset.js (synthetic data)
const users = [
  { _id: 1, userName: "admin", firstName: "Node Goat", lastName: "Admin", benefitStartDate: "2030-01-01", password: "Admin_123", isAdmin: true },
  { _id: 2, userName: "user1", firstName: "John", lastName: "Doe", benefitStartDate: "2030-01-01", password: "User1_123" },
  { _id: 3, userName: "user2", firstName: "Will", lastName: "Smith", benefitStartDate: "2030-01-01", password: "User2_123" }
];
const usersCol = db.collection("users");
users.forEach((u) => {
  const stored = Object.assign({}, u);
  if (FIXED) stored.password = bcrypt.hashSync(u.password, bcrypt.genSaltSync(10));
  usersCol.docs.push(stored);
});
// seed allocations and contributions per user
const alloc = db.collection("allocations");
const contrib = db.collection("contributions");
[[2, "John Doe"], [3, "Will Smith"], [1, "Node Goat Admin"]].forEach(([id]) => {
  alloc.docs.push({ userId: id, stocks: 30, funds: 40, bonds: 30, threshold: 1 });
  contrib.docs.push({ userId: id, preTax: 2, afterTax: 2, roth: 2 });
});

const app = createApp(db);
const port = Number(process.env.PORT || 4000);
http.createServer(app).listen(port, "127.0.0.1", () => {
  console.log(`[${FIXED ? "fixed" : "vulnerable"}] NodeGoat on http://127.0.0.1:${port}`);
});
