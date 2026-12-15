// DELIBERATELY VULNERABLE Node.js/JS sample for TrustPatch demos/tests. NEVER deploy.
const crypto = require("crypto");
const { exec } = require("child_process");
const https = require("https");
const fs = require("fs");

const API_KEY = "tp_demo_secret_key_9988776655";

function findUser(db, name) {
  const query = "SELECT * FROM users WHERE name = '" + name + "'";
  return db.query(query);
}

function runPing(host, res) {
  exec("ping -c 1 " + host, (err, stdout) => res.send(stdout));
}

function calculate(expr) {
  return eval(expr);
}

function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

function makeResetToken() {
  return Math.random().toString(36).slice(2);
}

function renderBanner(el, username) {
  el.innerHTML = "Welcome " + username;
}

function fetchExternal(url) {
  return https.get(url, { rejectUnauthorized: false });
}

function readUserFile(name) {
  return fs.readFileSync("/var/app/files/" + name, "utf8");
}
