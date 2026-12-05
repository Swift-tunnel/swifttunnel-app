import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { createSocket } from "node:dgram";
import { readFile } from "node:fs/promises";
import { isIPv4 } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";

const primary = "https://www.swifttunnel.net";
const backup = "https://connect-backup.realorbice.workers.dev";
const loginPath = "/api/auth/desktop/password";
const ticketPath = "/api/vpn/relay-ticket";
const releasePath = "/api/vpn/relay-release";
const version = "3.9.11";

const email = process.env.SWIFTTUNNEL_TEST_EMAIL;
const password = process.env.SWIFTTUNNEL_TEST_PASSWORD;
assert.ok(email && password, "The dedicated CI account is missing");
delete process.env.SWIFTTUNNEL_TEST_EMAIL;
delete process.env.SWIFTTUNNEL_TEST_PASSWORD;

const clientSource = await readFile("swifttunnel-core/src/auth/http_client.rs", "utf8");
const supabase = clientSource.match(/^const SUPABASE_URL: &str = "(https:\/\/[a-z]+\.supabase\.co)";$/m)?.[1];
const anonKey = clientSource.match(/^const SUPABASE_ANON_KEY: &str = "([\w.-]+)";$/m)?.[1];
assert.ok(supabase && anonKey, "App's public Supabase settings were not found");

async function request(label, url, { body, token, apikey } = {}) {
  let response;
  try {
    response = await fetch(url, {
      method: body === undefined ? "GET" : "POST",
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "error",
      signal: AbortSignal.timeout(12_000),
      headers: {
        accept: "application/json",
        "x-swifttunnel-version": version,
        ...(body === undefined ? {} : { "content-type": "application/json" }),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(apikey ? { apikey } : {}),
      },
    });
  } catch {
    throw new Error(`${label} request did not complete`);
  }

  assert.equal(response.status, 200, `${label} returned HTTP ${response.status}`);
  if (url.startsWith(backup)) {
    assert.ok(response.headers.get("cache-control")?.includes("no-store"), "Backup response was cacheable");
    assert.ok(!response.headers.has("set-cookie"), "Backup response contained a cookie");
  }
  return response.json().catch(() => { throw new Error(`${label} did not return JSON`); });
}

const directory = await request("Backup directory", backup + "/api/vpn/servers");
const relay = ["us-east-01", "us-central-03", "us-west-05"]
  .map(region => directory.servers.find(server => server.region === region))
  .find(server => server?.relay_available && !server.metered && !server.full);
assert.ok(relay && isIPv4(relay.ip) && Number.isInteger(relay.relay_port), "No available US canary relay");
console.log(`Testing ${relay.region} with the dedicated CI account.`);

const login = await request("Primary password sign-in", primary + loginPath, { body: { email, password } });
assert.ok(login.access_token && login.refresh_token, "Test sign-in did not return a session");

const sid = randomBytes(8);
const socket = createSocket("udp4");
const connectOutcome = new Promise((resolve, reject) => {
  socket.once("error", reject);
  socket.connect(relay.relay_port, relay.ip, () => {
    socket.removeListener("error", reject);
    resolve();
  });
});
await connectOutcome;

function exchange(frame, matches, timeoutMessage) {
  return new Promise((resolve, reject) => {
    function cleanUp() {
      clearTimeout(timer);
      socket.removeListener("message", onMessage);
      socket.removeListener("error", onError);
    }
    function onMessage(reply) {
      if (!reply.subarray(0, 8).equals(sid) || !matches(reply)) return;
      cleanUp();
      resolve(reply);
    }
    function onError() {
      cleanUp();
      reject(new Error("Canary relay socket failed"));
    }

    const timer = setTimeout(() => {
      cleanUp();
      reject(new Error(timeoutMessage));
    }, 4000);
    socket.on("message", onMessage);
    socket.once("error", onError);
    socket.send(frame, error => { if (error) onError(); });
  });
}

async function ticket(accessToken, label) {
  const result = await request(label, backup + ticketPath, {
    token: accessToken,
    body: {
      server_region: relay.region,
      session_id: sid.toString("hex"),
      request_id: randomUUID(),
    },
  });
  assert.ok(result.lease === true && result.token && Date.parse(result.expires_at) > Date.now(),
    "Origin did not grant a signed time-limited relay lease");
  return result;
}

async function authenticate(lease) {
  const body = Buffer.from(lease.token);
  assert.ok(body.length < 4096, "Relay ticket length was unexpected");
  const hello = Buffer.alloc(11);
  sid.copy(hello);
  hello[8] = 0xa1;
  hello.writeUInt16BE(body.length, 9);
  const received = await exchange(Buffer.concat([hello, body]), reply => reply.length >= 10 && reply[8] === 0xa2,
    "Timed out waiting for relay authorization");
  assert.equal(received[9], 0, `Relay rejected the signed ticket with status ${received[9]}`);
}

async function ping(sequence) {
  const frame = Buffer.alloc(21);
  sid.copy(frame);
  frame[8] = 0xa3;
  frame.writeUInt32BE(sequence, 9);
  frame.writeBigUInt64BE(BigInt(Math.round(performance.now())), 13);
  await exchange(frame, reply => reply.length === 29 && reply[8] === 0xa4
    && reply.subarray(9, 21).equals(frame.subarray(9, 21)), "Timed out waiting for relay PONG");
}

let accessToken = login.access_token;
let leased = false;
try {
  const initial = await ticket(accessToken, "Live backup initial ticket");
  leased = true;
  await authenticate(initial);
  await ping(1);
  console.log("Live Worker issued the first lease and the production relay accepted it.");

  const renewAt = performance.now() + 120_000;
  for (let sequence = 2; sequence <= 13; sequence++) {
    const nextPing = renewAt - (13 - sequence) * 10_000;
    await sleep(Math.max(0, nextPing - performance.now()));
    await ping(sequence);
  }

  const refresh = await request("Direct Supabase refresh", supabase + "/auth/v1/token?grant_type=refresh_token", {
    apikey: anonKey,
    body: { refresh_token: login.refresh_token },
  });
  assert.ok(refresh.access_token && refresh.access_token !== accessToken, "Refresh did not issue a new access token");
  accessToken = refresh.access_token;
  const renewal = await ticket(accessToken, "Live backup renewal after auth refresh");
  assert.ok(renewal.token !== initial.token && Date.parse(renewal.expires_at) > Date.parse(initial.expires_at),
    "Renewal did not extend the relay lease");
  await authenticate(renewal);
  await ping(14);
  console.log("The same UDP session accepted the renewed lease and returned a PONG after the access token refreshed.");
} finally {
  socket.close();
  if (leased) {
    const release = await request("Live backup release", backup + releasePath, { token: accessToken, body: {} });
    assert.equal(release.ok, true, "Origin did not acknowledge the backup release");
    console.log("The origin acknowledged release through the live Worker.");
  }
}
