// Mobile approval inbox (v1.2, PR24 #7170692122). Network ONLY to the pinned relay (CSP connect-src); no storage.
// The relay is an untrusted transport: offers are verified against the pinned executor key, approvals are produced
// only by the owner's registered PROD passkey (biometrics) and leave this page ONLY encrypted for the executor.
export const RELAY = "https://superia-v27-phase3-lab-api.onrender.com";
export const EXECUTOR_PUBKEY_B64U = "BKTCAFIO9V_NLoQM3ZioH2i6oShtLmdjoQwXnSWgI_GuZPZr4evfSpin9CmwY3BV8j0LQijf_tSMqrBGb6v1VSM";
export const REGISTERED_CREDENTIAL_ID_B64U = "FQiY7L9f26AgHgFb-qBeqrDAGCyYZMDlAUQ3tsAEMeg";
export const DOMAIN = "SUPERIA_V27_PRODUCTION_CODEPATCH_APPROVAL_V1\u0000";
export const STATEMENT_SCHEMA = "superia.v27.production.codepatch-approval-statement.v1";
export const ASSERTION_SCHEMA = "superia.v27.production.webauthn-assertion.v1";
export const OFFER_SCHEMA = "superia.v27.approval-relay-offer.v1";
export const INFO_PREFIX = "SUPERIA_V27_RELAY_ANSWER_V1";
const STATEMENT_KEYS = [
  "base_sha256", "credential_id_sha256", "expires_at", "git_commit", "git_repository",
  "issued_at", "job_id", "manifest_sha256", "nonce", "operation", "origin", "owner_id",
  "patch_sha256", "relative_path", "release_id", "rp_id", "schema", "scope_sha256", "target_id",
];
const OFFER_KEYS = ["credential_id_b64u", "expires_at", "job_id", "offer_id", "schema", "statement", "x_pub_b64u"];
const enc = new TextEncoder();
let session = null;

export function canonicalJson(obj) {
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) throw new Error("FLAT_OBJECT_REQUIRED");
  return "{" + Object.keys(obj).sort().map((k) => {
    const v = obj[k];
    if (typeof v === "string") { if (!/^[\x20-\x7e]*$/.test(v)) throw new Error("ASCII_ONLY"); }
    else if (!(typeof v === "number" && Number.isSafeInteger(v))) throw new Error("STRING_OR_INT_ONLY");
    return JSON.stringify(k) + ":" + JSON.stringify(v);
  }).join(",") + "}";
}

export function b64u(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64u(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]{1,8192}$/.test(text)) throw new Error("B64U_INVALID");
  const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4));
  const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  if (b64u(out) !== text) throw new Error("B64U_NOT_CANONICAL");
  return out;
}

async function sha256(bytes) { return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)); }
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");

export function parseStatement(text) {
  const s = JSON.parse(text);
  const keys = Object.keys(s).sort();
  if (keys.length !== STATEMENT_KEYS.length || keys.some((k, i) => k !== STATEMENT_KEYS[i])) throw new Error("STATEMENT_FIELDS");
  if (s.schema !== STATEMENT_SCHEMA) throw new Error("STATEMENT_SCHEMA");
  canonicalJson(s);
  return s;
}

export async function challengeB64u(statement) {
  return b64u(await sha256(enc.encode(DOMAIN + canonicalJson(statement))));
}

export async function verifyOffer(offer, sigB64u, now) {
  const keys = Object.keys(offer).sort();
  if (keys.length !== OFFER_KEYS.length || keys.some((k, i) => k !== OFFER_KEYS[i]) || offer.schema !== OFFER_SCHEMA) {
    throw new Error("OFFER_FIELDS");
  }
  const key = await crypto.subtle.importKey("raw", unb64u(EXECUTOR_PUBKEY_B64U), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, unb64u(sigB64u), enc.encode(canonicalJson(offer)));
  if (!ok) throw new Error("OFFER_NOT_SIGNED_BY_THE_EXECUTOR");
  const st = parseStatement(offer.statement);
  if (st.job_id !== offer.job_id) throw new Error("OFFER_JOB_MISMATCH");
  if (st.rp_id !== location.hostname || st.origin !== location.origin) throw new Error("OFFER_NOT_FOR_THIS_ORIGIN");
  if (!(now < offer.expires_at && st.issued_at <= now && now < st.expires_at)) throw new Error("OFFER_EXPIRED");
  if (offer.credential_id_b64u !== REGISTERED_CREDENTIAL_ID_B64U
      || hex(await sha256(unb64u(REGISTERED_CREDENTIAL_ID_B64U))) !== st.credential_id_sha256) {
    throw new Error("OFFER_NOT_FOR_THE_REGISTERED_PASSKEY");
  }
  return st;
}

export async function encryptAnswer(offer, statement, plain) {
  const salt = await sha256(enc.encode(canonicalJson(offer)));
  const info = enc.encode([INFO_PREFIX, offer.offer_id, offer.job_id, await challengeB64u(statement)].join("|"));
  const y = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const x = await crypto.subtle.importKey("raw", unb64u(offer.x_pub_b64u), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: x }, y.privateKey, 256);
  const hk = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, hk, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: info }, key, enc.encode(JSON.stringify(plain)));
  return { y_pub_b64u: b64u(await crypto.subtle.exportKey("raw", y.publicKey)), nonce_b64u: b64u(iv), ct_b64u: b64u(ct) };
}

function assertionJson(c) {
  const r = c.response;
  return { schema: ASSERTION_SCHEMA, credential_id_b64u: b64u(c.rawId), client_data_json_b64u: b64u(r.clientDataJSON),
           authenticator_data_b64u: b64u(r.authenticatorData), signature_b64u: b64u(r.signature) };
}

async function passkey(challengeBytes) {
  return navigator.credentials.get({ publicKey: {
    challenge: challengeBytes, rpId: location.hostname, userVerification: "required", timeout: 120000,
    allowCredentials: [{ type: "public-key", id: unb64u(REGISTERED_CREDENTIAL_ID_B64U) }] } });
}

async function call(method, path, body) {
  const headers = { "content-type": "application/json" };
  if (session) headers.authorization = "V27Session " + session;
  const r = await fetch(RELAY + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body),
                                         mode: "cors", credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer" });
  const data = r.status === 204 ? null : await r.json();
  if (!r.ok) throw new Error((data && data.error) || ("HTTP_" + r.status));
  return data;
}

function wire(doc) {
  const $ = (id) => doc.getElementById(id);
  const say = (t) => { $("status").textContent = t; };
  async function show() {
    const now = Math.floor(Date.now() / 1000);
    const { offers } = await call("GET", "/v27/relay/pending");
    $("list").replaceChildren();
    if (!offers.length) { say("Nenhuma aprovacao pendente."); return; }
    for (const { offer, sig } of offers) {
      const box = doc.createElement("section");
      const pre = doc.createElement("pre");
      let st;
      try { st = await verifyOffer(offer, sig, now); } catch (e) { pre.textContent = "IGNORADO: " + e.message; box.append(pre); $("list").append(box); continue; }
      pre.textContent = ["release: " + st.release_id, "alvo: " + st.target_id + " / " + st.relative_path,
        "commit: " + st.git_commit, "base -> patch: " + st.base_sha256.slice(0, 12) + " -> " + st.patch_sha256.slice(0, 12),
        "job: " + st.job_id, "expira: " + new Date(offer.expires_at * 1000).toLocaleTimeString()].join("\n");
      const yes = doc.createElement("button"); yes.type = "button"; yes.textContent = "Aprovar com passkey";
      const no = doc.createElement("button"); no.type = "button"; no.textContent = "Recusar";
      const send = async (plain) => {
        await call("POST", "/v27/relay/answer/" + offer.offer_id, await encryptAnswer(offer, st, plain));
        yes.disabled = no.disabled = true;
      };
      yes.addEventListener("click", async () => {
        try {
          const c = await passkey(unb64u(await challengeB64u(st)));
          await send({ decision: "APPROVE", assertion: assertionJson(c) });
          say("Aprovado: enviado cifrado ao executor.");
        } catch (e) { say("BLOQUEADO: " + e.message); }
      });
      no.addEventListener("click", async () => {
        try { await send({ decision: "REJECT" }); say("Recusado: enviado ao executor."); } catch (e) { say("BLOQUEADO: " + e.message); }
      });
      box.append(pre, yes, no);
      $("list").append(box);
    }
    say("Revise o escopo e decida.");
  }
  $("login").addEventListener("click", async () => {
    try {
      const g = await call("GET", "/v27/relay/login");
      const c = await passkey(unb64u(g.challenge_b64u));
      session = (await call("POST", "/v27/relay/login", { login_id: g.login_id, assertion: assertionJson(c) })).session;
      await show();
    } catch (e) { say("BLOQUEADO: " + e.message); }
  });
  $("refresh").addEventListener("click", () => show().catch((e) => say("BLOQUEADO: " + e.message)));
}

if (typeof document !== "undefined" && document.getElementById("login")) wire(document);
