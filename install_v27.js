// Install approval page (v1.5 candidate = v1.4 + offer-sync, PR24 #7292998216: auto-refresh, countdown, approve only with a useful window). STAGING: not published. Network ONLY to the pinned relay
// (CSP connect-src); no storage. Shows ONLY executor-signed offers whose statement is an install-approval statement
// (own domain, never a code-patch approval); the owner's registered PROD passkey signs the exact statement and the
// answer leaves this page ONLY encrypted for the executor. Approving here does not install anything by itself: the
// executor still verifies the assertion and needs an available, authorized installation channel.
export const RELAY = "https://superia-v27-phase3-lab-api.onrender.com";
export const EXECUTOR_PUBKEY_B64U = "BKTCAFIO9V_NLoQM3ZioH2i6oShtLmdjoQwXnSWgI_GuZPZr4evfSpin9CmwY3BV8j0LQijf_tSMqrBGb6v1VSM";
export const REGISTERED_CREDENTIAL_ID_B64U = "FQiY7L9f26AgHgFb-qBeqrDAGCyYZMDlAUQ3tsAEMeg";
export const INSTALL_DOMAIN = "SUPERIA_V27_PINNED_INSTALL_APPROVAL_V1\u0000";
export const STATEMENT_SCHEMA = "superia.v27.pinned-install-approval-statement.v1";
export const CAPABILITY = "v27_pinned_commit_install";
export const REPOSITORY = "almir660401/superia-aia-external-lab-";
export const BRANCH = "feat/p0-v27-phase3-staging-claude-20261123";
export const ASSERTION_SCHEMA = "superia.v27.production.webauthn-assertion.v1";
export const OFFER_SCHEMA = "superia.v27.approval-relay-offer.v1";
export const INFO_PREFIX = "SUPERIA_V27_RELAY_ANSWER_V1";
export const MAX_TTL = 3600;
// offer-sync (PR24 #7292998216): never ask for biometrics without a live offer with a useful window
export const MIN_APPROVE_S = 45;
export const REFRESH_MS = 5000;
export function remainingSeconds(st, offer, now) { return Math.min(st.expires_at, offer.expires_at) - now; }
export function approvable(st, offer, now, min = MIN_APPROVE_S) { return remainingSeconds(st, offer, now) >= min; }
const STATEMENT_KEYS = [
  "branch", "capability", "commit", "credential_id_sha256", "expires_at", "git_repository", "installer_blob",
  "installer_sha256", "issued_at", "manifest_sha256", "nonce", "origin", "owner_id", "request_id", "rp_id", "schema",
];
const OFFER_KEYS = ["credential_id_b64u", "expires_at", "job_id", "offer_id", "schema", "statement", "x_pub_b64u"];
const HEX = { commit: 40, installer_blob: 40, manifest_sha256: 64, installer_sha256: 64, credential_id_sha256: 64,
              request_id: 32, nonce: 32 };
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

export function parseInstallStatement(text) {
  const s = JSON.parse(text);
  const keys = Object.keys(s).sort();
  if (keys.length !== STATEMENT_KEYS.length || keys.some((k, i) => k !== STATEMENT_KEYS[i])) throw new Error("NOT_AN_INSTALL_STATEMENT");
  if (s.schema !== STATEMENT_SCHEMA || s.capability !== CAPABILITY || s.git_repository !== REPOSITORY || s.branch !== BRANCH) {
    throw new Error("INSTALL_STATEMENT_SCOPE");
  }
  for (const [k, n] of Object.entries(HEX)) {
    if (typeof s[k] !== "string" || !new RegExp("^[0-9a-f]{" + n + "}$").test(s[k])) throw new Error("INSTALL_STATEMENT_" + k.toUpperCase());
  }
  if (!(Number.isSafeInteger(s.issued_at) && Number.isSafeInteger(s.expires_at)
        && s.expires_at - s.issued_at > 0 && s.expires_at - s.issued_at <= MAX_TTL)) throw new Error("INSTALL_STATEMENT_TTL");
  canonicalJson(s);
  return s;
}

export async function installChallengeB64u(statement) {
  return b64u(await sha256(enc.encode(INSTALL_DOMAIN + canonicalJson(statement))));
}

export async function verifyInstallOffer(offer, sigB64u, now, loc = location) {
  const keys = Object.keys(offer).sort();
  if (keys.length !== OFFER_KEYS.length || keys.some((k, i) => k !== OFFER_KEYS[i]) || offer.schema !== OFFER_SCHEMA) {
    throw new Error("OFFER_FIELDS");
  }
  const key = await crypto.subtle.importKey("raw", unb64u(EXECUTOR_PUBKEY_B64U), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, unb64u(sigB64u), enc.encode(canonicalJson(offer)));
  if (!ok) throw new Error("OFFER_NOT_SIGNED_BY_THE_EXECUTOR");
  const st = parseInstallStatement(offer.statement);
  if (st.request_id !== offer.job_id) throw new Error("OFFER_REQUEST_MISMATCH");
  if (st.rp_id !== loc.hostname || st.origin !== loc.origin) throw new Error("OFFER_NOT_FOR_THIS_ORIGIN");
  if (!(now < offer.expires_at && st.issued_at <= now && now < st.expires_at)) throw new Error("OFFER_EXPIRED");
  if (offer.credential_id_b64u !== REGISTERED_CREDENTIAL_ID_B64U
      || hex(await sha256(unb64u(REGISTERED_CREDENTIAL_ID_B64U))) !== st.credential_id_sha256) {
    throw new Error("OFFER_NOT_FOR_THE_REGISTERED_PASSKEY");
  }
  return st;
}

export async function encryptInstallAnswer(offer, statement, plain) {
  const salt = await sha256(enc.encode(canonicalJson(offer)));
  const info = enc.encode([INFO_PREFIX, offer.offer_id, offer.job_id, await installChallengeB64u(statement)].join("|"));
  const y = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const x = await crypto.subtle.importKey("raw", unb64u(offer.x_pub_b64u), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: x }, y.privateKey, 256);
  const hk = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, hk, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: info }, key, enc.encode(JSON.stringify(plain)));
  return { y_pub_b64u: b64u(await crypto.subtle.exportKey("raw", y.publicKey)), nonce_b64u: b64u(iv), ct_b64u: b64u(ct) };
}

export function summary(st, offer) {
  return ["INSTALACAO do commit exato (somente fast-forward na branch fixada)",
    "commit: " + st.commit, "manifesto (SHA-256): " + st.manifest_sha256,
    "instalador blob: " + st.installer_blob, "instalador SHA-256: " + st.installer_sha256,
    "pedido: " + st.request_id, "expira: " + new Date(Math.min(st.expires_at, offer.expires_at) * 1000).toLocaleTimeString()
      + " (restam " + Math.max(0, remainingSeconds(st, offer, Math.floor(Date.now() / 1000))) + " s)",
    "Confira commit e manifesto com o pacote de decisao publicado antes de aprovar.",
    "Aprovar NAO instala sozinho: depende do canal de instalacao autorizado."].join("\n");
}

function assertionJson(c) {
  const r = c.response;
  return { schema: ASSERTION_SCHEMA, credential_id_b64u: b64u(c.rawId), client_data_json_b64u: b64u(r.clientDataJSON),
           authenticator_data_b64u: b64u(r.authenticatorData), signature_b64u: b64u(r.signature) };
}

// v1.4 delta (PR24 #7264487211): explicit cross-device mode for the notebook -> phone QR flow (Samsung biometrics).
// ONLY client hints change: hints ["hybrid"] (Chrome 129+ prioritises the QR/cross-device UI; other browsers may ignore
// it) and transports ["hybrid"] on the SAME registered credential id. Challenge, rpId, userVerification "required",
// allowCredentials (exactly the registered id) and every server-side verification are unchanged. No new credential.
let mode = "this_device";
export function passkeyOptions(challengeBytes, via, rpId, credentialIdB64u = REGISTERED_CREDENTIAL_ID_B64U) {
  if (via !== "this_device" && via !== "phone_qr") throw new Error("PASSKEY_MODE_INVALID");
  const cred = { type: "public-key", id: unb64u(credentialIdB64u) };
  const o = { challenge: challengeBytes, rpId, userVerification: "required", allowCredentials: [cred],
              timeout: via === "phone_qr" ? 180000 : 120000 };
  if (via === "phone_qr") { cred.transports = ["hybrid"]; o.hints = ["hybrid"]; }
  return o;
}

async function passkey(challengeBytes) {
  return navigator.credentials.get({ publicKey: passkeyOptions(challengeBytes, mode, location.hostname) });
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
  let busy = false, timer = null;                                   // no re-render while a gesture is in progress
  async function show() {
    if (busy) return;
    const now = Math.floor(Date.now() / 1000);
    const { offers } = await call("GET", "/v27/relay/pending");
    $("list").replaceChildren();
    let shown = 0;
    for (const { offer, sig } of offers) {
      let st;
      try { st = await verifyInstallOffer(offer, sig, now); } catch (e) { continue; }   // not an install offer: inbox page
      shown += 1;
      const box = doc.createElement("section");
      const pre = doc.createElement("pre");
      pre.textContent = summary(st, offer);
      const yes = doc.createElement("button"); yes.type = "button"; yes.textContent = "Aprovar instalacao com passkey";
      if (!approvable(st, offer, now)) { yes.disabled = true; yes.textContent = "Janela insuficiente: aguarde nova oferta"; }
      const no = doc.createElement("button"); no.type = "button"; no.textContent = "Recusar";
      const send = async (plain) => {
        await call("POST", "/v27/relay/answer/" + offer.offer_id, await encryptInstallAnswer(offer, st, plain));
        yes.disabled = no.disabled = true;
      };
      yes.addEventListener("click", async () => {
        busy = true;
        try {
          if (!approvable(st, offer, Math.floor(Date.now() / 1000))) throw new Error("JANELA_INSUFICIENTE");
          const c = await passkey(unb64u(await installChallengeB64u(st)));
          await send({ decision: "APPROVE", assertion: assertionJson(c) });
          say("Aprovado: enviado cifrado ao executor (a instalacao ainda depende do canal autorizado).");
        } catch (e) { say("BLOQUEADO: " + e.message); } finally { busy = false; }
      });
      no.addEventListener("click", async () => {
        try { await send({ decision: "REJECT" }); say("Recusado: enviado ao executor."); } catch (e) { say("BLOQUEADO: " + e.message); }
      });
      box.append(pre, yes, no);
      $("list").append(box);
    }
    say(shown ? "Revise commit, manifesto e tempo restante e decida."
              : "Aguardando oferta verificada (atualiza a cada 5 s). Nao use a biometria antes de o cartao aparecer.");
  }
  const login = (via) => async () => {
    mode = via;                                      // the approval below uses the same mode as the login
    say(via === "phone_qr" ? "Escolha o celular / QR code na janela do navegador e confirme a biometria no celular." : "-");
    try {
      const g = await call("GET", "/v27/relay/login");
      const c = await passkey(unb64u(g.challenge_b64u));
      session = (await call("POST", "/v27/relay/login", { login_id: g.login_id, assertion: assertionJson(c) })).session;
      await show();
      const until = Date.now() + 600000;                              // relay session lifetime
      if (timer) clearInterval(timer);
      timer = setInterval(() => { if (Date.now() > until) { clearInterval(timer); say("Sessao expirada: entre de novo."); return; }
                                  show().catch((e) => say("BLOQUEADO: " + e.message)); }, REFRESH_MS);
    } catch (e) { say("BLOQUEADO: " + e.message); }
  };
  $("install-login").addEventListener("click", login("this_device"));
  $("install-login-qr").addEventListener("click", login("phone_qr"));
  $("install-refresh").addEventListener("click", () => show().catch((e) => say("BLOQUEADO: " + e.message)));
}

if (typeof document !== "undefined" && document.getElementById("install-login")) wire(document);
