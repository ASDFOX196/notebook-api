var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// node_modules/uint8array-extras/index.js
var objectToString = Object.prototype.toString;
var uint8ArrayStringified = "[object Uint8Array]";
var arrayBufferStringified = "[object ArrayBuffer]";
function isType(value, typeConstructor, typeStringified) {
  if (!value) {
    return false;
  }
  if (value.constructor === typeConstructor) {
    return true;
  }
  return objectToString.call(value) === typeStringified;
}
__name(isType, "isType");
function isUint8Array(value) {
  return isType(value, Uint8Array, uint8ArrayStringified);
}
__name(isUint8Array, "isUint8Array");
function isArrayBuffer(value) {
  return isType(value, ArrayBuffer, arrayBufferStringified);
}
__name(isArrayBuffer, "isArrayBuffer");
function isUint8ArrayOrArrayBuffer(value) {
  return isUint8Array(value) || isArrayBuffer(value);
}
__name(isUint8ArrayOrArrayBuffer, "isUint8ArrayOrArrayBuffer");
function toUint8ArrayIfArrayBuffer(value) {
  return isArrayBuffer(value) ? new Uint8Array(value) : value;
}
__name(toUint8ArrayIfArrayBuffer, "toUint8ArrayIfArrayBuffer");
function assertUint8ArrayOrArrayBuffer(value) {
  if (!isUint8ArrayOrArrayBuffer(value)) {
    throw new TypeError(`Expected \`Uint8Array\` or \`ArrayBuffer\`, got \`${typeof value}\``);
  }
}
__name(assertUint8ArrayOrArrayBuffer, "assertUint8ArrayOrArrayBuffer");
function toUint8Array(value) {
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError(`Unsupported value, got \`${typeof value}\`.`);
}
__name(toUint8Array, "toUint8Array");
function concatUint8Arrays(arrays, totalLength) {
  if (arrays.length === 0) {
    return new Uint8Array(0);
  }
  totalLength ??= arrays.reduce((accumulator, currentValue) => accumulator + currentValue.byteLength, 0);
  const returnValue = new Uint8Array(totalLength);
  let offset = 0;
  for (let array of arrays) {
    assertUint8ArrayOrArrayBuffer(array);
    array = toUint8ArrayIfArrayBuffer(array);
    returnValue.set(array, offset);
    offset += array.length;
  }
  return returnValue;
}
__name(concatUint8Arrays, "concatUint8Arrays");
var cachedDecoders = {
  utf8: new globalThis.TextDecoder("utf8")
};
function assertString(value) {
  if (typeof value !== "string") {
    throw new TypeError(`Expected \`string\`, got \`${typeof value}\``);
  }
}
__name(assertString, "assertString");
var cachedEncoder = new globalThis.TextEncoder();
function stringToUint8Array(string) {
  assertString(string);
  return cachedEncoder.encode(string);
}
__name(stringToUint8Array, "stringToUint8Array");
function base64ToBase64Url(base64) {
  return base64.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
__name(base64ToBase64Url, "base64ToBase64Url");
function base64UrlToBase64(base64url) {
  const base64 = base64url.replaceAll("-", "+").replaceAll("_", "/");
  const padding = (4 - base64.length % 4) % 4;
  return base64 + "=".repeat(padding);
}
__name(base64UrlToBase64, "base64UrlToBase64");
var MAX_BLOCK_SIZE = 65535;
function uint8ArrayToBase64(array, { urlSafe = false } = {}) {
  assertUint8ArrayOrArrayBuffer(array);
  array = toUint8ArrayIfArrayBuffer(array);
  let base64 = "";
  for (let index = 0; index < array.length; index += MAX_BLOCK_SIZE) {
    const chunk = array.subarray(index, index + MAX_BLOCK_SIZE);
    base64 += globalThis.btoa(String.fromCodePoint.apply(void 0, chunk));
  }
  return urlSafe ? base64ToBase64Url(base64) : base64;
}
__name(uint8ArrayToBase64, "uint8ArrayToBase64");
function base64ToUint8Array(base64String) {
  assertString(base64String);
  return Uint8Array.from(globalThis.atob(base64UrlToBase64(base64String)), (x) => x.codePointAt(0));
}
__name(base64ToUint8Array, "base64ToUint8Array");
var byteToHexLookupTable = Array.from({ length: 256 }, (_, index) => index.toString(16).padStart(2, "0"));

// node_modules/@block65/webcrypto-web-push/dist/lib/utils.js
function encodeRecordSize(size) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, size);
  return bytes;
}
__name(encodeRecordSize, "encodeRecordSize");
function invariant(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}
__name(invariant, "invariant");

// node_modules/@block65/webcrypto-web-push/dist/lib/client-keys.js
async function deriveClientKeys(sub) {
  const bytes = base64ToUint8Array(sub.keys.p256dh);
  const authSecretBytes = base64ToUint8Array(sub.keys.auth);
  invariant(bytes.byteLength === 65 && bytes[0] === 4, "Subscription p256dh is not an uncompressed P-256 point");
  invariant(authSecretBytes.byteLength === 16, "Subscription auth secret is not 16 bytes");
  return {
    publicKeyBytes: bytes,
    publicKey: await crypto.subtle.importKey("raw", bytes, {
      name: "ECDH",
      namedCurve: "P-256"
    }, false, []),
    authSecretBytes
  };
}
__name(deriveClientKeys, "deriveClientKeys");

// node_modules/@block65/webcrypto-web-push/dist/lib/hkdf.js
function createHMAC(data) {
  const keyPromise = crypto.subtle.importKey("raw", data, {
    name: "HMAC",
    hash: "SHA-256"
  }, false, ["sign"]);
  return {
    hash: /* @__PURE__ */ __name(async (input) => {
      const k = await keyPromise;
      return crypto.subtle.sign("HMAC", k, input);
    }, "hash")
  };
}
__name(createHMAC, "createHMAC");
async function hkdf(salt, ikm) {
  const prkhPromise = createHMAC(salt).hash(ikm).then((prk) => createHMAC(prk));
  return {
    extract: /* @__PURE__ */ __name(async (info, len) => {
      const prkh = await prkhPromise;
      const blocks = await Array.from({ length: Math.ceil(len / 32) }, (_, i) => i).reduce(async (acc, i) => {
        const previous = await acc;
        const hash = await prkh.hash(new Uint8Array([...previous.at(-1) ?? [], ...info, i + 1]));
        return [...previous, new Uint8Array(hash)];
      }, Promise.resolve([]));
      return concatUint8Arrays(blocks).slice(0, len);
    }, "extract")
  };
}
__name(hkdf, "hkdf");

// node_modules/@block65/webcrypto-web-push/dist/lib/info.js
function createKeyInfo(clientPublic, serverPublic) {
  return new Uint8Array([
    ...stringToUint8Array("WebPush: info\0"),
    ...clientPublic,
    ...serverPublic
  ]);
}
__name(createKeyInfo, "createKeyInfo");
function createInfo(type) {
  return stringToUint8Array(`Content-Encoding: ${type}\0`);
}
__name(createInfo, "createInfo");

// node_modules/@block65/webcrypto-web-push/dist/lib/local-keys.js
async function generateLocalKeys() {
  const keyPair = await crypto.subtle.generateKey({
    name: "ECDH",
    namedCurve: "P-256"
  }, false, ["deriveBits"]);
  return {
    privateKey: keyPair.privateKey,
    publicKeyBytes: new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey))
  };
}
__name(generateLocalKeys, "generateLocalKeys");

// node_modules/@block65/webcrypto-web-push/dist/lib/salt.js
async function getSalt() {
  return crypto.getRandomValues(new Uint8Array(16));
}
__name(getSalt, "getSalt");

// node_modules/@block65/webcrypto-web-push/dist/lib/encrypt.js
var recordSize = 4096;
var headerSize = 21 + 65;
var maxPlaintextSize = recordSize - headerSize - 17;
async function encryptNotification(subscription, plaintext, options = {}) {
  invariant(plaintext.byteLength <= maxPlaintextSize, `Payload is ${plaintext.byteLength} bytes, the maximum is ${maxPlaintextSize}`);
  const clientKeys = await deriveClientKeys(subscription);
  const salt = await getSalt();
  const localKeys = await generateLocalKeys();
  const sharedSecret = await crypto.subtle.deriveBits({
    name: "ECDH",
    public: clientKeys.publicKey
  }, localKeys.privateKey, 256);
  const keyInfo = createKeyInfo(clientKeys.publicKeyBytes, localKeys.publicKeyBytes);
  const cekInfo = createInfo("aes128gcm");
  const nonceInfo = createInfo("nonce");
  const ikmHkdf = await hkdf(clientKeys.authSecretBytes, sharedSecret);
  const ikm = await ikmHkdf.extract(keyInfo, 32);
  const messageHkdf = await hkdf(salt, ikm);
  const cekBytes = await messageHkdf.extract(cekInfo, 16);
  const nonceBytes = await messageHkdf.extract(nonceInfo, 12);
  const cekCryptoKey = await crypto.subtle.importKey("raw", cekBytes, {
    name: "AES-GCM",
    length: 128
  }, false, ["encrypt"]);
  const padTo = options.pad ?? true ? maxPlaintextSize : plaintext.byteLength;
  const padded = new Uint8Array(padTo + 1);
  padded.set(plaintext);
  padded[plaintext.byteLength] = 2;
  const encrypted = await crypto.subtle.encrypt({
    name: "AES-GCM",
    iv: nonceBytes
  }, cekCryptoKey, padded);
  return new Uint8Array([
    ...salt,
    ...encodeRecordSize(recordSize),
    localKeys.publicKeyBytes.byteLength,
    ...localKeys.publicKeyBytes,
    ...new Uint8Array(encrypted)
  ]);
}
__name(encryptNotification, "encryptNotification");

// node_modules/@block65/webcrypto-web-push/dist/lib/base64.js
function encodeBase64Url(value) {
  return uint8ArrayToBase64(toUint8Array(value), { urlSafe: true });
}
__name(encodeBase64Url, "encodeBase64Url");
function objectToBase64Url(obj) {
  return encodeBase64Url(stringToUint8Array(JSON.stringify(obj)));
}
__name(objectToBase64Url, "objectToBase64Url");

// node_modules/@block65/webcrypto-web-push/dist/lib/jwt.js
async function sign(payload, key) {
  const headerStr = objectToBase64Url({
    typ: "JWT",
    alg: "ES256"
  });
  const payloadStr = objectToBase64Url({
    iat: Math.floor(Date.now() / 1e3),
    ...payload
  });
  const dataStr = `${headerStr}.${payloadStr}`;
  const signature = await crypto.subtle.sign({
    name: "ECDSA",
    hash: "SHA-256"
  }, key, stringToUint8Array(dataStr));
  return `${dataStr}.${encodeBase64Url(signature)}`;
}
__name(sign, "sign");

// node_modules/@block65/webcrypto-web-push/dist/lib/vapid.js
async function vapidHeaders(subscription, vapid) {
  invariant(vapid.subject, "Vapid subject is empty");
  invariant(vapid.privateKey, "Vapid private key is empty");
  invariant(vapid.publicKey, "Vapid public key is empty");
  const endpoint = new URL(subscription.endpoint);
  invariant(endpoint.protocol === "https:", `Subscription endpoint is not https: ${endpoint.protocol}`);
  const vapidPublicKeyBytes = base64ToUint8Array(vapid.publicKey);
  const publicKey = await crypto.subtle.importKey("jwk", {
    kty: "EC",
    crv: "P-256",
    x: encodeBase64Url(vapidPublicKeyBytes.slice(1, 33)),
    y: encodeBase64Url(vapidPublicKeyBytes.slice(33, 65)),
    d: vapid.privateKey
  }, {
    name: "ECDSA",
    namedCurve: "P-256"
  }, false, ["sign"]);
  const jwt = await sign({
    aud: endpoint.origin,
    exp: Math.floor(Date.now() / 1e3) + 12 * 60 * 60,
    sub: vapid.subject
  }, publicKey);
  return {
    headers: {
      authorization: `vapid t=${jwt}, k=${vapid.publicKey}`
    }
  };
}
__name(vapidHeaders, "vapidHeaders");

// node_modules/@block65/webcrypto-web-push/dist/lib/payload.js
async function buildPushPayload(message, subscription, vapid) {
  const { headers } = await vapidHeaders(subscription, vapid);
  const body = await encryptNotification(subscription, stringToUint8Array(
    // if its a primitive, convert to string, otherwise stringify
    typeof message.data === "string" || typeof message.data === "number" ? message.data.toString() : JSON.stringify(message.data)
  ));
  return {
    headers: {
      ...headers,
      ttl: (message.options?.ttl || 60).toString(),
      ...message.options?.urgency && {
        urgency: message.options.urgency
      },
      ...message.options?.topic && {
        topic: message.options.topic
      },
      "content-encoding": "aes128gcm",
      "content-length": body.byteLength.toString(),
      "content-type": "application/octet-stream"
    },
    method: "post",
    body
  };
}
__name(buildPushPayload, "buildPushPayload");

// src/index.js
var MAX_SCHEDULES = 500;
var MAX_BODY_BYTES = 256 * 1024;
var MAX_FUTURE_MS = 366 * 24 * 60 * 60 * 1e3;
var GENERIC_NOTIFICATION = {
  title: "\u8BB0\u4E8B\u672C\u63D0\u9192",
  body: "\u6709\u4E00\u6761\u5F85\u529E\u63D0\u9192\uFF0C\u8BF7\u6253\u5F00\u8BB0\u4E8B\u672C\u67E5\u770B\u3002"
};
function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  const headers = new Headers({
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  });
  if (origin === env.APP_ORIGIN) headers.set("Access-Control-Allow-Origin", origin);
  return headers;
}
__name(corsHeaders, "corsHeaders");
function jsonResponse(request, env, body, status = 200) {
  const headers = corsHeaders(request, env);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  return new Response(JSON.stringify(body), { status, headers });
}
__name(jsonResponse, "jsonResponse");
function isAllowedOrigin(request, env) {
  const origin = request.headers.get("Origin");
  return !origin || origin === env.APP_ORIGIN;
}
__name(isAllowedOrigin, "isAllowedOrigin");
function tokenMatches(request, env) {
  const expected = env.PUSH_API_TOKEN || "";
  const received = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!expected || received.length !== expected.length) return false;
  let mismatch = 0;
  for (let i = 0; i < expected.length; i++) mismatch |= expected.charCodeAt(i) ^ received.charCodeAt(i);
  return mismatch === 0;
}
__name(tokenMatches, "tokenMatches");
async function readJson(request) {
  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > MAX_BODY_BYTES) throw new Error("\u8BF7\u6C42\u5185\u5BB9\u8FC7\u5927");
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) throw new Error("\u8BF7\u6C42\u5185\u5BB9\u8FC7\u5927");
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("\u8BF7\u6C42 JSON \u683C\u5F0F\u4E0D\u6B63\u786E");
  }
}
__name(readJson, "readJson");
function allowedPushEndpoint(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== "https:") return false;
  const host = url.hostname.toLowerCase();
  return host === "fcm.googleapis.com" || host.endsWith(".fcm.googleapis.com") || host === "push.services.mozilla.com" || host.endsWith(".push.services.mozilla.com") || host === "web.push.apple.com" || host.endsWith(".push.apple.com") || host.endsWith(".notify.windows.com");
}
__name(allowedPushEndpoint, "allowedPushEndpoint");
async function subscriptionId(endpoint) {
  const bytes = new TextEncoder().encode(endpoint);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
__name(subscriptionId, "subscriptionId");
async function sendPush(subscription, reminderId, env) {
  const payload = await buildPushPayload({
    data: JSON.stringify({
      ...GENERIC_NOTIFICATION,
      tag: reminderId,
      url: `${env.APP_ORIGIN}/nongru-todo/`
    }),
    options: { ttl: 86400, urgency: "high" }
  }, {
    endpoint: subscription.endpoint,
    keys: { p256dh: subscription.p256dh, auth: subscription.auth }
  }, {
    subject: env.VAPID_SUBJECT,
    publicKey: env.VAPID_PUBLIC_KEY,
    privateKey: env.VAPID_PRIVATE_KEY
  });
  return fetch(subscription.endpoint, payload);
}
__name(sendPush, "sendPush");
async function handleRequest(request, env) {
  const url = new URL(request.url);if (url.pathname === '/api/upload' && request.method === 'POST') return handleR2Upload(request, env);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(request, env) });
  if (!isAllowedOrigin(request, env)) {
    return jsonResponse(request, env, { error: "\u6765\u6E90\u4E0D\u5141\u8BB8" }, 403);
  }
  if (request.method === "GET" && url.pathname === "/api/config") {
    if (!env.VAPID_PUBLIC_KEY || env.VAPID_PUBLIC_KEY.startsWith("REPLACE_")) {
      return jsonResponse(request, env, { error: "\u63A8\u9001\u670D\u52A1\u5668\u5C1A\u672A\u914D\u7F6E VAPID \u516C\u94A5" }, 503);
    }
    return jsonResponse(request, env, { vapidPublicKey: env.VAPID_PUBLIC_KEY });
  }
  if (!tokenMatches(request, env)) {
    return jsonResponse(request, env, { error: "\u63A8\u9001\u540E\u53F0\u5BC6\u94A5\u4E0D\u6B63\u786E" }, 401);
  }
  if (request.method === "GET" && url.pathname === "/api/status") {
    const [subscriptions, reminders] = await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS count FROM subscriptions").first(),
      env.DB.prepare("SELECT COUNT(*) AS count FROM reminders WHERE state = 'pending'").first()
    ]);
    return jsonResponse(request, env, {
      subscriptions: subscriptions.count,
      pendingReminders: reminders.count
    });
  }
  if (request.method === "POST" && url.pathname === "/api/subscribe") {
    const subscription = await readJson(request);
    if (!subscription || !allowedPushEndpoint(subscription.endpoint) || !subscription.keys || typeof subscription.keys.p256dh !== "string" || typeof subscription.keys.auth !== "string") {
      return jsonResponse(request, env, { error: "\u63A8\u9001\u8BA2\u9605\u4FE1\u606F\u65E0\u6548" }, 400);
    }
    const id = await subscriptionId(subscription.endpoint);
    const now = Date.now();
    await env.DB.prepare(
      `INSERT INTO subscriptions (id, endpoint, p256dh, auth, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(endpoint) DO UPDATE SET
         p256dh = excluded.p256dh,
         auth = excluded.auth,
         updated_at = excluded.updated_at`
    ).bind(id, subscription.endpoint, subscription.keys.p256dh, subscription.keys.auth, now, now).run();
    return jsonResponse(request, env, { ok: true });
  }
  if (request.method === "DELETE" && url.pathname === "/api/subscribe") {
    const body = await readJson(request);
    if (!body || typeof body.endpoint !== "string" || !allowedPushEndpoint(body.endpoint)) {
      return jsonResponse(request, env, { error: "\u63A8\u9001\u8BA2\u9605\u4FE1\u606F\u65E0\u6548" }, 400);
    }
    await env.DB.prepare("DELETE FROM subscriptions WHERE id = ?").bind(await subscriptionId(body.endpoint)).run();
    return jsonResponse(request, env, { ok: true });
  }
  if (request.method === "POST" && url.pathname === "/api/reminders") {
    const body = await readJson(request);
    if (!body || !Array.isArray(body.items) || body.items.length > MAX_SCHEDULES) {
      return jsonResponse(request, env, { error: `\u63D0\u9192\u6570\u91CF\u5FC5\u987B\u5728 0 \u5230 ${MAX_SCHEDULES} \u6761\u4E4B\u95F4` }, 400);
    }
    const now = Date.now();
    const uniqueItems = /* @__PURE__ */ new Map();
    for (const item of body.items) {
      if (!item || typeof item.id !== "string" || !/^[A-Za-z0-9:_-]{1,180}$/.test(item.id) || !Number.isSafeInteger(item.fireAt) || item.fireAt < now - 5 * 60 * 1e3 || item.fireAt > now + MAX_FUTURE_MS) {
        return jsonResponse(request, env, { error: "\u63D0\u9192\u9879\u76EE\u65E0\u6548\u6216\u65F6\u95F4\u8D85\u51FA\u5141\u8BB8\u8303\u56F4" }, 400);
      }
      uniqueItems.set(item.id, item.fireAt);
    }
    await env.DB.prepare("DELETE FROM reminders WHERE state IN ('pending', 'failed')").run();
    const statements = Array.from(uniqueItems, ([id, fireAt]) => env.DB.prepare(
      `INSERT INTO reminders (id, fire_at, state, attempts, retry_at, created_at, updated_at)
       VALUES (?, ?, 'pending', 0, 0, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         fire_at = excluded.fire_at,
         state = CASE WHEN reminders.state = 'sent' THEN 'sent' ELSE 'pending' END,
         attempts = CASE WHEN reminders.state = 'sent' THEN reminders.attempts ELSE 0 END,
         retry_at = 0,
         updated_at = excluded.updated_at`
    ).bind(id, fireAt, now, now));
    for (let i = 0; i < statements.length; i += 100) {
      await env.DB.batch(statements.slice(i, i + 100));
    }
    return jsonResponse(request, env, { ok: true, scheduled: uniqueItems.size });
  }
  if (request.method === "POST" && url.pathname === "/api/test") {
    const subscriptions = await env.DB.prepare(
      "SELECT id, endpoint, p256dh, auth FROM subscriptions"
    ).all();
    if (!subscriptions.results.length) {
      return jsonResponse(request, env, { error: "\u5C1A\u672A\u6CE8\u518C\u4EFB\u4F55\u8BBE\u5907\uFF0C\u8BF7\u5148\u5728\u624B\u673A\u4E0A\u542F\u7528\u63A8\u9001" }, 409);
    }
    const results = await Promise.all(subscriptions.results.map(async (subscription) => {
      try {
        const response = await sendPush(subscription, `test-${Date.now()}`, env);
        if (response.status === 404 || response.status === 410) {
          await env.DB.prepare("DELETE FROM subscriptions WHERE id = ?").bind(subscription.id).run();
        }
        return response.ok;
      } catch (error) {
        console.error("\u6D4B\u8BD5\u63A8\u9001\u5931\u8D25", subscription.id, error);
        return false;
      }
    }));
    if (!results.some(Boolean)) return jsonResponse(request, env, { error: "\u6240\u6709\u8BBE\u5907\u63A8\u9001\u5931\u8D25\uFF0C\u8BF7\u68C0\u67E5\u8BA2\u9605\u72B6\u6001" }, 502);
    return jsonResponse(request, env, { ok: true, sent: results.filter(Boolean).length });
  }
  return jsonResponse(request, env, { error: "\u63A5\u53E3\u4E0D\u5B58\u5728" }, 404);
}
__name(handleRequest, "handleRequest");
async function handleR2Upload(request, env) {
  try {
    if (!tokenMatches(request, env)) {
      return jsonResponse(request, env, { error: '推送后台密钥不正确' }, 401);
    }
    if (!env.R2_BUCKET) {
      return jsonResponse(request, env, { error: 'R2 bucket 未绑定（请在 Worker 设置里绑定 R2_BUCKET）' }, 500);
    }
    if (!env.R2_PUBLIC_URL) {
      return jsonResponse(request, env, { error: 'R2_PUBLIC_URL 未配置' }, 500);
    }
    let body;
    try {
      body = await request.json();
    } catch (e) {
      return jsonResponse(request, env, { error: '请求 JSON 格式不正确' }, 400);
    }
    const fileName = body && body.fileName;
    const base64 = body && body.base64;
    if (!fileName || !base64) {
      return jsonResponse(request, env, { error: '缺少 fileName 或 base64' }, 400);
    }
    const safeName = String(fileName).replace(/[^a-zA-Z0-9._-]/g, '_');
    const binaryStr = atob(base64);
    const bytes = new Uint8Array(binaryStr.length);
    for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i);
    await env.R2_BUCKET.put(safeName, bytes, { httpMetadata: { contentType: 'image/jpeg' } });
    const publicUrl = env.R2_PUBLIC_URL.replace(/\/+$/, '') + '/' + safeName;
    return jsonResponse(request, env, { url: publicUrl }, 200);
  } catch (e) {
    console.error('R2 上传失败', e);
    return jsonResponse(request, env, { error: e.message || 'upload failed' }, 500);
  }
}async function sendDueReminders(env) {
  const now = Date.now();
  await env.DB.prepare(
    `UPDATE reminders SET state = 'pending', retry_at = ?, updated_at = ?
     WHERE state = 'sending' AND updated_at < ?`
  ).bind(now, now, now - 2 * 60 * 1e3).run();
  await env.DB.prepare(
    "DELETE FROM reminders WHERE state IN ('sent', 'failed') AND updated_at < ?"
  ).bind(now - 30 * 24 * 60 * 60 * 1e3).run();
  const due = await env.DB.prepare(
    `SELECT id, attempts FROM reminders
     WHERE state = 'pending' AND fire_at <= ? AND retry_at <= ?
     ORDER BY fire_at LIMIT 25`
  ).bind(now, now).all();
  for (const reminder of due.results) {
    const claimed = await env.DB.prepare(
      `UPDATE reminders SET state = 'sending', updated_at = ?
       WHERE id = ? AND state = 'pending'`
    ).bind(now, reminder.id).run();
    if (!claimed.meta.changes) continue;
    const subscriptions = await env.DB.prepare(
      "SELECT id, endpoint, p256dh, auth FROM subscriptions"
    ).all();
    if (!subscriptions.results.length) {
      await env.DB.prepare(
        "UPDATE reminders SET state = 'failed', updated_at = ? WHERE id = ?"
      ).bind(now, reminder.id).run();
      continue;
    }
    let failed = false;
    for (const subscription of subscriptions.results) {
      try {
        const response = await sendPush(subscription, reminder.id, env);
        if (response.status === 404 || response.status === 410) {
          await env.DB.prepare("DELETE FROM subscriptions WHERE id = ?").bind(subscription.id).run();
        } else if (!response.ok) {
          failed = true;
          console.error("\u63A8\u9001\u670D\u52A1\u8FD4\u56DE\u9519\u8BEF", response.status, subscription.id);
        }
      } catch (error) {
        failed = true;
        console.error("\u53D1\u9001\u63A8\u9001\u5931\u8D25", subscription.id, error);
      }
    }
    const attempts = reminder.attempts + 1;
    if (failed && attempts < 4) {
      await env.DB.prepare(
        `UPDATE reminders SET state = 'pending', attempts = ?, retry_at = ?, updated_at = ?
         WHERE id = ?`
      ).bind(attempts, now + attempts * 60 * 1e3, now, reminder.id).run();
    } else {
      await env.DB.prepare(
        "UPDATE reminders SET state = ?, attempts = ?, updated_at = ? WHERE id = ?"
      ).bind(failed ? "failed" : "sent", attempts, now, reminder.id).run();
    }
  }
}
__name(sendDueReminders, "sendDueReminders");
var index_default = {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      console.error("\u63A8\u9001\u63A5\u53E3\u9519\u8BEF", error);
      return jsonResponse(request, env, { error: (error && error.message) || "\u63A8\u9001\u540E\u53F0\u6682\u65F6\u65E0\u6CD5\u5904\u7406\u8BF7\u6C42" }, 500);
    }
  },
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(sendDueReminders(env));
  }
};
export {
  index_default as default
};
//# sourceMappingURL=index.js.map
