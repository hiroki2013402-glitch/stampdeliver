// スタンプマーケットの画像サーバー（Cloudflare Workers + D1）
//
// ・画像は保存のときに AES-GCM で暗号化する。パックごとに鍵（pack key）を作り、
//   鍵は MASTER_KEY で包んで D1 に保存する。画像ごとに乱数の IV を使い、
//   AAD に「パックID/画像ID」を入れて、画像の差し替え・入れ替えを検出する。
// ・公開の経路（一覧・暗号化されたバンドル）は CDN に長くキャッシュしてよい（鍵がないと読めないため）。
// ・鍵を渡す経路（/v1/internal/...）は、ソラチャットのサーバーだけが呼べる（INTERNAL_TOKEN）。
//   購入や「送られた人かどうか」の確認はソラチャットのサーバーが行う。

export interface Env {
  STAMP_DB: D1Database;
  MASTER_KEY: string;
  INTERNAL_TOKEN: string;
  ALLOWED_ORIGIN: string;
}

const MAX_ITEMS = 20;
const MAX_IMAGE_BYTES = 300 * 1024; // 1画像 300KB まで（アプリ側で縮めてから送る）
const MAX_PRICE = 10000;
const MAX_PREVIEW_BYTES = 80 * 1024; // 見本（暗号化しない小さい画像）は 80KB まで
const MIMES = new Set(["image/webp", "image/png", "image/jpeg", "image/gif"]);
const PACK_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ITEM_ID = /^[a-z0-9_-]{1,40}$/;

class HttpError extends Error {
  constructor(
    public status: number,
    message: string
  ) {
    super(message);
  }
}

// ---- 小さな補助 ----

const json = (data: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers }
  });

const corsHeaders = (env: Env) => ({
  "access-control-allow-origin": env.ALLOWED_ORIGIN,
  "access-control-allow-headers": "content-type",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  vary: "Origin"
});

function toBase64(bytes: Uint8Array): string {
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(text);
}

function fromBase64(text: string): Uint8Array {
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

// D1 から読んだ BLOB の形は、実行環境によって違う（ArrayBuffer・バイト配列）。どちらでも同じバイト列にする
const bytesOf = (value: unknown): Uint8Array => {
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (Array.isArray(value)) return Uint8Array.from(value as number[]);
  throw new HttpError(500, "保存データの形式が違います。");
};

// 定数時間で比べる（合言葉の比較で時間差から中身を推測されないように）
function sameSecret(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const x = enc.encode(a);
  const y = enc.encode(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

function requireInternal(req: Request, env: Env) {
  const header = req.headers.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!env.INTERNAL_TOKEN || !token || !sameSecret(token, env.INTERNAL_TOKEN)) {
    throw new HttpError(401, "許可されていない呼び出しです。");
  }
}

// ---- 暗号 ----

async function masterKey(env: Env): Promise<CryptoKey> {
  if (!env.MASTER_KEY) throw new HttpError(500, "MASTER_KEY が設定されていません。");
  return crypto.subtle.importKey("raw", fromBase64(env.MASTER_KEY), "AES-GCM", false, ["encrypt", "decrypt"]);
}

// パックの鍵を MASTER_KEY で包む（保存用）。先頭12バイトが IV
async function wrapPackKey(env: Env, rawKey: Uint8Array): Promise<ArrayBuffer> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await masterKey(env), rawKey);
  const out = new Uint8Array(12 + sealed.byteLength);
  out.set(iv, 0);
  out.set(new Uint8Array(sealed), 12);
  return out.buffer;
}

async function unwrapPackKey(env: Env, wrapped: unknown): Promise<Uint8Array> {
  const blob = bytesOf(wrapped);
  const opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12) }, await masterKey(env), blob.slice(12));
  return new Uint8Array(opened);
}

const aad = (packId: string, itemId: string) => new TextEncoder().encode(`${packId}/${itemId}`);

// ---- 入力の確認 ----

type CreateBody = {
  id: string;
  name: string;
  price: number;
  sellerId: string;
  sellerName: string;
  description?: string;
  items: { id: string; name: string; mime: string; data: string; preview?: string }[];
};

function readCreateBody(raw: unknown): CreateBody {
  const body = raw as Partial<CreateBody> | null;
  if (!body || typeof body !== "object") throw new HttpError(400, "内容が正しくありません。");
  const { id, name, price, sellerId, sellerName, items } = body;
  if (typeof id !== "string" || !PACK_ID.test(id)) throw new HttpError(400, "パックのIDが正しくありません。");
  if (typeof name !== "string" || name.trim().length < 1 || name.length > 40) throw new HttpError(400, "名前は1〜40文字で入力してください。");
  if (!Number.isInteger(price) || (price as number) < 0 || (price as number) > MAX_PRICE) throw new HttpError(400, "価格が正しくありません。");
  if (typeof sellerId !== "string" || sellerId.length < 1 || sellerId.length > 64) throw new HttpError(400, "販売者が正しくありません。");
  if (typeof sellerName !== "string" || sellerName.length < 1 || sellerName.length > 60) throw new HttpError(400, "販売者の名前が正しくありません。");
  if (body.description !== undefined && (typeof body.description !== "string" || body.description.length > 500)) throw new HttpError(400, "紹介文は500文字までです。");
  if (!Array.isArray(items) || items.length < 1 || items.length > MAX_ITEMS) throw new HttpError(400, `画像は1〜${MAX_ITEMS}枚で送ってください。`);
  const seen = new Set<string>();
  for (const item of items) {
    if (!item || typeof item.id !== "string" || !ITEM_ID.test(item.id) || seen.has(item.id)) throw new HttpError(400, "画像のIDが正しくありません。");
    seen.add(item.id);
    if (typeof item.name !== "string" || item.name.trim().length < 1 || item.name.length > 20) throw new HttpError(400, "画像の名前が正しくありません。");
    if (!MIMES.has(item.mime)) throw new HttpError(400, "画像の形式は WebP・PNG・JPEG・GIF のどれかにしてください。");
    if (typeof item.data !== "string" || item.data.length === 0) throw new HttpError(400, "画像のデータがありません。");
    if (item.preview !== undefined && (typeof item.preview !== "string" || Math.floor((item.preview.length * 3) / 4) > MAX_PREVIEW_BYTES + 4)) {
      throw new HttpError(400, "見本画像が大きすぎます（80KB まで）。");
    }
    // base64 の長さから、元の大きさが 300KB を超えないことを先に確かめる
    if (Math.floor((item.data.length * 3) / 4) > MAX_IMAGE_BYTES + 4) throw new HttpError(413, "画像が大きすぎます（1枚 300KB まで）。");
  }
  return body as CreateBody;
}

// ---- 処理 ----

async function createPack(req: Request, env: Env): Promise<Response> {
  requireInternal(req, env);
  const body = readCreateBody(await req.json().catch(() => null));

  const exists = await env.STAMP_DB.prepare("SELECT id FROM stamp_packs WHERE id = ?").bind(body.id).first();
  if (exists) throw new HttpError(409, "このパックは登録済みです。");

  // パックごとに新しい鍵を作る
  const rawKey = crypto.getRandomValues(new Uint8Array(32)); // AES-256 の鍵（32バイト）
  const packKey = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt"]);
  const wrapped = await wrapPackKey(env, rawKey);

  const statements = [
    env.STAMP_DB.prepare(
      "INSERT INTO stamp_packs (id, name, description, price, seller_id, seller_name, version, key_wrapped, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)"
    ).bind(body.id, body.name.trim(), (body.description ?? "").trim(), body.price, body.sellerId, body.sellerName.trim(), wrapped, new Date().toISOString())
  ];

  for (const [position, item] of body.items.entries()) {
    const plain = fromBase64(item.data);
    if (plain.byteLength > MAX_IMAGE_BYTES) throw new HttpError(413, "画像が大きすぎます（1枚 300KB まで）。");
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(body.id, item.id) }, packKey, plain);
    // 見本は暗号化しない（一覧で誰にでも見せる小さい画像）
    const preview = item.preview ? fromBase64(item.preview).buffer : null;
    statements.push(
      env.STAMP_DB.prepare(
        "INSERT INTO stamp_items (pack_id, item_id, position, name, mime, iv, data, preview) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
      ).bind(body.id, item.id, position, item.name.trim(), item.mime, iv.buffer, sealed, preview)
    );
  }
  // 1回の batch は一括で入る（途中で失敗したら全部取り消される）
  await env.STAMP_DB.batch(statements);
  return json({ id: body.id, version: 1 }, 201);
}

async function packRows(env: Env, where: string, bind: unknown[] = []) {
  const packs = await env.STAMP_DB.prepare(
    `SELECT id, name, description, price, seller_id, seller_name, version, created_at FROM stamp_packs ${where} ORDER BY created_at DESC LIMIT 200`
  )
    .bind(...bind)
    .all<{ id: string; name: string; description: string; price: number; seller_id: string; seller_name: string; version: number; created_at: string }>();
  const items = await env.STAMP_DB.prepare(
    `SELECT i.pack_id, i.item_id, i.name, i.position FROM stamp_items i JOIN stamp_packs p ON p.id = i.pack_id ${where.replace(/\bid\b/g, "p.id")} ORDER BY i.position`
  )
    .bind(...bind)
    .all<{ pack_id: string; item_id: string; name: string }>();
  const byPack = new Map<string, { id: string; name: string }[]>();
  for (const row of items.results) {
    const list = byPack.get(row.pack_id) ?? [];
    list.push({ id: row.item_id, name: row.name });
    byPack.set(row.pack_id, list);
  }
  return packs.results.map((p) => ({ ...p, items: byPack.get(p.id) ?? [] }));
}

// 公開の一覧（販売者のIDは出さない）
async function publicList(env: Env): Promise<Response> {
  const rows = await packRows(env, "");
  const packs = rows.map(({ seller_id: _omit, ...rest }) => rest);
  return json({ packs }, 200, { "cache-control": "public, max-age=60" });
}

// ソラチャットのサーバーだけが使う一覧（販売者のIDを含む）
async function internalList(req: Request, env: Env): Promise<Response> {
  requireInternal(req, env);
  return json({ packs: await packRows(env, "") });
}

async function internalPack(req: Request, env: Env, id: string): Promise<Response> {
  requireInternal(req, env);
  const [pack] = await packRows(env, "WHERE id = ?", [id]);
  if (!pack) throw new HttpError(404, "スタンプが見つかりません。");
  return json(pack);
}

// 鍵を返す（ソラチャットのサーバーが購入・送付を確かめたあとだけ呼ばれる）。ほかの場所にはキャッシュさせない
async function internalKey(req: Request, env: Env, id: string): Promise<Response> {
  requireInternal(req, env);
  const row = await env.STAMP_DB.prepare("SELECT id, name, version, key_wrapped FROM stamp_packs WHERE id = ?")
    .bind(id)
    .first<{ id: string; name: string; version: number; key_wrapped: unknown }>();
  if (!row) throw new HttpError(404, "スタンプが見つかりません。");
  const rawKey = await unwrapPackKey(env, row.key_wrapped);
  return json({ id: row.id, name: row.name, version: row.version, key: toBase64(rawKey) }, 200, { "cache-control": "no-store" });
}

// 暗号化されたままの画像（CDN に長くキャッシュする。版の番号が URL に入るので、中身が変わっても古いものは出ない）
async function bundle(env: Env, id: string, version: number): Promise<Response> {
  const pack = await env.STAMP_DB.prepare("SELECT id, version FROM stamp_packs WHERE id = ?").bind(id).first<{ id: string; version: number }>();
  if (!pack || pack.version !== version) throw new HttpError(404, "スタンプが見つかりません。");
  const rows = await env.STAMP_DB.prepare(
    "SELECT item_id, name, mime, iv, data FROM stamp_items WHERE pack_id = ? ORDER BY position"
  )
    .bind(id)
    .all<{ item_id: string; name: string; mime: string; iv: unknown; data: unknown }>();
  const items = rows.results.map((r) => ({
    id: r.item_id,
    name: r.name,
    mime: r.mime,
    iv: toBase64(bytesOf(r.iv)),
    data: toBase64(bytesOf(r.data))
  }));
  return json(
    { id, version, items },
    200,
    { "cache-control": "public, max-age=31536000, immutable" }
  );
}

// ---- 経路 ----

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const cors = corsHeaders(env);
    try {
      if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

      let res: Response;
      const path = url.pathname.replace(/\/+$/, "");
      if (req.method === "GET" && path === "/v1/packs") {
        res = await publicList(env);
      } else if (req.method === "GET" && /^\/v1\/packs\/[^/]+\/v\/\d+\/bundle$/.test(path)) {
        const [, , , id, , version] = path.split("/");
        if (!PACK_ID.test(id)) throw new HttpError(404, "スタンプが見つかりません。");
        res = await bundle(env, id, Number(version));
      } else if (req.method === "GET" && /^\/v1\/packs\/[^/]+\/v\/\d+\/preview\/[^/]+$/.test(path)) {
        // 見本画像（公開・暗号化なし）。版の番号が URL に入るので、CDN に長くキャッシュできる
        const [, , , id, , version, , itemId] = path.split("/");
        if (!PACK_ID.test(id)) throw new HttpError(404, "見本が見つかりません。");
        const row = await env.STAMP_DB.prepare(
          "SELECT i.preview FROM stamp_items i JOIN stamp_packs p ON p.id = i.pack_id WHERE i.pack_id = ? AND i.item_id = ? AND p.version = ?"
        )
          .bind(id, itemId, Number(version))
          .first<{ preview: unknown }>();
        if (!row || !row.preview) throw new HttpError(404, "見本が見つかりません。");
        res = new Response(bytesOf(row.preview), {
          status: 200,
          headers: { "content-type": "image/webp", "cache-control": "public, max-age=31536000, immutable" }
        });
      } else if (req.method === "POST" && path === "/v1/internal/packs") {
        res = await createPack(req, env);
      } else if (req.method === "GET" && path === "/v1/internal/packs") {
        res = await internalList(req, env);
      } else if (req.method === "GET" && /^\/v1\/internal\/packs\/[^/]+$/.test(path)) {
        res = await internalPack(req, env, path.split("/")[4]);
      } else if (req.method === "GET" && /^\/v1\/internal\/packs\/[^/]+\/key$/.test(path)) {
        res = await internalKey(req, env, path.split("/")[4]);
      } else if (path === "/healthz") {
        res = json({ ok: true });
      } else {
        throw new HttpError(404, "見つかりません。");
      }
      for (const [k, v] of Object.entries(cors)) res.headers.set(k, v);
      return res;
    } catch (error) {
      const status = error instanceof HttpError ? error.status : 500;
      const message = error instanceof HttpError ? error.message : "サーバーでエラーが発生しました。";
      if (status === 500) console.error(error);
      return json({ error: message }, status, cors);
    }
  }
};
