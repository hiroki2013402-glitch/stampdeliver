-- スタンプマーケット（D1）。wrangler d1 execute sorachat-stamps --file=schema.sql
-- 画像は暗号化して BLOB で保存する。鍵（pack の key_wrapped）は MASTER_KEY で包んである。

CREATE TABLE IF NOT EXISTS stamp_packs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  price INTEGER NOT NULL DEFAULT 0,
  seller_id TEXT NOT NULL,
  seller_name TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  key_wrapped BLOB NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stamp_items (
  pack_id TEXT NOT NULL REFERENCES stamp_packs(id),
  item_id TEXT NOT NULL,
  position INTEGER NOT NULL,
  name TEXT NOT NULL,
  mime TEXT NOT NULL,
  iv BLOB NOT NULL,
  data BLOB NOT NULL,
  preview BLOB,
  PRIMARY KEY (pack_id, item_id)
);

CREATE INDEX IF NOT EXISTS stamp_packs_created ON stamp_packs(created_at);

-- 見本画像（公開・暗号化なし。小さく縮めた画像）
-- 既存の D1 には migrations-0003-preview.sql を実行する
