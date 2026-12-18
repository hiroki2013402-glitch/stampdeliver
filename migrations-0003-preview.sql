-- 既存の D1 に、見本画像の列を足す（一度だけ実行）
ALTER TABLE stamp_items ADD COLUMN preview BLOB;
