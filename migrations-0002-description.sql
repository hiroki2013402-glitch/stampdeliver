-- 既に schema.sql を入れた環境向け：紹介文の列を足す（一度だけ実行）
ALTER TABLE stamp_packs ADD COLUMN description TEXT NOT NULL DEFAULT '';
