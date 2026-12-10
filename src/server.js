/*!
 * server.js — Backend lưu trữ Zero-Knowledge Drive theo mô hình Hybrid:
 *   - SQLite (data/vault.db) : chỉ lưu metadata vòng đời, phiên bản, chỉ số khối & chia sẻ
 *                              (secrets, vault_meta, secret_chunks, shares)
 *   - S3 / MinIO (bucket)    : lưu phẳng 100% bản mã (<id>.zkv, <id>/<blobId>/<i>.part và shares/<shareId>.zks)
 *
 *   node src/server.js         →  tự bật MinIO cục bộ (docker compose up -d) nếu cần + chạy http://127.0.0.1:8787
 *
 * Server hoàn toàn mù cấu trúc kho: chỉ biết chuỗi hex `id` / `shareId` (băm một chiều),
 * bản đồ kho `<id>.zkv` (0x05), khối nhị phân phẳng `<id>/<blobId>/<i>.part` (0x04)
 * và gói chia sẻ chỉ đọc `shares/<shareId>.zks` (0x06).
 *
 * API
 *   POST   /api/secret         Bearer <authKey> + X-ZKV-Blob-Ids [+ X-ZKV-TTL]   body: Drive Manifest (0x05)
 *   GET    /api/secret         Bearer <authKey>                                  trả <id>.zkv + X-ZKV-Version + X-ZKV-Expires
 *   PUT    /api/secret         Bearer <authKey> + X-ZKV-Blob-Ids + X-ZKV-If-Version [+ X-ZKV-TTL]
 *   PATCH  /api/secret/expiry  Bearer <authKey> + X-ZKV-TTL (hoặc JSON { ttlSeconds })
 *   DELETE /api/secret         Bearer <authKey>
 *   PUT    /api/secret/chunk   Bearer <authKey> ?blobId=<32hex>&index=<n>        body: gói .part (0x04)
 *   GET    /api/secret/chunk   Bearer <authKey> ?blobId=<32hex>&index=<n>
 *   GET    /api/secret/chunks  Bearer <authKey> ?blobId=<32hex>
 *   POST   /api/share          Bearer <vaultAuthKey> + X-ZKV-Share-Id + X-ZKV-Blob-Id [+ X-ZKV-TTL]  body: gói 0x06
 *   GET    /api/shares         Bearer <vaultAuthKey> [?blobId=<32hex>]
 *   DELETE /api/share          Bearer <vaultAuthKey> ?shareId=<32hex>
 *   GET    /api/share          Bearer <shareAuthKey>                             trả shares/<shareId>.zks
 *   GET    /api/share/chunk    Bearer <shareAuthKey> ?index=<n>                  trả khối .part chỉ-đọc của tệp
 *   GET    /api/health
 */
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');
const { createS3Client } = require('./s3.js');

const DEFAULTS = {
    port: Number(process.env.PORT || 8787),
    host: process.env.HOST || '127.0.0.1',
    maxBytes: 10 * 1024 * 1024,                                     // 10 MB — dư sức chứa bản đồ cây thư mục hàng nghìn mục
    maxChunkBytes: 8 * 1024 * 1024,                                 // 8 MB — giới hạn mỗi khối .part riêng lẻ (chuẩn 4 MB)
    maxTotalBytes: Number(process.env.MAX_FILE_MB || 2048) * 1024 * 1024,  // 2 GB mặc định / tệp
    maxVaultBytes: Number(process.env.MAX_VAULT_MB || 5120) * 1024 * 1024, // 5 GB mặc định / toàn bộ kho
    maxFilesPerVault: 2000,                                         // tối đa 2.000 tệp trong cùng 1 kho
    maxChunks: 10000,                                               // tối đa 10.000 khối / tệp
    ttlSeconds: 0,                                                  // 0 = mặc định không tự huỷ (người dùng tự cấu hình)
    orphanChunkTtlSeconds: 24 * 3600,                               // 24 giờ cho khối tải dở chưa gắn vào bản đồ kho
    minTtlSeconds: 60,                                              // tối thiểu 1 phút khi bật hẹn giờ tự huỷ
    maxTtlSeconds: 3650 * 86400,                                    // tối đa 10 năm khi bật hẹn giờ tự huỷ
    rateWindowMs: 60 * 1000,
    rateMaxPost: 30,
    rateMaxGet: 120,
    rateMaxChunkPut: 1200,
    rateMaxChunkGet: 2400
};

const SECURITY_HEADERS = {
    'Content-Security-Policy': [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data: blob:",
        "frame-src 'self' blob:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'"
    ].join('; '),
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin'
};

const MIME = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.woff2': 'font/woff2'
};

const MIN_CONTAINER_BYTES = 1 + 12 + 16; // version (0x05/0x06) + IV (12B) + GCM tag (16B)
const MIN_CHUNK_PART_BYTES = 1 + 16;     // version (0x04) + GCM tag (16B)
const MAX_SHARE_MANIFEST_BYTES = 2 * 1024 * 1024;
const MAX_SHARES_PER_VAULT = 200;
const VERSION_CHUNK_PART = 0x04;
const VERSION_DRIVE = 0x05;
const VERSION_SHARE = 0x06;
const BLOB_ID_RE = /^[0-9a-f]{32}$/;
const ALLOWED_SHARE_MODES = new Set(['ro']);
const ALLOWED_SHARE_KINDS = new Set(['file', 'folder']);

/* ------------------------------------------------------------------ */

function createServer(options = {}) {
    const cfg = { ...DEFAULTS, ...options };
    if (options.maxVaultBytes == null && cfg.maxVaultBytes < cfg.maxTotalBytes) {
        cfg.maxVaultBytes = cfg.maxTotalBytes;
    }
    if (options.orphanChunkTtlSeconds == null && typeof options.ttlSeconds === 'number' && options.ttlSeconds > 0) {
        cfg.orphanChunkTtlSeconds = options.ttlSeconds;
    }
    const dataDir = cfg.dataDir || path.join(__dirname, '..', 'data');
    const publicDir = cfg.publicDir || path.join(__dirname, '..', 'public');
    const now = cfg.now || (() => Date.now());
    const s3 = cfg.s3;

    if (!s3) {
        throw new Error(
            'Thiếu cấu hình lưu trữ MinIO S3 (options.s3). ' +
            'ZK-Vault chạy bắt buộc theo mô hình Hybrid: SQLite (metadata) + MinIO S3 (bản mã).'
        );
    }

    fs.mkdirSync(dataDir, { recursive: true });

    const db = new DatabaseSync(path.join(dataDir, 'vault.db'));
    db.exec(`
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS secrets (
            id          TEXT PRIMARY KEY,
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_secrets_expires ON secrets(expires_at);

        CREATE TABLE IF NOT EXISTS vault_meta (
            secret_id        TEXT PRIMARY KEY,
            manifest_version INTEGER NOT NULL DEFAULT 1,
            updated_at       INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS secret_chunks (
            secret_id   TEXT NOT NULL,
            blob_id     TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            size        INTEGER NOT NULL,
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL,
            PRIMARY KEY (secret_id, blob_id, chunk_index)
        );
        CREATE INDEX IF NOT EXISTS idx_secret_chunks_expires ON secret_chunks(expires_at);

        CREATE TABLE IF NOT EXISTS shares (
            share_id    TEXT PRIMARY KEY,
            secret_id   TEXT NOT NULL,
            blob_id     TEXT NOT NULL,
            kind        TEXT NOT NULL DEFAULT 'file',
            mode        TEXT NOT NULL DEFAULT 'ro',
            version     INTEGER NOT NULL DEFAULT 1,
            created_at  INTEGER NOT NULL,
            updated_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_shares_secret ON shares(secret_id);
        CREATE INDEX IF NOT EXISTS idx_shares_expires ON shares(expires_at);

        CREATE TABLE IF NOT EXISTS share_blobs (
            share_id TEXT NOT NULL,
            blob_id  TEXT NOT NULL,
            PRIMARY KEY (share_id, blob_id)
        );
        CREATE INDEX IF NOT EXISTS idx_share_blobs_blob ON share_blobs(blob_id);
    `);

    const shareCols = db.prepare('PRAGMA table_info(shares)').all();
    if (!shareCols.some((c) => c.name === 'kind')) {
        db.exec("ALTER TABLE shares ADD COLUMN kind TEXT NOT NULL DEFAULT 'file'");
    }
    db.exec(`
        INSERT OR IGNORE INTO share_blobs (share_id, blob_id)
        SELECT share_id, blob_id FROM shares WHERE blob_id != '';
    `);

    // Tự động migrate bảng secrets từ bản cũ (khi còn cột body BLOB NOT NULL trong SQLite)
    const secretCols = db.prepare('PRAGMA table_info(secrets)').all();
    if (secretCols.some((c) => c.name === 'body')) {
        db.exec(`
            BEGIN;
            CREATE TABLE secrets_new (
                id          TEXT PRIMARY KEY,
                created_at  INTEGER NOT NULL,
                expires_at  INTEGER NOT NULL
            );
            INSERT INTO secrets_new (id, created_at, expires_at)
            SELECT id, created_at, expires_at FROM secrets;
            DROP TABLE secrets;
            ALTER TABLE secrets_new RENAME TO secrets;
            CREATE INDEX IF NOT EXISTS idx_secrets_expires ON secrets(expires_at);
            COMMIT;
        `);
    }

    const qGet = db.prepare('SELECT expires_at FROM secrets WHERE id = ?');
    const qPut = db.prepare(`
        INSERT INTO secrets (id, created_at, expires_at) VALUES (?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET expires_at = excluded.expires_at
    `);
    const qUpdateSecretExpiry = db.prepare('UPDATE secrets SET expires_at = ? WHERE id = ?');
    const qDel = db.prepare('DELETE FROM secrets WHERE id = ?');
    const qExpired = db.prepare('SELECT id FROM secrets WHERE expires_at > 0 AND expires_at <= ?');

    const qGetVaultMeta = db.prepare('SELECT manifest_version, updated_at FROM vault_meta WHERE secret_id = ?');
    const qSetVaultMeta = db.prepare(`
        INSERT INTO vault_meta (secret_id, manifest_version, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(secret_id) DO UPDATE SET
            manifest_version = excluded.manifest_version,
            updated_at = excluded.updated_at
    `);
    const qDelVaultMeta = db.prepare('DELETE FROM vault_meta WHERE secret_id = ?');

    const qPutChunk = db.prepare(`
        INSERT INTO secret_chunks (secret_id, blob_id, chunk_index, size, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(secret_id, blob_id, chunk_index) DO UPDATE SET
            size = excluded.size,
            expires_at = excluded.expires_at
    `);
    const qGetChunk = db.prepare(
        'SELECT size, expires_at FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND chunk_index = ?'
    );
    const qDelSingleChunk = db.prepare(
        'DELETE FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND chunk_index = ?'
    );
    const qSumBlobOtherChunks = db.prepare(
        'SELECT COALESCE(SUM(size), 0) AS total FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND chunk_index != ?'
    );
    const qSumVaultOtherChunks = db.prepare(
        'SELECT COALESCE(SUM(size), 0) AS total FROM secret_chunks WHERE secret_id = ? AND NOT (blob_id = ? AND chunk_index = ?)'
    );
    const qListBlobChunks = db.prepare(
        'SELECT chunk_index, size FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND (expires_at = 0 OR expires_at > ?) ORDER BY chunk_index ASC'
    );
    const qCheckBlobContinuity = db.prepare(`
        SELECT COUNT(*) AS cnt, MIN(chunk_index) AS min_idx, MAX(chunk_index) AS max_idx, COALESCE(SUM(size), 0) AS total
        FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND (expires_at = 0 OR expires_at > ?)
    `);
    const qRefreshBlobExpiry = db.prepare(
        'UPDATE secret_chunks SET expires_at = ? WHERE secret_id = ? AND blob_id = ?'
    );
    const qUpdateAllChunksExpiry = db.prepare(
        'UPDATE secret_chunks SET expires_at = ? WHERE secret_id = ?'
    );
    const qAllChunksOfSecret = db.prepare(
        'SELECT blob_id, chunk_index FROM secret_chunks WHERE secret_id = ?'
    );
    const qDelAllChunksOfSecret = db.prepare(
        'DELETE FROM secret_chunks WHERE secret_id = ?'
    );
    const qExpiredChunks = db.prepare(
        'SELECT secret_id, blob_id, chunk_index FROM secret_chunks WHERE expires_at > 0 AND expires_at <= ?'
    );

    const qGetShare = db.prepare(
        'SELECT share_id, secret_id, blob_id, kind, mode, version, created_at, updated_at, expires_at FROM shares WHERE share_id = ?'
    );
    const qInsertShare = db.prepare(`
        INSERT INTO shares (share_id, secret_id, blob_id, kind, mode, version, created_at, updated_at, expires_at)
        VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
    `);
    const qUpdateShare = db.prepare(
        'UPDATE shares SET version = ?, updated_at = ? WHERE share_id = ? AND secret_id = ?'
    );
    const qListSharesBySecret = db.prepare(
        'SELECT share_id, blob_id, kind, mode, version, created_at, updated_at, expires_at FROM shares WHERE secret_id = ? ORDER BY created_at DESC'
    );
    const qCountSharesBySecret = db.prepare(
        'SELECT COUNT(*) AS cnt FROM shares WHERE secret_id = ?'
    );
    const qDelShare = db.prepare('DELETE FROM shares WHERE share_id = ?');
    const qDelShareOwned = db.prepare('DELETE FROM shares WHERE share_id = ? AND secret_id = ?');
    const qSharesOfSecret = db.prepare('SELECT share_id, blob_id, kind FROM shares WHERE secret_id = ?');
    const qDelAllSharesOfSecret = db.prepare('DELETE FROM shares WHERE secret_id = ?');
    const qExpiredShares = db.prepare(
        'SELECT share_id FROM shares WHERE expires_at > 0 AND expires_at <= ?'
    );
    const qInsertShareBlob = db.prepare(
        'INSERT OR IGNORE INTO share_blobs (share_id, blob_id) VALUES (?, ?)'
    );
    const qDelShareBlobs = db.prepare('DELETE FROM share_blobs WHERE share_id = ?');
    const qDelSingleShareBlob = db.prepare('DELETE FROM share_blobs WHERE share_id = ? AND blob_id = ?');
    const qListShareBlobs = db.prepare('SELECT blob_id FROM share_blobs WHERE share_id = ? ORDER BY blob_id ASC');
    const qHasShareBlob = db.prepare('SELECT 1 AS ok FROM share_blobs WHERE share_id = ? AND blob_id = ?');

    const chunkObjectKey = (secretId, blobId, index) => `${secretId}/${blobId}/${index}.part`;
    const shareObjectKey = (shareId) => `shares/${shareId}.zks`;

    function deleteShareRecords(shareId) {
        qDelShareBlobs.run(shareId);
        qDelShare.run(shareId);
    }

    async function purgeAllChunksForSecret(secretId) {
        const rows = qAllChunksOfSecret.all(secretId);
        if (rows.length === 0) return;
        qDelAllChunksOfSecret.run(secretId);
        await Promise.allSettled(
            rows.map((r) => s3.deleteObject(chunkObjectKey(secretId, r.blob_id, r.chunk_index)))
        );
    }

    async function purgeAllSharesForSecret(secretId) {
        const rows = qSharesOfSecret.all(secretId);
        if (rows.length === 0) return;
        for (const r of rows) qDelShareBlobs.run(r.share_id);
        qDelAllSharesOfSecret.run(secretId);
        await Promise.allSettled(
            rows.map((r) => s3.deleteObject(shareObjectKey(r.share_id)))
        );
    }

    async function purgeSharesForRemovedBlobs(secretId, keepSet) {
        const shareRows = qSharesOfSecret.all(secretId);
        const removedFileShares = [];

        for (const s of shareRows) {
            if (s.kind === 'folder') {
                const linked = qListShareBlobs.all(s.share_id);
                for (const b of linked) {
                    if (!keepSet.has(b.blob_id)) {
                        qDelSingleShareBlob.run(s.share_id, b.blob_id);
                    }
                }
            } else if (!keepSet.has(s.blob_id)) {
                deleteShareRecords(s.share_id);
                removedFileShares.push(s.share_id);
            }
        }

        if (removedFileShares.length > 0) {
            await Promise.allSettled(removedFileShares.map((id) => s3.deleteObject(shareObjectKey(id))));
        }
    }

    /**
     * Giữ lại và gia hạn TTL cho các khối thuộc tập `keepBlobIds`;
     * xoá sạch khỏi SQLite + MinIO mọi khối và share tệp của các tệp đã bị gỡ khỏi kho
     * (share thư mục được giữ nguyên và chỉ gỡ các blob_id đã bị xoá).
     */
    async function syncAndPurgeVaultBlobs(secretId, keepBlobIds, expiresAt) {
        const keepSet = new Set(keepBlobIds);
        if (keepSet.size === 0) {
            await purgeAllChunksForSecret(secretId);
            await purgeSharesForRemovedBlobs(secretId, keepSet);
            return;
        }

        for (const blobId of keepSet) {
            qRefreshBlobExpiry.run(expiresAt, secretId, blobId);
        }

        await purgeSharesForRemovedBlobs(secretId, keepSet);

        const allRows = qAllChunksOfSecret.all(secretId);
        const toDelete = allRows.filter((r) => !keepSet.has(r.blob_id));
        if (toDelete.length === 0) return;

        for (const r of toDelete) {
            qDelSingleChunk.run(secretId, r.blob_id, r.chunk_index);
        }
        await Promise.allSettled(
            toDelete.map((r) => s3.deleteObject(chunkObjectKey(secretId, r.blob_id, r.chunk_index)))
        );
    }

    /* ---------------- tiện ích ---------------- */

    function json(res, status, payload) {
        const body = Buffer.from(JSON.stringify(payload));
        res.writeHead(status, {
            ...SECURITY_HEADERS,
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': body.length,
            'Cache-Control': 'no-store'
        });
        res.end(body);
    }

    const fail = (res, status, error, message) => json(res, status, { error, message });

    const isExpiredAt = (expiresAt, current) => expiresAt > 0 && expiresAt <= current;

    function parseTtlSeconds(raw) {
        if (raw === undefined || raw === null || String(raw).trim() === '') {
            return { ok: false, error: 'BAD_TTL', message: 'Thiếu giá trị thời gian tự huỷ (X-ZKV-TTL).' };
        }
        const str = String(raw).trim();
        if (!/^\d+$/.test(str)) {
            return { ok: false, error: 'BAD_TTL', message: 'Thời gian tự huỷ (giây) phải là số nguyên không âm (0 = không tự huỷ).' };
        }
        const ttlSeconds = Number(str);
        if (!Number.isSafeInteger(ttlSeconds)) {
            return { ok: false, error: 'BAD_TTL', message: 'Thời gian tự huỷ không hợp lệ.' };
        }
        if (ttlSeconds === 0) return { ok: true, ttlSeconds: 0 };
        if (ttlSeconds < cfg.minTtlSeconds) {
            return {
                ok: false,
                error: 'BAD_TTL',
                message: 'Thời gian tự huỷ tối thiểu là ' + cfg.minTtlSeconds + ' giây (hoặc đặt 0 để không tự huỷ).'
            };
        }
        if (ttlSeconds > cfg.maxTtlSeconds) {
            return {
                ok: false,
                error: 'BAD_TTL',
                message: 'Thời gian tự huỷ vượt giới hạn tối đa ' + Math.round(cfg.maxTtlSeconds / 86400) + ' ngày.'
            };
        }
        return { ok: true, ttlSeconds };
    }

    const computeExpiresAt = (ttlSeconds, baseTime) => (ttlSeconds === 0 ? 0 : baseTime + ttlSeconds * 1000);

    function idFromAuthKey(token) {
        const auth = Buffer.from(token, 'base64url');
        if (auth.length !== 32) return null;
        return crypto.createHash('sha256')
            .update('zkv1/id')
            .update(auth)
            .digest()
            .subarray(0, 16)
            .toString('hex');
    }

    function shareIdFromAuthKey(token) {
        const auth = Buffer.from(token, 'base64url');
        if (auth.length !== 32) return null;
        return crypto.createHash('sha256')
            .update('zkv1/share/id')
            .update(auth)
            .digest()
            .subarray(0, 16)
            .toString('hex');
    }

    function tokenFrom(req) {
        const header = req.headers.authorization || '';
        const m = /^Bearer\s+([A-Za-z0-9_-]{43})$/.exec(header);
        return m ? m[1] : null;
    }

    const clientIp = (req) => (req.socket && req.socket.remoteAddress) || 'unknown';

    /* ---------------- rate limit theo IP ---------------- */

    const buckets = new Map();

    function limited(ip, kind) {
        const key = ip + '|' + kind;
        const t = now();
        let limit = cfg.rateMaxGet;
        if (kind === 'post') limit = cfg.rateMaxPost;
        else if (kind === 'chunk_put') limit = cfg.rateMaxChunkPut;
        else if (kind === 'chunk_get') limit = cfg.rateMaxChunkGet;

        let b = buckets.get(key);
        if (!b || t - b.start > cfg.rateWindowMs) {
            b = { start: t, count: 0 };
            buckets.set(key, b);
        }
        b.count++;
        return b.count > limit;
    }

    const bucketCleaner = setInterval(() => {
        const t = now();
        for (const [k, b] of buckets) {
            if (t - b.start > cfg.rateWindowMs) buckets.delete(k);
        }
    }, 60_000);
    bucketCleaner.unref?.();

    /* ---------------- dọn dữ liệu hết hạn & khối mồ côi ---------------- */

    function sweepExpired() {
        const current = now();
        const rows = qExpired.all(current);
        for (const row of rows) {
            qDel.run(row.id);
            qDelVaultMeta.run(row.id);
            s3.deleteObject(row.id + '.zkv').catch(() => {});
            const chunks = qAllChunksOfSecret.all(row.id);
            if (chunks.length > 0) {
                qDelAllChunksOfSecret.run(row.id);
                for (const ch of chunks) {
                    s3.deleteObject(chunkObjectKey(row.id, ch.blob_id, ch.chunk_index)).catch(() => {});
                }
            }
            const shareRows = qSharesOfSecret.all(row.id);
            if (shareRows.length > 0) {
                for (const sh of shareRows) qDelShareBlobs.run(sh.share_id);
                qDelAllSharesOfSecret.run(row.id);
                for (const sh of shareRows) {
                    s3.deleteObject(shareObjectKey(sh.share_id)).catch(() => {});
                }
            }
        }

        const expiredShares = qExpiredShares.all(current);
        for (const sh of expiredShares) {
            deleteShareRecords(sh.share_id);
            s3.deleteObject(shareObjectKey(sh.share_id)).catch(() => {});
        }

        const orphanChunks = qExpiredChunks.all(current);
        for (const ch of orphanChunks) {
            qDelSingleChunk.run(ch.secret_id, ch.blob_id, ch.chunk_index);
            s3.deleteObject(chunkObjectKey(ch.secret_id, ch.blob_id, ch.chunk_index)).catch(() => {});
        }

        return rows.length;
    }

    const sweeper = setInterval(sweepExpired, 10 * 60 * 1000);
    sweeper.unref?.();

    /* ---------------- đọc body có giới hạn ---------------- */

    function readBody(req, limit) {
        return new Promise((resolve, reject) => {
            const chunks = [];
            let size = 0;
            let done = false;

            const finish = (err, value) => {
                if (done) return;
                done = true;
                err ? reject(err) : resolve(value);
            };

            req.on('data', (chunk) => {
                if (done) return;
                size += chunk.length;
                if (size > limit) {
                    req.pause();
                    finish(new Error('Dữ liệu vượt quá giới hạn ' + limit + ' byte.'));
                    return;
                }
                chunks.push(chunk);
            });
            req.on('end', () => finish(null, Buffer.concat(chunks)));
            req.on('error', finish);
        });
    }

    function sendPayloadTooLarge(req, res, message) {
        const payload = Buffer.from(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE', message }));
        res.writeHead(413, {
            ...SECURITY_HEADERS,
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': payload.length,
            'Cache-Control': 'no-store',
            'Connection': 'close'
        });
        res.end(payload, () => req.destroy());
        return undefined;
    }

    /**
     * Xác thực gói Drive Manifest (`0x05`) và kiểm tra mọi `blobId` trong `X-ZKV-Blob-Ids`
     * đã có đủ các khối liên tục `0..N-1` trên server.
     */
    function validateDriveManifestRequest(req, id, body) {
        if (body.length < MIN_CONTAINER_BYTES) {
            return {
                ok: false,
                status: 400,
                code: 'BAD_CONTAINER',
                message: 'Dữ liệu quá ngắn để là một gói Drive Manifest.'
            };
        }
        if (body[0] !== VERSION_DRIVE) {
            return {
                ok: false,
                status: 400,
                code: 'BAD_VERSION',
                message: 'Định dạng gói không hợp lệ (cần Drive Manifest 0x05).'
            };
        }

        const rawMulti = req.headers['x-zkv-blob-ids'];
        if (rawMulti === undefined) {
            return {
                ok: false,
                status: 400,
                code: 'BAD_BLOB_ID',
                message: 'Thiếu header X-ZKV-Blob-Ids khi lưu Drive Manifest.'
            };
        }

        let blobIds = [];
        const trimmed = String(rawMulti).trim();
        if (trimmed !== '' && trimmed !== 'none') {
            const parts = trimmed.split(',').map((s) => s.trim()).filter(Boolean);
            const unique = new Set();
            for (const b of parts) {
                if (!BLOB_ID_RE.test(b)) {
                    return {
                        ok: false,
                        status: 400,
                        code: 'BAD_BLOB_ID',
                        message: 'Mã blobId trong X-ZKV-Blob-Ids không hợp lệ: "' + b + '".'
                    };
                }
                unique.add(b);
            }
            blobIds = Array.from(unique);
        }

        if (blobIds.length > cfg.maxFilesPerVault) {
            return {
                ok: false,
                status: 400,
                code: 'TOO_MANY_FILES',
                message: 'Số lượng tệp vượt giới hạn ' + cfg.maxFilesPerVault + ' tệp mỗi kho.'
            };
        }

        const current = now();
        let totalChunkBytes = 0;

        for (const blobId of blobIds) {
            const stats = qCheckBlobContinuity.get(id, blobId, current);
            if (!stats || stats.cnt === 0 || stats.min_idx !== 0 || stats.max_idx !== stats.cnt - 1) {
                return {
                    ok: false,
                    status: 400,
                    code: 'INCOMPLETE_CHUNKS',
                    message: 'Chưa tải lên đủ và liên tục các khối dữ liệu cho tệp (' + blobId.slice(0, 8) + '…).'
                };
            }
            totalChunkBytes += stats.total;
        }

        if (totalChunkBytes > cfg.maxVaultBytes) {
            return {
                ok: false,
                status: 413,
                code: 'PAYLOAD_TOO_LARGE',
                message: 'Tổng dung lượng kho vượt quá giới hạn ' + Math.round(cfg.maxVaultBytes / (1024 * 1024)) + ' MB.'
            };
        }

        return { ok: true, blobIds, totalChunkBytes };
    }

    /* ---------------- API Bản đồ Kho (/api/secret) ---------------- */

    async function handlePost(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const id = idFromAuthKey(token);
        if (!id) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        let body;
        try {
            body = await readBody(req, cfg.maxBytes);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        const check = validateDriveManifestRequest(req, id, body);
        if (!check.ok) {
            return fail(res, check.status || 400, check.code, check.message);
        }

        let ttlSeconds = cfg.ttlSeconds;
        if (req.headers['x-zkv-ttl'] !== undefined) {
            const parsedTtl = parseTtlSeconds(req.headers['x-zkv-ttl']);
            if (!parsedTtl.ok) return fail(res, 400, parsedTtl.error, parsedTtl.message);
            ttlSeconds = parsedTtl.ttlSeconds;
        }

        const createdAt = now();
        const expiresAt = computeExpiresAt(ttlSeconds, createdAt);

        await s3.putObject(id + '.zkv', body);
        qPut.run(id, createdAt, expiresAt);
        qSetVaultMeta.run(id, 1, createdAt);
        await syncAndPurgeVaultBlobs(id, check.blobIds, expiresAt);

        return json(res, 201, {
            ok: true,
            id,
            version: 1,
            size: body.length + check.totalChunkBytes,
            manifestSize: body.length,
            chunkBytes: check.totalChunkBytes,
            fileCount: check.blobIds.length,
            expiresAt,
            ttlSeconds,
            storage: 'minio-s3'
        });
    }

    async function handleGet(req, res) {
        if (limited(clientIp(req), 'get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');

        const id = idFromAuthKey(token);
        const row = id ? qGet.get(id) : undefined;

        if (!row) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này (hoặc đã hết hạn).');
        }
        if (isExpiredAt(row.expires_at, now())) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await s3.deleteObject(id + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(id);
            await purgeAllSharesForSecret(id);
            return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
        }

        const body = await s3.getObject(id + '.zkv');
        if (!body) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await purgeAllChunksForSecret(id);
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy bản đồ kho trên MinIO.');
        }

        const meta = qGetVaultMeta.get(id);
        const manifestVersion = meta ? meta.manifest_version : 1;

        res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': 'application/octet-stream',
            'Content-Length': body.length,
            'Cache-Control': 'no-store',
            'X-ZKV-Expires': String(row.expires_at),
            'X-ZKV-Version': String(manifestVersion)
        });
        res.end(body);
        return undefined;
    }

    async function handlePut(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const id = idFromAuthKey(token);
        if (!id) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const row = qGet.get(id);
        if (!row) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này (hoặc đã hết hạn).');
        }
        if (isExpiredAt(row.expires_at, now())) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await s3.deleteObject(id + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(id);
            await purgeAllSharesForSecret(id);
            return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
        }

        const meta = qGetVaultMeta.get(id);
        const currentVersion = meta ? meta.manifest_version : 1;
        const rawIfVer = req.headers['x-zkv-if-version'];
        if (rawIfVer !== undefined) {
            const expectedVersion = Number(String(rawIfVer).trim());
            if (!Number.isInteger(expectedVersion) || expectedVersion !== currentVersion) {
                return json(res, 409, {
                    error: 'VERSION_CONFLICT',
                    currentVersion,
                    message: 'Kho vừa được thay đổi từ một tab hoặc thiết bị khác (phiên bản #' +
                        currentVersion + '). Hãy bấm Làm mới trước khi lưu.'
                });
            }
        }

        let body;
        try {
            body = await readBody(req, cfg.maxBytes);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        const check = validateDriveManifestRequest(req, id, body);
        if (!check.ok) {
            return fail(res, check.status || 400, check.code, check.message);
        }

        const updatedAt = now();
        let expiresAt = row.expires_at;
        if (req.headers['x-zkv-ttl'] !== undefined) {
            const parsedTtl = parseTtlSeconds(req.headers['x-zkv-ttl']);
            if (!parsedTtl.ok) return fail(res, 400, parsedTtl.error, parsedTtl.message);
            expiresAt = computeExpiresAt(parsedTtl.ttlSeconds, updatedAt);
        }
        const nextVersion = currentVersion + 1;

        await s3.putObject(id + '.zkv', body);
        qPut.run(id, updatedAt, expiresAt);
        qSetVaultMeta.run(id, nextVersion, updatedAt);
        await syncAndPurgeVaultBlobs(id, check.blobIds, expiresAt);

        return json(res, 200, {
            ok: true,
            id,
            version: nextVersion,
            size: body.length + check.totalChunkBytes,
            manifestSize: body.length,
            chunkBytes: check.totalChunkBytes,
            fileCount: check.blobIds.length,
            expiresAt,
            storage: 'minio-s3'
        });
    }

    async function handlePatchExpiry(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const id = idFromAuthKey(token);
        if (!id) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const row = qGet.get(id);
        if (!row) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này (hoặc đã hết hạn).');
        }
        if (isExpiredAt(row.expires_at, now())) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await s3.deleteObject(id + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(id);
            await purgeAllSharesForSecret(id);
            return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
        }

        let rawTtl = req.headers['x-zkv-ttl'];
        if (rawTtl === undefined) {
            let body;
            try {
                body = await readBody(req, 4096);
            } catch (err) {
                return sendPayloadTooLarge(req, res, err.message);
            }
            if (body.length > 0) {
                try {
                    const parsed = JSON.parse(body.toString('utf8'));
                    rawTtl = parsed && parsed.ttlSeconds !== undefined ? String(parsed.ttlSeconds) : undefined;
                } catch {
                    return fail(res, 400, 'BAD_TTL', 'Nội dung JSON cấu hình thời gian tự huỷ không hợp lệ.');
                }
            }
        }

        const parsedTtl = parseTtlSeconds(rawTtl);
        if (!parsedTtl.ok) return fail(res, 400, parsedTtl.error, parsedTtl.message);

        const expiresAt = computeExpiresAt(parsedTtl.ttlSeconds, now());
        qUpdateSecretExpiry.run(expiresAt, id);
        qUpdateAllChunksExpiry.run(expiresAt, id);

        return json(res, 200, {
            ok: true,
            id,
            expiresAt,
            ttlSeconds: parsedTtl.ttlSeconds
        });
    }

    async function handleDelete(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const id = idFromAuthKey(token);
        if (!id) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const row = qGet.get(id);
        if (!row) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này (hoặc đã hết hạn).');
        }
        if (isExpiredAt(row.expires_at, now())) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await s3.deleteObject(id + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(id);
            await purgeAllSharesForSecret(id);
            return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
        }

        await s3.deleteObject(id + '.zkv');
        await purgeAllChunksForSecret(id);
        await purgeAllSharesForSecret(id);
        qDelVaultMeta.run(id);
        qDel.run(id);
        return json(res, 200, { ok: true, id });
    }

    /* ---------------- API Khối dữ liệu (/api/secret/chunk & /chunks) ---------------- */

    function parseChunkParams(urlObj, needIndex) {
        const blobId = (urlObj.searchParams.get('blobId') || '').trim();
        if (!BLOB_ID_RE.test(blobId)) {
            return { error: 'BAD_BLOB_ID', message: 'Tham số blobId phải gồm đúng 32 ký tự hex chữ thường.' };
        }
        if (!needIndex) return { blobId };

        const rawIdx = (urlObj.searchParams.get('index') || '').trim();
        if (!/^\d+$/.test(rawIdx)) {
            return { error: 'BAD_CHUNK_INDEX', message: 'Tham số index phải là số nguyên không âm.' };
        }
        const index = Number(rawIdx);
        if (!Number.isSafeInteger(index) || index < 0 || index >= cfg.maxChunks) {
            return {
                error: 'BAD_CHUNK_INDEX',
                message: 'Chỉ số khối vượt ngoài phạm vi cho phép (0..' + (cfg.maxChunks - 1) + ').'
            };
        }
        return { blobId, index };
    }

    async function handlePutChunk(req, res, urlObj) {
        if (limited(clientIp(req), 'chunk_put')) {
            return fail(res, 429, 'RATE_LIMITED', 'Tốc độ tải khối quá nhanh. Thử lại sau giây lát.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const id = idFromAuthKey(token);
        if (!id) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const parsed = parseChunkParams(urlObj, true);
        if (parsed.error) return fail(res, 400, parsed.error, parsed.message);

        let body;
        try {
            body = await readBody(req, cfg.maxChunkBytes);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        if (body.length < MIN_CHUNK_PART_BYTES || body[0] !== VERSION_CHUNK_PART) {
            return fail(res, 400, 'BAD_CHUNK', 'Gói khối dữ liệu không hợp lệ (cần byte đầu 0x04 và thẻ GCM).');
        }

        const otherSum = qSumBlobOtherChunks.get(id, parsed.blobId, parsed.index).total;
        if (otherSum + body.length > cfg.maxTotalBytes) {
            return fail(
                res,
                413,
                'PAYLOAD_TOO_LARGE',
                'Tổng dung lượng các khối của tệp vượt quá giới hạn ' + Math.round(cfg.maxTotalBytes / (1024 * 1024)) + ' MB.'
            );
        }

        const vaultOtherSum = qSumVaultOtherChunks.get(id, parsed.blobId, parsed.index).total;
        if (vaultOtherSum + body.length > cfg.maxVaultBytes) {
            return fail(
                res,
                413,
                'PAYLOAD_TOO_LARGE',
                'Tổng dung lượng toàn bộ kho vượt quá giới hạn ' + Math.round(cfg.maxVaultBytes / (1024 * 1024)) + ' MB.'
            );
        }

        const createdAt = now();
        const expiresAt = createdAt + cfg.orphanChunkTtlSeconds * 1000;

        await s3.putObject(chunkObjectKey(id, parsed.blobId, parsed.index), body);
        qPutChunk.run(id, parsed.blobId, parsed.index, body.length, createdAt, expiresAt);

        return json(res, 201, {
            ok: true,
            id,
            blobId: parsed.blobId,
            index: parsed.index,
            size: body.length,
            storage: 'minio-s3'
        });
    }

    async function handleGetChunk(req, res, urlObj) {
        if (limited(clientIp(req), 'chunk_get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu tải khối. Thử lại sau giây lát.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const id = idFromAuthKey(token);
        if (!id) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const parsed = parseChunkParams(urlObj, true);
        if (parsed.error) return fail(res, 400, parsed.error, parsed.message);

        const current = now();
        const secretRow = qGet.get(id);
        if (!secretRow) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này.');
        }
        if (isExpiredAt(secretRow.expires_at, current)) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await s3.deleteObject(id + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(id);
            await purgeAllSharesForSecret(id);
            return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
        }

        const chunkRow = qGetChunk.get(id, parsed.blobId, parsed.index);
        if (!chunkRow || isExpiredAt(chunkRow.expires_at, current)) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy khối dữ liệu #' + parsed.index + '.');
        }

        const body = await s3.getObject(chunkObjectKey(id, parsed.blobId, parsed.index));
        if (!body) {
            qDelSingleChunk.run(id, parsed.blobId, parsed.index);
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy khối dữ liệu trên MinIO.');
        }

        res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': 'application/octet-stream',
            'Content-Length': body.length,
            'Cache-Control': 'no-store'
        });
        res.end(body);
        return undefined;
    }

    async function handleListChunks(req, res, urlObj) {
        if (limited(clientIp(req), 'get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const id = idFromAuthKey(token);
        if (!id) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const parsed = parseChunkParams(urlObj, false);
        if (parsed.error) return fail(res, 400, parsed.error, parsed.message);

        const rows = qListBlobChunks.all(id, parsed.blobId, now());
        let totalBytes = 0;
        const uploadedIndices = rows.map((r) => {
            totalBytes += r.size;
            return r.chunk_index;
        });

        return json(res, 200, {
            ok: true,
            id,
            blobId: parsed.blobId,
            uploadedIndices,
            totalBytes
        });
    }

    /* ---------------- API Chia sẻ tệp & thư mục (/api/share & /api/shares) ---------------- */

    function parseShareBlobIds(req, kind) {
        if (kind === 'folder') {
            const rawHeader = req.headers['x-zkv-blob-ids'];
            if (rawHeader === undefined) {
                return { ok: false, error: 'BAD_BLOB_ID', message: 'Thiếu header X-ZKV-Blob-Ids (truyền "none" nếu thư mục trống).' };
            }
            const raw = String(rawHeader).trim();
            if (!raw || raw.toLowerCase() === 'none') {
                return { ok: true, blobIds: [] };
            }
            const parts = raw.split(',').map((s) => s.trim()).filter(Boolean);
            const seen = new Set();
            for (const b of parts) {
                if (!BLOB_ID_RE.test(b)) {
                    return { ok: false, error: 'BAD_BLOB_ID', message: 'blobId không hợp lệ trong X-ZKV-Blob-Ids: ' + b };
                }
                seen.add(b);
            }
            if (seen.size > cfg.maxFilesPerVault) {
                return {
                    ok: false,
                    error: 'TOO_MANY_FILES',
                    message: 'Thư mục chia sẻ vượt quá giới hạn tối đa ' + cfg.maxFilesPerVault + ' tệp.'
                };
            }
            return { ok: true, blobIds: Array.from(seen) };
        }

        const single = String(req.headers['x-zkv-blob-id'] || '').trim();
        if (single) {
            if (!BLOB_ID_RE.test(single)) {
                return { ok: false, error: 'BAD_BLOB_ID', message: 'Header X-ZKV-Blob-Id phải gồm đúng 32 ký tự hex chữ thường.' };
            }
            return { ok: true, blobIds: [single] };
        }
        const multi = String(req.headers['x-zkv-blob-ids'] || '').trim();
        if (!multi || !BLOB_ID_RE.test(multi)) {
            return { ok: false, error: 'BAD_BLOB_ID', message: 'Header X-ZKV-Blob-Id phải gồm đúng 32 ký tự hex chữ thường.' };
        }
        return { ok: true, blobIds: [multi] };
    }

    function verifyAllBlobsComplete(secretId, blobIds, current) {
        for (const blobId of blobIds) {
            const chunkStats = qCheckBlobContinuity.get(secretId, blobId, current);
            if (!chunkStats || chunkStats.cnt === 0 || chunkStats.min_idx !== 0 || chunkStats.max_idx !== chunkStats.cnt - 1) {
                return false;
            }
        }
        return true;
    }

    async function handleCreateShare(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const secretId = idFromAuthKey(token);
        if (!secretId) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const current = now();
        const secretRow = qGet.get(secretId);
        if (!secretRow) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này.');
        }
        if (isExpiredAt(secretRow.expires_at, current)) {
            qDel.run(secretId);
            qDelVaultMeta.run(secretId);
            await s3.deleteObject(secretId + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(secretId);
            await purgeAllSharesForSecret(secretId);
            return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
        }

        const shareId = String(req.headers['x-zkv-share-id'] || '').trim();
        if (!BLOB_ID_RE.test(shareId)) {
            return fail(res, 400, 'BAD_SHARE_ID', 'Header X-ZKV-Share-Id phải gồm đúng 32 ký tự hex chữ thường.');
        }

        const kind = String(req.headers['x-zkv-share-kind'] || 'file').trim().toLowerCase();
        if (!ALLOWED_SHARE_KINDS.has(kind)) {
            return fail(res, 400, 'BAD_SHARE_KIND', 'Loại chia sẻ chưa hỗ trợ: "' + kind + '" (hiện hỗ trợ: file, folder).');
        }

        const parsedBlobs = parseShareBlobIds(req, kind);
        if (!parsedBlobs.ok) {
            return fail(res, 400, parsedBlobs.error, parsedBlobs.message);
        }
        const blobIds = parsedBlobs.blobIds;

        const mode = String(req.headers['x-zkv-share-mode'] || 'ro').trim().toLowerCase();
        if (!ALLOWED_SHARE_MODES.has(mode)) {
            return fail(res, 400, 'BAD_SHARE_MODE', 'Chế độ chia sẻ chưa hỗ trợ: "' + mode + '" (hiện hỗ trợ: ro).');
        }

        let ttlSeconds = 0;
        if (req.headers['x-zkv-ttl'] !== undefined) {
            const parsedTtl = parseTtlSeconds(req.headers['x-zkv-ttl']);
            if (!parsedTtl.ok) return fail(res, 400, parsedTtl.error, parsedTtl.message);
            ttlSeconds = parsedTtl.ttlSeconds;
        }

        let body;
        try {
            body = await readBody(req, MAX_SHARE_MANIFEST_BYTES);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        if (body.length < MIN_CONTAINER_BYTES || body[0] !== VERSION_SHARE) {
            return fail(res, 400, 'BAD_SHARE_CONTAINER', 'Gói Share Manifest không hợp lệ (cần byte đầu 0x06 và thẻ GCM).');
        }

        if (!verifyAllBlobsComplete(secretId, blobIds, current)) {
            return fail(res, 400, 'INCOMPLETE_CHUNKS', 'Tệp cần chia sẻ không tồn tại hoặc chưa đủ khối dữ liệu trong kho.');
        }

        if (qGetShare.get(shareId)) {
            return fail(res, 409, 'SHARE_EXISTS', 'Mã liên kết chia sẻ này đã tồn tại.');
        }

        const activeCount = qCountSharesBySecret.get(secretId).cnt;
        if (activeCount >= MAX_SHARES_PER_VAULT) {
            return fail(res, 400, 'TOO_MANY_SHARES', 'Kho đã đạt giới hạn tối đa ' + MAX_SHARES_PER_VAULT + ' liên kết chia sẻ.');
        }

        const expiresAt = computeExpiresAt(ttlSeconds, current);
        const primaryBlobId = kind === 'file' ? blobIds[0] : '';
        await s3.putObject(shareObjectKey(shareId), body);
        qInsertShare.run(shareId, secretId, primaryBlobId, kind, mode, current, current, expiresAt);
        for (const bId of blobIds) {
            qInsertShareBlob.run(shareId, bId);
        }

        return json(res, 201, {
            ok: true,
            shareId,
            kind,
            blobId: primaryBlobId,
            blobIds,
            mode,
            version: 1,
            createdAt: current,
            expiresAt,
            ttlSeconds
        });
    }

    async function handleUpdateShare(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const secretId = idFromAuthKey(token);
        if (!secretId) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const current = now();
        const secretRow = qGet.get(secretId);
        if (!secretRow) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này.');
        }
        if (isExpiredAt(secretRow.expires_at, current)) {
            qDel.run(secretId);
            qDelVaultMeta.run(secretId);
            await s3.deleteObject(secretId + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(secretId);
            await purgeAllSharesForSecret(secretId);
            return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
        }

        const shareId = String(req.headers['x-zkv-share-id'] || '').trim();
        if (!BLOB_ID_RE.test(shareId)) {
            return fail(res, 400, 'BAD_SHARE_ID', 'Header X-ZKV-Share-Id phải gồm đúng 32 ký tự hex chữ thường.');
        }

        const shareRow = qGetShare.get(shareId);
        if (!shareRow || shareRow.secret_id !== secretId) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy liên kết chia sẻ này trong kho của bạn.');
        }
        if (isExpiredAt(shareRow.expires_at, current)) {
            deleteShareRecords(shareId);
            await s3.deleteObject(shareObjectKey(shareId)).catch(() => {});
            return fail(res, 404, 'EXPIRED', 'Liên kết chia sẻ đã hết hạn.');
        }

        const requestedKind = req.headers['x-zkv-share-kind'] !== undefined
            ? String(req.headers['x-zkv-share-kind']).trim().toLowerCase()
            : shareRow.kind;
        if (!ALLOWED_SHARE_KINDS.has(requestedKind) || requestedKind !== shareRow.kind) {
            return fail(res, 400, 'BAD_SHARE_KIND', 'Không thể thay đổi loại của liên kết chia sẻ hiện có.');
        }

        const parsedBlobs = parseShareBlobIds(req, shareRow.kind);
        if (!parsedBlobs.ok) {
            return fail(res, 400, parsedBlobs.error, parsedBlobs.message);
        }
        const blobIds = parsedBlobs.blobIds;

        let body;
        try {
            body = await readBody(req, MAX_SHARE_MANIFEST_BYTES);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        if (body.length < MIN_CONTAINER_BYTES || body[0] !== VERSION_SHARE) {
            return fail(res, 400, 'BAD_SHARE_CONTAINER', 'Gói Share Manifest không hợp lệ (cần byte đầu 0x06 và thẻ GCM).');
        }

        if (!verifyAllBlobsComplete(secretId, blobIds, current)) {
            return fail(res, 400, 'INCOMPLETE_CHUNKS', 'Có tệp trong thư mục chia sẻ chưa tải lên đủ khối dữ liệu.');
        }

        const newVersion = shareRow.version + 1;
        await s3.putObject(shareObjectKey(shareId), body);
        qUpdateShare.run(newVersion, current, shareId, secretId);
        qDelShareBlobs.run(shareId);
        for (const bId of blobIds) {
            qInsertShareBlob.run(shareId, bId);
        }

        return json(res, 200, {
            ok: true,
            shareId,
            kind: shareRow.kind,
            blobId: shareRow.kind === 'file' ? blobIds[0] : '',
            blobIds,
            mode: shareRow.mode,
            version: newVersion,
            updatedAt: current,
            expiresAt: shareRow.expires_at
        });
    }

    async function handleListShares(req, res, urlObj) {
        if (limited(clientIp(req), 'get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const secretId = idFromAuthKey(token);
        if (!secretId) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const current = now();
        const secretRow = qGet.get(secretId);
        if (!secretRow || isExpiredAt(secretRow.expires_at, current)) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này.');
        }

        const filterBlobId = (urlObj.searchParams.get('blobId') || '').trim();
        if (filterBlobId && !BLOB_ID_RE.test(filterBlobId)) {
            return fail(res, 400, 'BAD_BLOB_ID', 'Tham số blobId không hợp lệ.');
        }

        const filterKind = (urlObj.searchParams.get('kind') || '').trim().toLowerCase();
        if (filterKind && !ALLOWED_SHARE_KINDS.has(filterKind)) {
            return fail(res, 400, 'BAD_SHARE_KIND', 'Tham số kind không hợp lệ.');
        }

        const rows = qListSharesBySecret.all(secretId);
        const active = [];
        for (const r of rows) {
            if (isExpiredAt(r.expires_at, current)) {
                deleteShareRecords(r.share_id);
                s3.deleteObject(shareObjectKey(r.share_id)).catch(() => {});
                continue;
            }
            if (filterKind && r.kind !== filterKind) continue;
            const blobIds = qListShareBlobs.all(r.share_id).map((x) => x.blob_id);
            if (filterBlobId && r.blob_id !== filterBlobId && !blobIds.includes(filterBlobId)) continue;
            active.push({
                shareId: r.share_id,
                kind: r.kind,
                blobId: r.blob_id,
                blobIds,
                mode: r.mode,
                version: r.version,
                createdAt: r.created_at,
                updatedAt: r.updated_at,
                expiresAt: r.expires_at
            });
        }

        return json(res, 200, { ok: true, shares: active });
    }

    async function handleDeleteShare(req, res, urlObj) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const secretId = idFromAuthKey(token);
        if (!secretId) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const shareId = (urlObj.searchParams.get('shareId') || '').trim();
        if (!BLOB_ID_RE.test(shareId)) {
            return fail(res, 400, 'BAD_SHARE_ID', 'Tham số shareId phải gồm đúng 32 ký tự hex chữ thường.');
        }

        const resDel = qDelShareOwned.run(shareId, secretId);
        if (!resDel || resDel.changes === 0) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy liên kết chia sẻ này trong kho của bạn.');
        }
        qDelShareBlobs.run(shareId);
        await s3.deleteObject(shareObjectKey(shareId)).catch(() => {});
        return json(res, 200, { ok: true, shareId });
    }

    async function resolveActiveShareForRecipient(req, res) {
        const token = tokenFrom(req);
        if (!token) {
            fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization của liên kết chia sẻ.');
            return null;
        }
        const shareId = shareIdFromAuthKey(token);
        if (!shareId) {
            fail(res, 401, 'UNAUTHORIZED', 'shareAuthKey không hợp lệ.');
            return null;
        }

        const current = now();
        const shareRow = qGetShare.get(shareId);
        if (!shareRow) {
            fail(res, 404, 'NOT_FOUND', 'Liên kết chia sẻ không tồn tại hoặc đã bị thu hồi.');
            return null;
        }
        if (isExpiredAt(shareRow.expires_at, current)) {
            deleteShareRecords(shareId);
            await s3.deleteObject(shareObjectKey(shareId)).catch(() => {});
            fail(res, 404, 'EXPIRED', 'Liên kết chia sẻ đã hết hạn.');
            return null;
        }

        const secretRow = qGet.get(shareRow.secret_id);
        if (!secretRow || isExpiredAt(secretRow.expires_at, current)) {
            deleteShareRecords(shareId);
            await s3.deleteObject(shareObjectKey(shareId)).catch(() => {});
            fail(res, 404, 'EXPIRED', 'Kho chứa tệp được chia sẻ không còn tồn tại hoặc đã hết hạn.');
            return null;
        }

        let effectiveExpiresAt = 0;
        if (shareRow.expires_at > 0 && secretRow.expires_at > 0) {
            effectiveExpiresAt = Math.min(shareRow.expires_at, secretRow.expires_at);
        } else {
            effectiveExpiresAt = shareRow.expires_at || secretRow.expires_at || 0;
        }

        return { shareRow, effectiveExpiresAt, current };
    }

    async function handleGetShare(req, res) {
        if (limited(clientIp(req), 'get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const resolved = await resolveActiveShareForRecipient(req, res);
        if (!resolved) return undefined;
        const { shareRow, effectiveExpiresAt, current } = resolved;

        if (shareRow.kind !== 'folder') {
            const chunkStats = qCheckBlobContinuity.get(shareRow.secret_id, shareRow.blob_id, current);
            if (!chunkStats || chunkStats.cnt === 0 || chunkStats.min_idx !== 0 || chunkStats.max_idx !== chunkStats.cnt - 1) {
                deleteShareRecords(shareRow.share_id);
                await s3.deleteObject(shareObjectKey(shareRow.share_id)).catch(() => {});
                return fail(res, 404, 'NOT_FOUND', 'Tệp được chia sẻ không còn tồn tại trong kho.');
            }
        }

        const body = await s3.getObject(shareObjectKey(shareRow.share_id));
        if (!body) {
            deleteShareRecords(shareRow.share_id);
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy gói thông tin chia sẻ trên MinIO.');
        }

        res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': 'application/octet-stream',
            'Content-Length': body.length,
            'Cache-Control': 'no-store',
            'X-ZKV-Share-Kind': shareRow.kind || 'file',
            'X-ZKV-Share-Mode': shareRow.mode,
            'X-ZKV-Share-Version': String(shareRow.version),
            'X-ZKV-Share-Expires': String(effectiveExpiresAt)
        });
        res.end(body);
        return undefined;
    }

    async function handleGetShareChunk(req, res, urlObj) {
        if (limited(clientIp(req), 'chunk_get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu tải khối. Thử lại sau giây lát.');
        }

        const rawIdx = (urlObj.searchParams.get('index') || '').trim();
        if (!/^\d+$/.test(rawIdx)) {
            return fail(res, 400, 'BAD_CHUNK_INDEX', 'Tham số index phải là số nguyên không âm.');
        }
        const index = Number(rawIdx);
        if (!Number.isSafeInteger(index) || index < 0 || index >= cfg.maxChunks) {
            return fail(res, 400, 'BAD_CHUNK_INDEX', 'Chỉ số khối vượt ngoài phạm vi cho phép.');
        }

        const resolved = await resolveActiveShareForRecipient(req, res);
        if (!resolved) return undefined;
        const { shareRow, current } = resolved;

        let targetBlobId = shareRow.blob_id;
        if (shareRow.kind === 'folder') {
            const reqBlobId = (urlObj.searchParams.get('blobId') || '').trim();
            if (!BLOB_ID_RE.test(reqBlobId)) {
                return fail(res, 400, 'BAD_BLOB_ID', 'Tham số blobId phải gồm đúng 32 ký tự hex chữ thường.');
            }
            if (!qHasShareBlob.get(shareRow.share_id, reqBlobId)) {
                return fail(res, 404, 'NOT_FOUND', 'Tệp yêu cầu không nằm trong thư mục được chia sẻ.');
            }
            targetBlobId = reqBlobId;
        } else {
            const reqBlobId = (urlObj.searchParams.get('blobId') || '').trim();
            if (reqBlobId && reqBlobId !== shareRow.blob_id) {
                return fail(res, 404, 'NOT_FOUND', 'Tệp yêu cầu không khớp với liên kết chia sẻ.');
            }
        }

        // Chỉ cấp đúng khối của (shareRow.secret_id, targetBlobId) — tuyệt đối không cho đọc tệp khác
        const chunkRow = qGetChunk.get(shareRow.secret_id, targetBlobId, index);
        if (!chunkRow || isExpiredAt(chunkRow.expires_at, current)) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy khối dữ liệu #' + index + '.');
        }

        const body = await s3.getObject(chunkObjectKey(shareRow.secret_id, targetBlobId, index));
        if (!body) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy khối dữ liệu trên MinIO.');
        }

        res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': 'application/octet-stream',
            'Content-Length': body.length,
            'Cache-Control': 'no-store'
        });
        res.end(body);
        return undefined;
    }

    /* ---------------- file tĩnh ---------------- */

    const SOURCE_ASSETS = new Map([
        ['/crypto.js', path.join(__dirname, 'crypto.js')],
        ['/keycode.js', path.join(__dirname, 'keycode.js')],
        ['/zip.js', path.join(__dirname, 'zip.js')],
        ['/diff.js', path.join(__dirname, 'diff.js')],
        ['/search.js', path.join(__dirname, 'search.js')]
    ]);

    function resolveStatic(pathname) {
        const alias = SOURCE_ASSETS.get(pathname);
        if (alias) return alias;

        const rel = pathname === '/' ? 'index.html' : decodeURIComponent(pathname).replace(/^\/+/, '');
        const file = path.resolve(publicDir, rel);
        return file.startsWith(path.resolve(publicDir)) ? file : null;
    }

    async function serveStatic(req, res, pathname) {
        const file = resolveStatic(pathname);
        if (!file) return fail(res, 403, 'FORBIDDEN', 'Đường dẫn không hợp lệ.');

        let stat;
        try {
            stat = await fsp.stat(file);
        } catch {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy trang.');
        }
        if (stat.isDirectory()) return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy trang.');

        res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
            'Content-Length': stat.size,
            'Cache-Control': 'no-cache'
        });
        fs.createReadStream(file).pipe(res);
        return undefined;
    }

    /* ---------------- router ---------------- */

    const server = http.createServer(async (req, res) => {
        try {
            const urlObj = new URL(req.url, 'http://localhost');
            const { pathname } = urlObj;

            if (pathname === '/api/health') {
                return json(res, 200, {
                    ok: true,
                    service: 'zk-vault-drive',
                    storage: 'minio-s3',
                    maxFileBytes: cfg.maxTotalBytes,
                    maxVaultBytes: cfg.maxVaultBytes,
                    maxChunkBytes: cfg.maxChunkBytes,
                    defaultTtlSeconds: cfg.ttlSeconds,
                    minTtlSeconds: cfg.minTtlSeconds,
                    maxTtlSeconds: cfg.maxTtlSeconds,
                    time: now()
                });
            }
            if (pathname === '/api/secret') {
                if (req.method === 'POST') return await handlePost(req, res);
                if (req.method === 'GET') return await handleGet(req, res);
                if (req.method === 'PUT') return await handlePut(req, res);
                if (req.method === 'DELETE') return await handleDelete(req, res);
                res.setHeader('Allow', 'GET, POST, PUT, DELETE');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/secret/expiry') {
                if (req.method === 'PATCH') return await handlePatchExpiry(req, res);
                res.setHeader('Allow', 'PATCH');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/secret/chunk') {
                if (req.method === 'PUT') return await handlePutChunk(req, res, urlObj);
                if (req.method === 'GET') return await handleGetChunk(req, res, urlObj);
                res.setHeader('Allow', 'GET, PUT');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/secret/chunks') {
                if (req.method === 'GET') return await handleListChunks(req, res, urlObj);
                res.setHeader('Allow', 'GET');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/share') {
                if (req.method === 'POST') return await handleCreateShare(req, res);
                if (req.method === 'GET') return await handleGetShare(req, res);
                if (req.method === 'PUT') return await handleUpdateShare(req, res);
                if (req.method === 'DELETE') return await handleDeleteShare(req, res, urlObj);
                res.setHeader('Allow', 'GET, POST, PUT, DELETE');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/shares') {
                if (req.method === 'GET') return await handleListShares(req, res, urlObj);
                res.setHeader('Allow', 'GET');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/share/chunk') {
                if (req.method === 'GET') return await handleGetShareChunk(req, res, urlObj);
                res.setHeader('Allow', 'GET');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname.startsWith('/api/')) {
                return fail(res, 404, 'NOT_FOUND', 'API không tồn tại.');
            }
            if (req.method === 'GET' || req.method === 'HEAD') {
                return await serveStatic(req, res, pathname);
            }
            return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
        } catch (err) {
            if (!res.headersSent) fail(res, 500, 'INTERNAL', 'Lỗi máy chủ: ' + err.message);
            else res.destroy();
            return undefined;
        }
    });

    const closeOriginal = server.close.bind(server);
    server.close = (cb) => {
        clearInterval(sweeper);
        clearInterval(bucketCleaner);
        server.closeIdleConnections?.();
        closeOriginal(() => {
            try { db.close(); } catch { /* bỏ qua */ }
            if (cb) cb();
        });
    };

    return { server, db, cfg, dataDir, s3, sweepExpired };
}

/* ------------------------------------------------------------------ */

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function isLocalS3Endpoint(endpoint) {
    try {
        const host = new URL(endpoint).hostname.toLowerCase().replace(/^\[|\]$/g, '');
        return host === '127.0.0.1' || host === 'localhost' || host === '::1';
    } catch {
        return false;
    }
}

async function ensureMinioReady(s3Client) {
    try {
        await s3Client.ensureBucket();
        return;
    } catch (firstErr) {
        if (process.env.AUTO_START_MINIO === '0' || !isLocalS3Endpoint(s3Client.cfg.endpoint)) {
            throw new Error(
                'Không kết nối được S3/MinIO tại ' + s3Client.cfg.endpoint + ': ' + firstErr.message
            );
        }
    }

    const projectRoot = path.join(__dirname, '..');
    console.log('MinIO chưa chạy — đang tự động khởi động bằng "docker compose up -d"...');

    try {
        execFileSync('docker', ['compose', 'up', '-d'], {
            cwd: projectRoot,
            stdio: 'inherit'
        });
    } catch (err) {
        throw new Error(
            'Không thể chạy "docker compose up -d". Hãy chắc chắn Docker Desktop đang mở.\n' +
            'Chi tiết: ' + err.message
        );
    }

    const deadline = Date.now() + 20_000;
    let lastErr = null;
    while (Date.now() < deadline) {
        try {
            await s3Client.ensureBucket();
            return;
        } catch (err) {
            lastErr = err;
            await sleep(500);
        }
    }

    throw new Error(
        'Đã chạy Docker nhưng MinIO tại ' + s3Client.cfg.endpoint + ' chưa sẵn sàng sau 20 giây: ' +
        (lastErr ? lastErr.message : 'timeout')
    );
}

if (require.main === module) {
    (async () => {
        const s3Client = createS3Client();
        try {
            await ensureMinioReady(s3Client);
        } catch (err) {
            console.error('[LỖI KHỞI ĐỘNG MINIO]', err.message);
            process.exit(1);
        }

        const { server, cfg, dataDir } = createServer({ s3: s3Client });
        server.listen(cfg.port, cfg.host, () => {
            console.log('ZK-Vault Drive chạy tại http://' + cfg.host + ':' + cfg.port);
            console.log('  hạn mức kho: ' + Math.round(cfg.maxVaultBytes / (1024 * 1024)) + ' MB / kho (tệp tối đa ' +
                Math.round(cfg.maxTotalBytes / (1024 * 1024)) + ' MB, chia khối 4 MB)');
            console.log('  tự huỷ     : ' + (cfg.ttlSeconds === 0
                ? 'mặc định không tự huỷ (người dùng tự cấu hình)'
                : Math.round(cfg.ttlSeconds / 86400) + ' ngày'));
            console.log('  metadata   : SQLite (' + path.join(dataDir, 'vault.db') + ')');
            console.log('  bản mã     : MinIO S3 (' + s3Client.cfg.endpoint + ' / bucket: ' + s3Client.cfg.bucket + ')');
        });
    })();
}

module.exports = { createServer, ensureMinioReady };
