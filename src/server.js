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
 *   POST   /api/secret         Bearer <authKey> [+ X-ZKV-TTL] (framed body hoặc + X-ZKV-Blob-Ids)   body: Drive Manifest (0x05)
 *   GET    /api/secret         Bearer <authKey>                                  trả <id>.zkv + X-ZKV-Version + X-ZKV-Expires
 *   PUT    /api/secret         Bearer <authKey> + X-ZKV-If-Version [+ X-ZKV-TTL] (framed body hoặc + X-ZKV-Blob-Ids)
 *   PATCH  /api/secret/expiry  Bearer <authKey> + X-ZKV-TTL (hoặc JSON { ttlSeconds })
 *   DELETE /api/secret         Bearer <authKey>
 *   PUT    /api/secret/chunk   Bearer <authKey> ?blobId=<32hex>&index=<n>        body: gói .part (0x04)
 *   GET    /api/secret/chunk   Bearer <authKey> ?blobId=<32hex>&index=<n>
 *   GET    /api/secret/chunks  Bearer <authKey> ?blobId=<32hex>
 *   POST   /api/share          Bearer <vaultAuthKey> + X-ZKV-Share-Id [+ X-ZKV-TTL] (framed body hoặc + X-ZKV-Blob-Id[s])  body: gói 0x06
 *   GET    /api/shares         Bearer <vaultAuthKey> [?blobId=<32hex>]
 *   DELETE /api/share          Bearer <vaultAuthKey> ?shareId=<32hex>
 *   PUT    /api/share          Bearer <vaultAuthKey> + X-ZKV-Share-Id (framed body hoặc + X-ZKV-Blob-Ids)  body: gói 0x06
 *   GET    /api/share          Bearer <shareAuthKey>                             trả shares/<shareId>.zks
 *   GET    /api/share/chunk    Bearer <shareAuthKey> ?index=<n>                  trả khối .part chỉ-đọc của tệp
 *   GET    /api/health
 *   GET    /api/ready
 */
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');
const { createS3Client, validateProductionS3Config } = require('./s3.js');

function envNonNegNumber(name, fallback) {
    const raw = process.env[name];
    if (raw === undefined || String(raw).trim() === '') return fallback;
    const n = Number(raw);
    return Number.isFinite(n) && n >= 0 ? n : fallback;
}

const DEFAULTS = {
    port: Number(process.env.PORT || 8787),
    host: process.env.HOST || '127.0.0.1',
    maxBytes: 10 * 1024 * 1024,                                     // 10 MB — dư sức chứa bản đồ cây thư mục hàng nghìn mục
    maxChunkBytes: 8 * 1024 * 1024,                                 // 8 MB — giới hạn mỗi khối .part riêng lẻ (chuẩn 4 MB)
    maxTotalBytes: Number(process.env.MAX_FILE_MB || 2048) * 1024 * 1024,  // 2 GB mặc định / tệp
    maxVaultBytes: Number(process.env.MAX_VAULT_MB || 5120) * 1024 * 1024, // 5 GB mặc định / toàn bộ kho
    maxGlobalBytes: envNonNegNumber('MAX_GLOBAL_MB', 51200) * 1024 * 1024, // 50 GB mặc định / toàn server (0 = không giới hạn)
    maxGlobalOrphanBytes: envNonNegNumber('MAX_ORPHAN_MB', 10240) * 1024 * 1024, // 10 GB mặc định cho khối tải dở chưa gắn kho
    maxDropBytes: envNonNegNumber('MAX_DROP_MB', 1024) * 1024 * 1024,      // 1 GB mặc định / mỗi Hòm nhận tệp
    maxDropUnsubmittedBlobs: Math.floor(envNonNegNumber('MAX_DROP_UNSUBMITTED_BLOBS', 10)), // tối đa 10 tệp đang tải dở / hòm nhận
    dropOrphanTtlSeconds: Math.floor(envNonNegNumber('DROP_ORPHAN_TTL_SECONDS', 2 * 3600)), // 2 giờ cho tệp tải dở trong hòm nhận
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
    rateMaxChunkGet: 2400,
    uploadByteWindowMs: 60 * 60 * 1000,                             // cửa sổ 1 giờ cho hạn mức byte tải lên theo IP
    rateMaxUploadBytes: envNonNegNumber('MAX_UPLOAD_MB_PER_HOUR', 10240) * 1024 * 1024, // 10 GB / giờ / IP (0 = không giới hạn)
    trustProxy: process.env.TRUST_PROXY === '1',
    trustProxyHeader: (process.env.TRUST_PROXY_HEADER || '').trim().toLowerCase(),
    trustProxyHops: Math.max(1, Math.floor(envNonNegNumber('TRUST_PROXY_HOPS', 1))),
    maxRateBuckets: Math.max(100, Math.floor(envNonNegNumber('MAX_RATE_BUCKETS', 50000))),
    s3DeleteConcurrency: Math.max(1, Math.floor(envNonNegNumber('S3_DELETE_CONCURRENCY', 16))),
    s3DeleteRetryBaseMs: Math.max(10, Math.floor(envNonNegNumber('S3_DELETE_RETRY_BASE_MS', 5000))),
    sweepIntervalMs: 10 * 60 * 1000,
    deleteFlushIntervalMs: 30 * 1000,
    keepAliveTimeoutMs: Math.max(1000, Math.floor(envNonNegNumber('HTTP_KEEP_ALIVE_TIMEOUT_MS', 61000))),
    headersTimeoutMs: Math.max(2000, Math.floor(envNonNegNumber('HTTP_HEADERS_TIMEOUT_MS', 65000))),
    requestTimeoutMs: Math.max(1000, Math.floor(envNonNegNumber('HTTP_REQUEST_TIMEOUT_MS', 120000))),
    shutdownTimeoutMs: Math.max(1000, Math.floor(envNonNegNumber('SHUTDOWN_TIMEOUT_MS', 15000))),
    enableHsts: process.env.ENABLE_HSTS === '1' || (process.env.ENABLE_HSTS !== '0' && String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production'),
    hstsMaxAgeSeconds: Math.max(0, Math.floor(envNonNegNumber('HSTS_MAX_AGE_SECONDS', 31536000))),
    exposeErrorDetails: String(process.env.NODE_ENV || '').trim().toLowerCase() === 'development',
    accessLog: process.env.ACCESS_LOG === '1' || (process.env.ACCESS_LOG !== '0' && String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production'),
    readyCacheMs: Math.floor(envNonNegNumber('READY_CACHE_MS', 3000)),
    logWriter: null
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
const FRAMED_MANIFEST_CONTENT_TYPE = 'application/vnd.zkv.framed+octet-stream';
const MAX_FRAMED_META_BYTES = 256 * 1024;
const MAX_SHARES_PER_VAULT = 200;
const MAX_DROP_INFO_BYTES = 64 * 1024;
const MAX_DROP_ENVELOPE_BYTES = 64 * 1024;
const MAX_DROPS_PER_VAULT = 100;
const DEFAULT_DROP_MAX_ITEMS = 100;
const MAX_DROP_MAX_ITEMS = 500;
const VERSION_CHUNK_PART = 0x04;
const VERSION_DRIVE = 0x05;
const VERSION_SHARE = 0x06;
const VERSION_DROP_ENVELOPE = 0x07;
const VERSION_DROP_INFO = 0x08;
const MIN_DROP_ENVELOPE_BYTES = 1 + 65 + 12 + 16; // 0x07 + ephPub(65B) + IV(12B) + tag(16B)
const BLOB_ID_RE = /^[0-9a-f]{32}$/;
const ALLOWED_SHARE_MODES = new Set(['ro', 'rw']);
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
    if (options.dropOrphanTtlSeconds == null && cfg.dropOrphanTtlSeconds > cfg.orphanChunkTtlSeconds) {
        cfg.dropOrphanTtlSeconds = cfg.orphanChunkTtlSeconds;
    }
    if (options.maxGlobalBytes == null && cfg.maxGlobalBytes > 0 && cfg.maxGlobalBytes < cfg.maxVaultBytes) {
        cfg.maxGlobalBytes = cfg.maxVaultBytes;
    }
    if (options.maxGlobalOrphanBytes == null && cfg.maxGlobalBytes > 0 && cfg.maxGlobalOrphanBytes > cfg.maxGlobalBytes) {
        cfg.maxGlobalOrphanBytes = cfg.maxGlobalBytes;
    }
    if (options.maxDropBytes == null && cfg.maxDropBytes > 0 && cfg.maxDropBytes > cfg.maxVaultBytes) {
        cfg.maxDropBytes = cfg.maxVaultBytes;
    }
    const dataDir = cfg.dataDir || path.join(__dirname, '..', 'data');
    const publicDir = cfg.publicDir || path.join(__dirname, '..', 'public');
    const now = cfg.now || (() => Date.now());
    const responseSecurityHeaders = cfg.enableHsts
        ? { ...SECURITY_HEADERS, 'Strict-Transport-Security': `max-age=${cfg.hstsMaxAgeSeconds}; includeSubDomains` }
        : SECURITY_HEADERS;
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
        PRAGMA busy_timeout = 5000;
        PRAGMA synchronous = NORMAL;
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
            committed   INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (secret_id, blob_id, chunk_index)
        );
        CREATE INDEX IF NOT EXISTS idx_secret_chunks_expires ON secret_chunks(expires_at);
        CREATE INDEX IF NOT EXISTS idx_secret_chunks_committed ON secret_chunks(committed, expires_at);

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

        CREATE TABLE IF NOT EXISTS drops (
            drop_id        TEXT PRIMARY KEY,
            secret_id      TEXT NOT NULL,
            max_items      INTEGER NOT NULL DEFAULT 100,
            max_file_bytes INTEGER NOT NULL DEFAULT 0,
            created_at     INTEGER NOT NULL,
            expires_at     INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_drops_secret ON drops(secret_id);
        CREATE INDEX IF NOT EXISTS idx_drops_expires ON drops(expires_at);

        CREATE TABLE IF NOT EXISTS drop_items (
            item_id     TEXT PRIMARY KEY,
            drop_id     TEXT NOT NULL,
            secret_id   TEXT NOT NULL,
            blob_id     TEXT NOT NULL,
            size_bytes  INTEGER NOT NULL,
            chunk_count INTEGER NOT NULL,
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_drop_items_secret ON drop_items(secret_id);
        CREATE INDEX IF NOT EXISTS idx_drop_items_drop ON drop_items(drop_id);
        CREATE INDEX IF NOT EXISTS idx_drop_items_expires ON drop_items(expires_at);

        CREATE TABLE IF NOT EXISTS drop_blobs (
            blob_id    TEXT PRIMARY KEY,
            drop_id    TEXT NOT NULL,
            secret_id  TEXT NOT NULL,
            item_id    TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_drop_blobs_secret ON drop_blobs(secret_id);
        CREATE INDEX IF NOT EXISTS idx_drop_blobs_drop ON drop_blobs(drop_id);
        CREATE INDEX IF NOT EXISTS idx_drop_blobs_drop_item ON drop_blobs(drop_id, item_id, created_at);

        CREATE TABLE IF NOT EXISTS pending_s3_deletes (
            object_key    TEXT PRIMARY KEY,
            attempts      INTEGER NOT NULL DEFAULT 0,
            next_retry_at INTEGER NOT NULL DEFAULT 0,
            created_at    INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pending_s3_deletes_retry ON pending_s3_deletes(next_retry_at);
    `);

    const shareCols = db.prepare('PRAGMA table_info(shares)').all();
    if (!shareCols.some((c) => c.name === 'kind')) {
        db.exec("ALTER TABLE shares ADD COLUMN kind TEXT NOT NULL DEFAULT 'file'");
    }
    const chunkCols = db.prepare('PRAGMA table_info(secret_chunks)').all();
    if (!chunkCols.some((c) => c.name === 'committed')) {
        db.exec('ALTER TABLE secret_chunks ADD COLUMN committed INTEGER NOT NULL DEFAULT 1');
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
    const qInsertSecret = db.prepare('INSERT INTO secrets (id, created_at, expires_at) VALUES (?, ?, ?)');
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
    const qCompareAndSwapVaultMeta = db.prepare(
        'UPDATE vault_meta SET manifest_version = ?, updated_at = ? WHERE secret_id = ? AND manifest_version = ?'
    );
    const qDelVaultMeta = db.prepare('DELETE FROM vault_meta WHERE secret_id = ?');

    const qEnqueueS3Delete = db.prepare(
        'INSERT OR IGNORE INTO pending_s3_deletes (object_key, attempts, next_retry_at, created_at) VALUES (?, 0, 0, ?)'
    );
    const qPickPendingS3Deletes = db.prepare(
        'SELECT object_key, attempts FROM pending_s3_deletes WHERE next_retry_at <= ? ORDER BY next_retry_at ASC, created_at ASC LIMIT ?'
    );
    const qDoneS3Delete = db.prepare('DELETE FROM pending_s3_deletes WHERE object_key = ?');
    const qFailS3Delete = db.prepare(
        'UPDATE pending_s3_deletes SET attempts = ?, next_retry_at = ? WHERE object_key = ?'
    );
    const qCountPendingS3Deletes = db.prepare('SELECT COUNT(*) AS cnt FROM pending_s3_deletes');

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
        'SELECT COALESCE(SUM(size), 0) AS total FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND chunk_index != ? AND (expires_at = 0 OR expires_at > ?)'
    );
    const qSumVaultOtherChunks = db.prepare(
        'SELECT COALESCE(SUM(size), 0) AS total FROM secret_chunks WHERE secret_id = ? AND NOT (blob_id = ? AND chunk_index = ?) AND (expires_at = 0 OR expires_at > ?)'
    );
    const qSumGlobalOtherChunks = db.prepare(`
        SELECT COALESCE(SUM(size), 0) AS total
        FROM secret_chunks
        WHERE NOT (secret_id = ? AND blob_id = ? AND chunk_index = ?)
          AND (expires_at = 0 OR expires_at > ?)
    `);
    const qSumGlobalOrphanOtherChunks = db.prepare(`
        SELECT COALESCE(SUM(size), 0) AS total
        FROM secret_chunks
        WHERE committed = 0
          AND NOT (secret_id = ? AND blob_id = ? AND chunk_index = ?)
          AND (expires_at = 0 OR expires_at > ?)
    `);
    const qSumDropOtherChunks = db.prepare(`
        SELECT COALESCE(SUM(sc.size), 0) AS total
        FROM secret_chunks sc
        INNER JOIN drop_blobs db ON db.secret_id = sc.secret_id AND db.blob_id = sc.blob_id
        WHERE db.drop_id = ?
          AND NOT (sc.blob_id = ? AND sc.chunk_index = ?)
          AND (sc.expires_at = 0 OR sc.expires_at > ?)
    `);
    const qBlobUncommittedChunks = db.prepare(
        'SELECT chunk_index FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND committed = 0'
    );
    const qDelBlobUncommittedChunks = db.prepare(
        'DELETE FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND committed = 0'
    );
    const qListBlobChunks = db.prepare(
        'SELECT chunk_index, size FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND (expires_at = 0 OR expires_at > ?) ORDER BY chunk_index ASC'
    );
    const qCheckBlobContinuity = db.prepare(`
        SELECT COUNT(*) AS cnt, MIN(chunk_index) AS min_idx, MAX(chunk_index) AS max_idx, COALESCE(SUM(size), 0) AS total
        FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND (expires_at = 0 OR expires_at > ?)
    `);
    const qRefreshBlobExpiry = db.prepare(
        'UPDATE secret_chunks SET expires_at = ?, committed = 1 WHERE secret_id = ? AND blob_id = ?'
    );
    const qUpdateAllChunksExpiry = db.prepare(
        'UPDATE secret_chunks SET expires_at = ? WHERE secret_id = ? AND committed = 1'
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

    const qHasAnyChunkForBlob = db.prepare(
        'SELECT 1 AS ok FROM secret_chunks WHERE secret_id = ? AND blob_id = ? LIMIT 1'
    );
    const qGetDrop = db.prepare(
        'SELECT drop_id, secret_id, max_items, max_file_bytes, created_at, expires_at FROM drops WHERE drop_id = ?'
    );
    const qInsertDrop = db.prepare(`
        INSERT INTO drops (drop_id, secret_id, max_items, max_file_bytes, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
    `);
    const qListDropsBySecret = db.prepare(
        'SELECT drop_id, secret_id, max_items, max_file_bytes, created_at, expires_at FROM drops WHERE secret_id = ? ORDER BY created_at DESC'
    );
    const qCountDropsBySecret = db.prepare('SELECT COUNT(*) AS cnt FROM drops WHERE secret_id = ?');
    const qDelDrop = db.prepare('DELETE FROM drops WHERE drop_id = ?');
    const qDelAllDropsOfSecret = db.prepare('DELETE FROM drops WHERE secret_id = ?');
    const qExpiredDrops = db.prepare(
        'SELECT drop_id, secret_id FROM drops WHERE expires_at > 0 AND expires_at <= ?'
    );

    const qCountDropItemsByDrop = db.prepare('SELECT COUNT(*) AS cnt FROM drop_items WHERE drop_id = ?');
    const qInsertDropItem = db.prepare(`
        INSERT INTO drop_items (item_id, drop_id, secret_id, blob_id, size_bytes, chunk_count, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const qGetDropItem = db.prepare(
        'SELECT item_id, drop_id, secret_id, blob_id, size_bytes, chunk_count, created_at, expires_at FROM drop_items WHERE item_id = ?'
    );
    const qListDropItemsByDrop = db.prepare(
        'SELECT item_id, drop_id, secret_id, blob_id, size_bytes, chunk_count, created_at, expires_at FROM drop_items WHERE drop_id = ? ORDER BY created_at ASC'
    );
    const qListDropItemsBySecret = db.prepare(
        'SELECT item_id, drop_id, secret_id, blob_id, size_bytes, chunk_count, created_at, expires_at FROM drop_items WHERE secret_id = ? ORDER BY created_at ASC'
    );
    const qDelDropItem = db.prepare('DELETE FROM drop_items WHERE item_id = ?');
    const qDelDropItemsByDrop = db.prepare('DELETE FROM drop_items WHERE drop_id = ?');
    const qDelDropItemsBySecret = db.prepare('DELETE FROM drop_items WHERE secret_id = ?');

    const qGetDropBlob = db.prepare(
        'SELECT blob_id, drop_id, secret_id, item_id, created_at FROM drop_blobs WHERE blob_id = ?'
    );
    const qInsertDropBlob = db.prepare(
        "INSERT INTO drop_blobs (blob_id, drop_id, secret_id, item_id, created_at) VALUES (?, ?, ?, '', ?)"
    );
    const qMarkDropBlobSubmitted = db.prepare(
        'UPDATE drop_blobs SET item_id = ? WHERE blob_id = ? AND drop_id = ?'
    );
    const qListDropBlobsByDrop = db.prepare('SELECT blob_id FROM drop_blobs WHERE drop_id = ?');
    const qListDropBlobsBySecret = db.prepare('SELECT blob_id FROM drop_blobs WHERE secret_id = ?');
    const qListDropBlobsWithMetaBySecret = db.prepare(
        'SELECT blob_id, item_id, created_at FROM drop_blobs WHERE secret_id = ?'
    );
    const qCountUnsubmittedDropBlobsByDrop = db.prepare(
        "SELECT COUNT(*) AS cnt FROM drop_blobs WHERE drop_id = ? AND item_id = '' AND created_at > ?"
    );
    const qListStaleDropBlobsByDrop = db.prepare(
        "SELECT blob_id, secret_id FROM drop_blobs WHERE drop_id = ? AND item_id = '' AND created_at <= ?"
    );
    const qDelDropBlobById = db.prepare('DELETE FROM drop_blobs WHERE blob_id = ?');
    const qDelDropBlobsByDrop = db.prepare('DELETE FROM drop_blobs WHERE drop_id = ?');
    const qDelDropBlobsBySecret = db.prepare('DELETE FROM drop_blobs WHERE secret_id = ?');
    const qStaleDropBlobs = db.prepare(
        "SELECT blob_id, secret_id FROM drop_blobs WHERE item_id = '' AND created_at <= ?"
    );
    const qHealthPing = db.prepare('SELECT 1 AS ok');

    function logEvent(level, fields = {}) {
        const entry = {
            ts: new Date(now()).toISOString(),
            level,
            service: 'zk-vault-drive',
            ...fields
        };
        if (typeof cfg.logWriter === 'function') {
            try { cfg.logWriter(level, entry); } catch { /* bỏ qua */ }
            return;
        }
        const stream = (level === 'error' || level === 'warn') ? process.stderr : process.stdout;
        try { stream.write(JSON.stringify(entry) + '\n'); } catch { /* bỏ qua */ }
    }

    const chunkObjectKey = (secretId, blobId, index) => `${secretId}/${blobId}/${index}.part`;
    const shareObjectKey = (shareId) => `shares/${shareId}.zks`;
    const dropInfoObjectKey = (dropId) => `drops/${dropId}.zkd`;
    const dropItemObjectKey = (dropId, itemId) => `drops/${dropId}/items/${itemId}.zke`;

    let closing = false;
    let flushInFlight = null;

    function runInTransaction(fn) {
        db.exec('BEGIN IMMEDIATE');
        try {
            const result = fn();
            db.exec('COMMIT');
            return result;
        } catch (err) {
            try { db.exec('ROLLBACK'); } catch { /* bỏ qua */ }
            throw err;
        }
    }

    async function putS3ObjectSafe(objectKey, data) {
        await s3.putObject(objectKey, data);
        if (!closing) {
            qDoneS3Delete.run(objectKey);
        }
    }

    async function flushPendingS3Deletes() {
        if (closing) return 0;
        if (flushInFlight) return flushInFlight;

        const run = (async () => {
            let deletedCount = 0;
            const concurrency = Math.max(1, Math.floor(cfg.s3DeleteConcurrency || 16));
            const baseRetryMs = Math.max(10, Math.floor(cfg.s3DeleteRetryBaseMs || 5000));

            while (!closing) {
                let rows;
                try {
                    rows = qPickPendingS3Deletes.all(now(), 200);
                } catch {
                    break;
                }
                if (rows.length === 0) break;

                let cursor = 0;
                let batchSucceeded = 0;
                const workers = [];
                const workerCount = Math.min(concurrency, rows.length);

                for (let w = 0; w < workerCount; w++) {
                    workers.push((async () => {
                        while (!closing) {
                            const idx = cursor++;
                            if (idx >= rows.length) return;
                            const row = rows[idx];
                            try {
                                await s3.deleteObject(row.object_key);
                                if (!closing) {
                                    try {
                                        qDoneS3Delete.run(row.object_key);
                                        batchSucceeded++;
                                        deletedCount++;
                                    } catch {
                                        /* db đã đóng */
                                    }
                                }
                            } catch {
                                if (!closing) {
                                    const nextAttempts = row.attempts + 1;
                                    const delay = Math.min(3600_000, baseRetryMs * Math.pow(2, Math.min(row.attempts, 10)));
                                    try {
                                        qFailS3Delete.run(nextAttempts, now() + delay, row.object_key);
                                    } catch {
                                        /* db đã đóng */
                                    }
                                }
                            }
                        }
                    })());
                }

                await Promise.all(workers);
                if (batchSucceeded === 0) break;
            }
            return deletedCount;
        })();

        flushInFlight = run;
        try {
            return await run;
        } finally {
            if (flushInFlight === run) {
                flushInFlight = null;
            }
        }
    }

    function deleteShareInTx(shareId, current) {
        qDelShareBlobs.run(shareId);
        qDelShare.run(shareId);
        qEnqueueS3Delete.run(shareObjectKey(shareId), current);
    }

    function deleteChunksForBlobInTx(secretId, blobId, current) {
        const rows = qAllChunksOfSecret.all(secretId).filter((r) => r.blob_id === blobId);
        for (const r of rows) {
            qDelSingleChunk.run(secretId, r.blob_id, r.chunk_index);
            qEnqueueS3Delete.run(chunkObjectKey(secretId, r.blob_id, r.chunk_index), current);
        }
        return rows.length;
    }

    async function purgeChunksForBlob(secretId, blobId) {
        const current = now();
        const count = runInTransaction(() => deleteChunksForBlobInTx(secretId, blobId, current));
        if (count > 0) await flushPendingS3Deletes();
    }

    function deleteSingleDropInTx(dropRow, current) {
        const dropId = dropRow.drop_id;
        const secretId = dropRow.secret_id;
        const itemRows = qListDropItemsByDrop.all(dropId);
        const blobRows = qListDropBlobsByDrop.all(dropId);

        qDelDropItemsByDrop.run(dropId);
        qDelDropBlobsByDrop.run(dropId);
        qDelDrop.run(dropId);

        qEnqueueS3Delete.run(dropInfoObjectKey(dropId), current);
        for (const it of itemRows) {
            qEnqueueS3Delete.run(dropItemObjectKey(dropId, it.item_id), current);
        }
        if (blobRows.length > 0) {
            const dropBlobSet = new Set(blobRows.map((b) => b.blob_id));
            const secretChunks = qAllChunksOfSecret.all(secretId);
            for (const ch of secretChunks) {
                if (dropBlobSet.has(ch.blob_id)) {
                    qDelSingleChunk.run(secretId, ch.blob_id, ch.chunk_index);
                    qEnqueueS3Delete.run(chunkObjectKey(secretId, ch.blob_id, ch.chunk_index), current);
                }
            }
        }
    }

    async function purgeSingleDrop(dropRow) {
        const current = now();
        runInTransaction(() => deleteSingleDropInTx(dropRow, current));
        await flushPendingS3Deletes();
    }

    function deleteAllDropsForSecretInTx(secretId, current) {
        const dropRows = qListDropsBySecret.all(secretId);
        const itemRows = qListDropItemsBySecret.all(secretId);
        qDelDropItemsBySecret.run(secretId);
        qDelDropBlobsBySecret.run(secretId);
        qDelAllDropsOfSecret.run(secretId);
        for (const d of dropRows) {
            qEnqueueS3Delete.run(dropInfoObjectKey(d.drop_id), current);
        }
        for (const it of itemRows) {
            qEnqueueS3Delete.run(dropItemObjectKey(it.drop_id, it.item_id), current);
        }
    }

    function deleteAllChunksForSecretInTx(secretId, current) {
        const rows = qAllChunksOfSecret.all(secretId);
        if (rows.length === 0) return;
        qDelAllChunksOfSecret.run(secretId);
        for (const r of rows) {
            qEnqueueS3Delete.run(chunkObjectKey(secretId, r.blob_id, r.chunk_index), current);
        }
    }

    function deleteAllSharesForSecretInTx(secretId, current) {
        const rows = qSharesOfSecret.all(secretId);
        if (rows.length === 0) return;
        for (const r of rows) qDelShareBlobs.run(r.share_id);
        qDelAllSharesOfSecret.run(secretId);
        for (const r of rows) {
            qEnqueueS3Delete.run(shareObjectKey(r.share_id), current);
        }
    }

    async function purgeAllSharesForSecret(secretId) {
        const current = now();
        runInTransaction(() => deleteAllSharesForSecretInTx(secretId, current));
        await flushPendingS3Deletes();
    }

    function deleteVaultInTx(secretId, current) {
        qDel.run(secretId);
        qDelVaultMeta.run(secretId);
        qEnqueueS3Delete.run(secretId + '.zkv', current);
        deleteAllChunksForSecretInTx(secretId, current);
        deleteAllSharesForSecretInTx(secretId, current);
        deleteAllDropsForSecretInTx(secretId, current);
    }

    async function purgeVaultCompletely(secretId) {
        const current = now();
        runInTransaction(() => deleteVaultInTx(secretId, current));
        await flushPendingS3Deletes();
    }

    function purgeSharesForRemovedBlobsInTx(secretId, keepSet, current) {
        const shareRows = qSharesOfSecret.all(secretId);
        for (const s of shareRows) {
            if (s.kind === 'folder') {
                const linked = qListShareBlobs.all(s.share_id);
                for (const b of linked) {
                    if (!keepSet.has(b.blob_id)) {
                        qDelSingleShareBlob.run(s.share_id, b.blob_id);
                    }
                }
            } else if (!keepSet.has(s.blob_id)) {
                deleteShareInTx(s.share_id, current);
            }
        }
    }

    function effectiveDropOrphanTtlSeconds() {
        return cfg.dropOrphanTtlSeconds > 0 ? cfg.dropOrphanTtlSeconds : cfg.orphanChunkTtlSeconds;
    }

    async function purgeStaleDropBlobsForDrop(dropId, current) {
        const staleThreshold = current - effectiveDropOrphanTtlSeconds() * 1000;
        const staleRows = qListStaleDropBlobsByDrop.all(dropId, staleThreshold);
        if (staleRows.length === 0) return 0;
        runInTransaction(() => {
            for (const sb of staleRows) {
                qDelDropBlobById.run(sb.blob_id);
                deleteChunksForBlobInTx(sb.secret_id, sb.blob_id, current);
            }
        });
        await flushPendingS3Deletes();
        return staleRows.length;
    }

    /**
     * Giữ lại và gia hạn TTL cho các khối thuộc tập `keepBlobIds`;
     * xoá sạch khỏi SQLite + đưa key vào hàng đợi xoá S3 mọi khối và share tệp đã bị gỡ khỏi kho
     * (share thư mục được giữ nguyên và chỉ gỡ các blob_id đã bị xoá).
     */
    function syncAndPurgeVaultBlobsInTx(secretId, keepBlobIds, expiresAt, current) {
        const keepSet = new Set(keepBlobIds);
        const protectedSet = new Set(keepBlobIds);
        const staleDropThreshold = current - effectiveDropOrphanTtlSeconds() * 1000;
        for (const row of qListDropBlobsWithMetaBySecret.all(secretId)) {
            if (row.item_id !== '' || row.created_at > staleDropThreshold) {
                protectedSet.add(row.blob_id);
            } else {
                qDelDropBlobById.run(row.blob_id);
            }
        }

        if (protectedSet.size === 0) {
            deleteAllChunksForSecretInTx(secretId, current);
            purgeSharesForRemovedBlobsInTx(secretId, keepSet, current);
            return;
        }

        for (const blobId of keepSet) {
            qRefreshBlobExpiry.run(expiresAt, secretId, blobId);
        }

        purgeSharesForRemovedBlobsInTx(secretId, keepSet, current);

        const allRows = qAllChunksOfSecret.all(secretId);
        for (const r of allRows) {
            if (!protectedSet.has(r.blob_id)) {
                qDelSingleChunk.run(secretId, r.blob_id, r.chunk_index);
                qEnqueueS3Delete.run(chunkObjectKey(secretId, r.blob_id, r.chunk_index), current);
            }
        }
    }

    /* ---------------- tiện ích ---------------- */

    function json(res, status, payload) {
        const body = Buffer.from(JSON.stringify(payload));
        res.writeHead(status, {
            ...responseSecurityHeaders,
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

    function dropIdFromAuthKey(token) {
        const auth = Buffer.from(token, 'base64url');
        if (auth.length !== 32) return null;
        return crypto.createHash('sha256')
            .update('zkv1/drop/id')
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

    function clientIp(req) {
        if (cfg.trustProxy) {
            if (cfg.trustProxyHeader) {
                const trustedVal = req.headers[cfg.trustProxyHeader];
                if (typeof trustedVal === 'string' && trustedVal.trim()) {
                    return trustedVal.split(',')[0].trim();
                }
            } else {
                const xff = req.headers['x-forwarded-for'];
                if (typeof xff === 'string' && xff.trim()) {
                    const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
                    if (parts.length > 0) {
                        const hops = Math.max(1, Math.floor(Number(cfg.trustProxyHops) || 1));
                        return parts[Math.max(0, parts.length - hops)];
                    }
                }
            }
        }
        return (req.socket && req.socket.remoteAddress) || 'unknown';
    }

    /* ---------------- rate limit & hạn mức tải lên theo IP ---------------- */

    const buckets = new Map();
    const uploadByteBuckets = new Map();
    const vaultLocks = new Map();

    function withVaultLock(secretId, fn) {
        const prev = vaultLocks.get(secretId) || Promise.resolve();
        const next = prev.then(fn, fn);
        const marker = next.catch(() => {});
        vaultLocks.set(secretId, marker);
        marker.finally(() => {
            if (vaultLocks.get(secretId) === marker) {
                vaultLocks.delete(secretId);
            }
        });
        return next;
    }

    let inFlightGlobalBytes = 0;
    let inFlightOrphanBytes = 0;
    const inFlightVaultBytes = new Map();
    const inFlightDropBytes = new Map();

    function getMapBytes(map, key) {
        return map.get(key) || 0;
    }

    function addMapBytes(map, key, delta) {
        const next = (map.get(key) || 0) + delta;
        if (next <= 0) {
            map.delete(key);
        } else {
            map.set(key, next);
        }
    }

    function setBoundedBucket(map, key, value, windowMs, t) {
        const maxSize = Math.max(1, Math.floor(Number(cfg.maxRateBuckets) || 50000));
        if (!map.has(key) && map.size >= maxSize) {
            for (const [k, entry] of map) {
                if (t - entry.start > windowMs) {
                    map.delete(k);
                    if (map.size < maxSize) break;
                } else {
                    break;
                }
            }
            while (map.size >= maxSize) {
                const oldestKey = map.keys().next().value;
                if (oldestKey === undefined) break;
                map.delete(oldestKey);
            }
        }
        map.set(key, value);
    }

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
            setBoundedBucket(buckets, key, b, cfg.rateWindowMs, t);
        }
        b.count++;
        return b.count > limit;
    }

    function uploadBytesLimited(ip, byteCount) {
        if (!cfg.rateMaxUploadBytes || cfg.rateMaxUploadBytes <= 0) return false;
        const t = now();
        let b = uploadByteBuckets.get(ip);
        if (!b || t - b.start > cfg.uploadByteWindowMs) {
            b = { start: t, bytes: 0 };
            setBoundedBucket(uploadByteBuckets, ip, b, cfg.uploadByteWindowMs, t);
        }
        if (b.bytes + byteCount > cfg.rateMaxUploadBytes) {
            return true;
        }
        b.bytes += byteCount;
        return false;
    }

    const bucketCleaner = setInterval(() => {
        const t = now();
        for (const [k, b] of buckets) {
            if (t - b.start > cfg.rateWindowMs) buckets.delete(k);
        }
        for (const [ip, b] of uploadByteBuckets) {
            if (t - b.start > cfg.uploadByteWindowMs) uploadByteBuckets.delete(ip);
        }
    }, 60_000);
    bucketCleaner.unref?.();

    /* ---------------- dọn dữ liệu hết hạn & khối mồ côi ---------------- */

    function sweepExpired() {
        const current = now();
        const expiredCount = runInTransaction(() => {
            const rows = qExpired.all(current);
            for (const row of rows) {
                deleteVaultInTx(row.id, current);
            }

            const expiredShares = qExpiredShares.all(current);
            for (const sh of expiredShares) {
                deleteShareInTx(sh.share_id, current);
            }

            const expiredDrops = qExpiredDrops.all(current);
            for (const dr of expiredDrops) {
                deleteSingleDropInTx(dr, current);
            }

            const staleThreshold = current - effectiveDropOrphanTtlSeconds() * 1000;
            const staleBlobs = qStaleDropBlobs.all(staleThreshold);
            for (const sb of staleBlobs) {
                qDelDropBlobById.run(sb.blob_id);
                const uncommitted = qBlobUncommittedChunks.all(sb.secret_id, sb.blob_id);
                if (uncommitted.length > 0) {
                    qDelBlobUncommittedChunks.run(sb.secret_id, sb.blob_id);
                    for (const ch of uncommitted) {
                        qEnqueueS3Delete.run(chunkObjectKey(sb.secret_id, sb.blob_id, ch.chunk_index), current);
                    }
                }
            }

            const orphanChunks = qExpiredChunks.all(current);
            for (const ch of orphanChunks) {
                qDelSingleChunk.run(ch.secret_id, ch.blob_id, ch.chunk_index);
                qEnqueueS3Delete.run(chunkObjectKey(ch.secret_id, ch.blob_id, ch.chunk_index), current);
            }

            return rows.length;
        });

        flushPendingS3Deletes().catch(() => {});
        return expiredCount;
    }

    const sweeper = setInterval(sweepExpired, cfg.sweepIntervalMs);
    sweeper.unref?.();

    const deleteFlusher = setInterval(() => {
        if (!closing) flushPendingS3Deletes().catch(() => {});
    }, cfg.deleteFlushIntervalMs);
    deleteFlusher.unref?.();

    const startupSweepTimer = setTimeout(() => {
        if (closing) return;
        try { sweepExpired(); } catch { /* bỏ qua */ }
    }, 0);
    startupSweepTimer.unref?.();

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
            ...responseSecurityHeaders,
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': payload.length,
            'Cache-Control': 'no-store',
            'Connection': 'close'
        });
        res.end(payload, () => req.destroy());
        return undefined;
    }

    function isFramedManifestRequest(req) {
        const ct = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
        return ct === FRAMED_MANIFEST_CONTENT_TYPE;
    }

    function unpackManifestPayload(req, rawBody, maxManifestBytes) {
        if (!isFramedManifestRequest(req)) {
            return { ok: true, framed: false, blobIds: null, manifestBody: rawBody };
        }
        if (rawBody.length < 4) {
            return {
                ok: false,
                status: 400,
                code: 'BAD_CONTAINER',
                message: 'Gói dữ liệu khung (framed manifest) quá ngắn.'
            };
        }
        const metaLen = rawBody.readUInt32BE(0);
        if (metaLen === 0 || metaLen > MAX_FRAMED_META_BYTES || 4 + metaLen > rawBody.length) {
            return {
                ok: false,
                status: 400,
                code: 'BAD_CONTAINER',
                message: 'Độ dài phần metadata trong gói framed manifest không hợp lệ.'
            };
        }
        let meta;
        try {
            meta = JSON.parse(rawBody.subarray(4, 4 + metaLen).toString('utf8'));
        } catch {
            return {
                ok: false,
                status: 400,
                code: 'BAD_CONTAINER',
                message: 'Metadata JSON trong gói framed manifest không hợp lệ.'
            };
        }
        if (!meta || typeof meta !== 'object' || Array.isArray(meta)) {
            return {
                ok: false,
                status: 400,
                code: 'BAD_CONTAINER',
                message: 'Metadata JSON trong gói framed manifest không hợp lệ.'
            };
        }
        if (!Array.isArray(meta.blobIds)) {
            return {
                ok: false,
                status: 400,
                code: 'BAD_BLOB_ID',
                message: 'Trường blobIds trong gói framed manifest phải là một mảng.'
            };
        }
        const unique = new Set();
        for (const b of meta.blobIds) {
            if (typeof b !== 'string' || !BLOB_ID_RE.test(b)) {
                return {
                    ok: false,
                    status: 400,
                    code: 'BAD_BLOB_ID',
                    message: 'Mã blobId không hợp lệ trong framed manifest.'
                };
            }
            unique.add(b);
            if (unique.size > cfg.maxFilesPerVault) {
                return {
                    ok: false,
                    status: 400,
                    code: 'TOO_MANY_FILES',
                    message: 'Số lượng tệp vượt giới hạn ' + cfg.maxFilesPerVault + ' tệp mỗi kho.'
                };
            }
        }
        const manifestBody = rawBody.subarray(4 + metaLen);
        if (manifestBody.length > maxManifestBytes) {
            return {
                ok: false,
                status: 413,
                code: 'PAYLOAD_TOO_LARGE',
                message: 'Dữ liệu vượt quá giới hạn ' + maxManifestBytes + ' byte.'
            };
        }
        return {
            ok: true,
            framed: true,
            blobIds: Array.from(unique),
            manifestBody
        };
    }

    /**
     * Xác thực gói Drive Manifest (`0x05`) và kiểm tra mọi `blobId` trong danh sách
     * đã có đủ các khối liên tục `0..N-1` trên server.
     */
    function validateDriveManifestRequest(req, id, rawBody) {
        const unpacked = unpackManifestPayload(req, rawBody, cfg.maxBytes);
        if (!unpacked.ok) {
            return unpacked;
        }
        const body = unpacked.manifestBody;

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

        let blobIds = [];
        if (unpacked.framed) {
            blobIds = unpacked.blobIds;
        } else {
            const rawMulti = req.headers['x-zkv-blob-ids'];
            if (rawMulti === undefined) {
                return {
                    ok: false,
                    status: 400,
                    code: 'BAD_BLOB_ID',
                    message: 'Thiếu header X-ZKV-Blob-Ids khi lưu Drive Manifest.'
                };
            }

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

        return { ok: true, blobIds, totalChunkBytes, manifestBody: body };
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

        let ttlSeconds = cfg.ttlSeconds;
        if (req.headers['x-zkv-ttl'] !== undefined) {
            const parsedTtl = parseTtlSeconds(req.headers['x-zkv-ttl']);
            if (!parsedTtl.ok) return fail(res, 400, parsedTtl.error, parsedTtl.message);
            ttlSeconds = parsedTtl.ttlSeconds;
        }

        const readLimit = isFramedManifestRequest(req)
            ? cfg.maxBytes + 4 + MAX_FRAMED_META_BYTES
            : cfg.maxBytes;

        let body;
        try {
            body = await readBody(req, readLimit);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        return await withVaultLock(id, async () => {
            const current = now();
            const existing = qGet.get(id);
            if (existing) {
                if (isExpiredAt(existing.expires_at, current)) {
                    runInTransaction(() => deleteVaultInTx(id, current));
                    await flushPendingS3Deletes();
                } else {
                    return fail(
                        res,
                        409,
                        'VAULT_EXISTS',
                        'Kho lưu trữ này đã tồn tại. Dùng PUT /api/secret kèm X-ZKV-If-Version để cập nhật.'
                    );
                }
            }

            const check = validateDriveManifestRequest(req, id, body);
            if (!check.ok) {
                return fail(res, check.status || 400, check.code, check.message);
            }

            const createdAt = now();
            const expiresAt = computeExpiresAt(ttlSeconds, createdAt);

            await putS3ObjectSafe(id + '.zkv', check.manifestBody);
            runInTransaction(() => {
                qInsertSecret.run(id, createdAt, expiresAt);
                qSetVaultMeta.run(id, 1, createdAt);
                syncAndPurgeVaultBlobsInTx(id, check.blobIds, expiresAt, createdAt);
            });
            await flushPendingS3Deletes();

            return json(res, 201, {
                ok: true,
                id,
                version: 1,
                size: check.manifestBody.length + check.totalChunkBytes,
                manifestSize: check.manifestBody.length,
                chunkBytes: check.totalChunkBytes,
                fileCount: check.blobIds.length,
                expiresAt,
                ttlSeconds,
                storage: 'minio-s3'
            });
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
            await withVaultLock(id, () => purgeVaultCompletely(id));
            return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
        }

        const body = await s3.getObject(id + '.zkv');
        if (!body) {
            await withVaultLock(id, () => purgeVaultCompletely(id));
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy bản đồ kho trên MinIO.');
        }

        const meta = qGetVaultMeta.get(id);
        const manifestVersion = meta ? meta.manifest_version : 1;

        res.writeHead(200, {
            ...responseSecurityHeaders,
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

        const rawIfVer = req.headers['x-zkv-if-version'];
        if (rawIfVer === undefined || String(rawIfVer).trim() === '') {
            return fail(res, 400, 'BAD_VERSION_HEADER', 'Thiếu header X-ZKV-If-Version khi cập nhật bản đồ kho.');
        }
        const expectedVersion = Number(String(rawIfVer).trim());
        if (!Number.isInteger(expectedVersion) || expectedVersion < 1) {
            return fail(res, 400, 'BAD_VERSION_HEADER', 'Header X-ZKV-If-Version phải là số nguyên dương.');
        }

        let hasExplicitTtl = false;
        let parsedTtlSeconds = 0;
        if (req.headers['x-zkv-ttl'] !== undefined) {
            const parsedTtl = parseTtlSeconds(req.headers['x-zkv-ttl']);
            if (!parsedTtl.ok) return fail(res, 400, parsedTtl.error, parsedTtl.message);
            hasExplicitTtl = true;
            parsedTtlSeconds = parsedTtl.ttlSeconds;
        }

        const readLimit = isFramedManifestRequest(req)
            ? cfg.maxBytes + 4 + MAX_FRAMED_META_BYTES
            : cfg.maxBytes;

        let body;
        try {
            body = await readBody(req, readLimit);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        return await withVaultLock(id, async () => {
            const current = now();
            const row = qGet.get(id);
            if (!row) {
                return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này (hoặc đã hết hạn).');
            }
            if (isExpiredAt(row.expires_at, current)) {
                await purgeVaultCompletely(id);
                return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
            }

            const meta = qGetVaultMeta.get(id);
            const currentVersion = meta ? meta.manifest_version : 1;
            if (expectedVersion !== currentVersion) {
                return json(res, 409, {
                    error: 'VERSION_CONFLICT',
                    currentVersion,
                    message: 'Kho vừa được thay đổi từ một tab hoặc thiết bị khác (phiên bản #' +
                        currentVersion + '). Hãy bấm Làm mới trước khi lưu.'
                });
            }

            const check = validateDriveManifestRequest(req, id, body);
            if (!check.ok) {
                return fail(res, check.status || 400, check.code, check.message);
            }

            const updatedAt = now();
            const expiresAt = hasExplicitTtl
                ? computeExpiresAt(parsedTtlSeconds, updatedAt)
                : row.expires_at;
            const nextVersion = currentVersion + 1;

            await putS3ObjectSafe(id + '.zkv', check.manifestBody);
            const committed = runInTransaction(() => {
                if (meta) {
                    const cas = qCompareAndSwapVaultMeta.run(nextVersion, updatedAt, id, currentVersion);
                    if (!cas || cas.changes !== 1) return false;
                } else {
                    qSetVaultMeta.run(id, nextVersion, updatedAt);
                }
                qUpdateSecretExpiry.run(expiresAt, id);
                syncAndPurgeVaultBlobsInTx(id, check.blobIds, expiresAt, updatedAt);
                return true;
            });
            if (!committed) {
                const latestMeta = qGetVaultMeta.get(id);
                const latestVersion = latestMeta ? latestMeta.manifest_version : currentVersion;
                return json(res, 409, {
                    error: 'VERSION_CONFLICT',
                    currentVersion: latestVersion,
                    message: 'Kho vừa được thay đổi từ một tab hoặc thiết bị khác (phiên bản #' +
                        latestVersion + '). Hãy bấm Làm mới trước khi lưu.'
                });
            }
            await flushPendingS3Deletes();

            return json(res, 200, {
                ok: true,
                id,
                version: nextVersion,
                size: check.manifestBody.length + check.totalChunkBytes,
                manifestSize: check.manifestBody.length,
                chunkBytes: check.totalChunkBytes,
                fileCount: check.blobIds.length,
                expiresAt,
                storage: 'minio-s3'
            });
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

        return await withVaultLock(id, async () => {
            const row = qGet.get(id);
            if (!row) {
                return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này (hoặc đã hết hạn).');
            }
            if (isExpiredAt(row.expires_at, now())) {
                await purgeVaultCompletely(id);
                return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
            }

            const expiresAt = computeExpiresAt(parsedTtl.ttlSeconds, now());
            runInTransaction(() => {
                qUpdateSecretExpiry.run(expiresAt, id);
                qUpdateAllChunksExpiry.run(expiresAt, id);
            });

            return json(res, 200, {
                ok: true,
                id,
                expiresAt,
                ttlSeconds: parsedTtl.ttlSeconds
            });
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

        return await withVaultLock(id, async () => {
            const row = qGet.get(id);
            if (!row) {
                return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này (hoặc đã hết hạn).');
            }
            if (isExpiredAt(row.expires_at, now())) {
                await purgeVaultCompletely(id);
                return fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
            }

            await purgeVaultCompletely(id);
            return json(res, 200, { ok: true, id });
        });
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

    function checkGlobalChunkQuotas(secretId, blobId, index, chunkBytes, current) {
        const needOrphan = cfg.maxGlobalOrphanBytes > 0;
        const needGlobal = cfg.maxGlobalBytes > 0;
        if (!needOrphan && !needGlobal) return { ok: true };

        const checkOnce = () => {
            if (needOrphan) {
                const orphanOther = qSumGlobalOrphanOtherChunks.get(secretId, blobId, index, current).total;
                if (orphanOther + inFlightOrphanBytes + chunkBytes > cfg.maxGlobalOrphanBytes) {
                    return {
                        ok: false,
                        status: 507,
                        code: 'STORAGE_FULL',
                        message: 'Dung lượng tạm trên máy chủ đã đầy. Vui lòng thử lại sau.'
                    };
                }
            }
            if (needGlobal) {
                const globalOther = qSumGlobalOtherChunks.get(secretId, blobId, index, current).total;
                if (globalOther + inFlightGlobalBytes + chunkBytes > cfg.maxGlobalBytes) {
                    return {
                        ok: false,
                        status: 507,
                        code: 'STORAGE_FULL',
                        message: 'Dung lượng lưu trữ toàn hệ thống đã đạt giới hạn tối đa.'
                    };
                }
            }
            return { ok: true };
        };

        const first = checkOnce();
        if (first.ok) return first;

        // Dọn dẹp các kho/khối đã hết hạn trước khi từ chối 507
        sweepExpired();
        return checkOnce();
    }

    async function handlePutChunk(req, res, urlObj) {
        const ip = clientIp(req);
        if (limited(ip, 'chunk_put')) {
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

        const current = now();
        const otherSum = qSumBlobOtherChunks.get(id, parsed.blobId, parsed.index, current).total;
        if (otherSum + body.length > cfg.maxTotalBytes) {
            return fail(
                res,
                413,
                'PAYLOAD_TOO_LARGE',
                'Tổng dung lượng các khối của tệp vượt quá giới hạn ' + Math.round(cfg.maxTotalBytes / (1024 * 1024)) + ' MB.'
            );
        }

        const vaultOtherSum = qSumVaultOtherChunks.get(id, parsed.blobId, parsed.index, current).total;
        if (vaultOtherSum + getMapBytes(inFlightVaultBytes, id) + body.length > cfg.maxVaultBytes) {
            return fail(
                res,
                413,
                'PAYLOAD_TOO_LARGE',
                'Tổng dung lượng toàn bộ kho vượt quá giới hạn ' + Math.round(cfg.maxVaultBytes / (1024 * 1024)) + ' MB.'
            );
        }

        const globalCheck = checkGlobalChunkQuotas(id, parsed.blobId, parsed.index, body.length, current);
        if (!globalCheck.ok) {
            return fail(res, globalCheck.status, globalCheck.code, globalCheck.message);
        }

        if (uploadBytesLimited(ip, body.length)) {
            return fail(
                res,
                429,
                'UPLOAD_QUOTA_EXCEEDED',
                'Bạn đã vượt quá giới hạn dung lượng tải lên theo giờ. Vui lòng thử lại sau.'
            );
        }

        const createdAt = current;
        const expiresAt = createdAt + cfg.orphanChunkTtlSeconds * 1000;

        inFlightGlobalBytes += body.length;
        inFlightOrphanBytes += body.length;
        addMapBytes(inFlightVaultBytes, id, body.length);
        try {
            await putS3ObjectSafe(chunkObjectKey(id, parsed.blobId, parsed.index), body);
            qPutChunk.run(id, parsed.blobId, parsed.index, body.length, createdAt, expiresAt);
        } finally {
            inFlightGlobalBytes -= body.length;
            inFlightOrphanBytes -= body.length;
            addMapBytes(inFlightVaultBytes, id, -body.length);
        }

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
            await withVaultLock(id, () => purgeVaultCompletely(id));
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
            ...responseSecurityHeaders,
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

    function parseShareBlobIds(req, kind, unpacked) {
        if (unpacked && unpacked.framed) {
            if (kind === 'folder') {
                return { ok: true, blobIds: unpacked.blobIds };
            }
            if (unpacked.blobIds.length !== 1) {
                return {
                    ok: false,
                    error: 'BAD_BLOB_ID',
                    message: 'Chia sẻ tệp cần đúng 1 mã blobId hợp lệ.'
                };
            }
            return { ok: true, blobIds: unpacked.blobIds };
        }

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
            await withVaultLock(secretId, () => purgeVaultCompletely(secretId));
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

        const mode = String(req.headers['x-zkv-share-mode'] || 'ro').trim().toLowerCase();
        if (!ALLOWED_SHARE_MODES.has(mode)) {
            return fail(res, 400, 'BAD_SHARE_MODE', 'Chế độ chia sẻ chưa hỗ trợ: "' + mode + '" (hỗ trợ: ro, rw).');
        }
        if (kind === 'file' && mode === 'rw') {
            return fail(res, 400, 'BAD_SHARE_MODE', 'Chế độ rw chỉ hỗ trợ cho chia sẻ thư mục.');
        }

        let ttlSeconds = 0;
        if (req.headers['x-zkv-ttl'] !== undefined) {
            const parsedTtl = parseTtlSeconds(req.headers['x-zkv-ttl']);
            if (!parsedTtl.ok) return fail(res, 400, parsedTtl.error, parsedTtl.message);
            ttlSeconds = parsedTtl.ttlSeconds;
        }

        const readLimit = isFramedManifestRequest(req)
            ? MAX_SHARE_MANIFEST_BYTES + 4 + MAX_FRAMED_META_BYTES
            : MAX_SHARE_MANIFEST_BYTES;

        let rawBody;
        try {
            rawBody = await readBody(req, readLimit);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        const unpacked = unpackManifestPayload(req, rawBody, MAX_SHARE_MANIFEST_BYTES);
        if (!unpacked.ok) {
            return fail(res, unpacked.status || 400, unpacked.code, unpacked.message);
        }

        const parsedBlobs = parseShareBlobIds(req, kind, unpacked);
        if (!parsedBlobs.ok) {
            return fail(res, 400, parsedBlobs.error, parsedBlobs.message);
        }
        const blobIds = parsedBlobs.blobIds;
        const manifestBody = unpacked.manifestBody;

        if (manifestBody.length < MIN_CONTAINER_BYTES || manifestBody[0] !== VERSION_SHARE) {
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
        await putS3ObjectSafe(shareObjectKey(shareId), manifestBody);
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
            await withVaultLock(secretId, () => purgeVaultCompletely(secretId));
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
            runInTransaction(() => deleteShareInTx(shareId, current));
            await flushPendingS3Deletes();
            return fail(res, 404, 'EXPIRED', 'Liên kết chia sẻ đã hết hạn.');
        }

        const requestedKind = req.headers['x-zkv-share-kind'] !== undefined
            ? String(req.headers['x-zkv-share-kind']).trim().toLowerCase()
            : shareRow.kind;
        if (!ALLOWED_SHARE_KINDS.has(requestedKind) || requestedKind !== shareRow.kind) {
            return fail(res, 400, 'BAD_SHARE_KIND', 'Không thể thay đổi loại của liên kết chia sẻ hiện có.');
        }

        const readLimit = isFramedManifestRequest(req)
            ? MAX_SHARE_MANIFEST_BYTES + 4 + MAX_FRAMED_META_BYTES
            : MAX_SHARE_MANIFEST_BYTES;

        let rawBody;
        try {
            rawBody = await readBody(req, readLimit);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        const unpacked = unpackManifestPayload(req, rawBody, MAX_SHARE_MANIFEST_BYTES);
        if (!unpacked.ok) {
            return fail(res, unpacked.status || 400, unpacked.code, unpacked.message);
        }

        const parsedBlobs = parseShareBlobIds(req, shareRow.kind, unpacked);
        if (!parsedBlobs.ok) {
            return fail(res, 400, parsedBlobs.error, parsedBlobs.message);
        }
        const blobIds = parsedBlobs.blobIds;
        const manifestBody = unpacked.manifestBody;

        if (manifestBody.length < MIN_CONTAINER_BYTES || manifestBody[0] !== VERSION_SHARE) {
            return fail(res, 400, 'BAD_SHARE_CONTAINER', 'Gói Share Manifest không hợp lệ (cần byte đầu 0x06 và thẻ GCM).');
        }

        if (!verifyAllBlobsComplete(secretId, blobIds, current)) {
            return fail(res, 400, 'INCOMPLETE_CHUNKS', 'Có tệp trong thư mục chia sẻ chưa tải lên đủ khối dữ liệu.');
        }

        const newVersion = shareRow.version + 1;
        await putS3ObjectSafe(shareObjectKey(shareId), manifestBody);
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
        const expiredShareIds = [];
        for (const r of rows) {
            if (isExpiredAt(r.expires_at, current)) {
                expiredShareIds.push(r.share_id);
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
        if (expiredShareIds.length > 0) {
            runInTransaction(() => {
                for (const sid of expiredShareIds) deleteShareInTx(sid, current);
            });
            await flushPendingS3Deletes();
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

        const current = now();
        const deleted = runInTransaction(() => {
            const resDel = qDelShareOwned.run(shareId, secretId);
            if (!resDel || resDel.changes === 0) return false;
            qDelShareBlobs.run(shareId);
            qEnqueueS3Delete.run(shareObjectKey(shareId), current);
            return true;
        });
        if (!deleted) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy liên kết chia sẻ này trong kho của bạn.');
        }
        await flushPendingS3Deletes();
        return json(res, 200, { ok: true, shareId });
    }

    async function handleDeleteAllShares(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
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

        const existing = qSharesOfSecret.all(secretId);
        await purgeAllSharesForSecret(secretId);
        return json(res, 200, { ok: true, revokedCount: existing.length });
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
            runInTransaction(() => deleteShareInTx(shareId, current));
            await flushPendingS3Deletes();
            fail(res, 404, 'EXPIRED', 'Liên kết chia sẻ đã hết hạn.');
            return null;
        }

        const secretRow = qGet.get(shareRow.secret_id);
        if (!secretRow || isExpiredAt(secretRow.expires_at, current)) {
            runInTransaction(() => deleteShareInTx(shareId, current));
            await flushPendingS3Deletes();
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
                runInTransaction(() => deleteShareInTx(shareRow.share_id, current));
                await flushPendingS3Deletes();
                return fail(res, 404, 'NOT_FOUND', 'Tệp được chia sẻ không còn tồn tại trong kho.');
            }
        }

        const body = await s3.getObject(shareObjectKey(shareRow.share_id));
        if (!body) {
            runInTransaction(() => {
                qDelShareBlobs.run(shareRow.share_id);
                qDelShare.run(shareRow.share_id);
            });
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy gói thông tin chia sẻ trên MinIO.');
        }

        res.writeHead(200, {
            ...responseSecurityHeaders,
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
            ...responseSecurityHeaders,
            'Content-Type': 'application/octet-stream',
            'Content-Length': body.length,
            'Cache-Control': 'no-store'
        });
        res.end(body);
        return undefined;
    }

    /* ---------------- API Hòm nhận tệp Zero-Knowledge (/api/drop*) ---------------- */

    async function resolveActiveVaultForOwnerDrop(req, res) {
        const token = tokenFrom(req);
        if (!token) {
            fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
            return null;
        }
        const secretId = idFromAuthKey(token);
        if (!secretId) {
            fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');
            return null;
        }
        const current = now();
        const secretRow = qGet.get(secretId);
        if (!secretRow) {
            fail(res, 404, 'NOT_FOUND', 'Không tìm thấy kho lưu trữ với key này.');
            return null;
        }
        if (isExpiredAt(secretRow.expires_at, current)) {
            await withVaultLock(secretId, () => purgeVaultCompletely(secretId));
            fail(res, 404, 'EXPIRED', 'Kho lưu trữ đã hết hạn và bị xoá khỏi server.');
            return null;
        }
        return { secretId, secretRow, current };
    }

    async function resolveActiveDropForUploader(req, res) {
        const token = tokenFrom(req);
        if (!token) {
            fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization của hòm nhận tệp.');
            return null;
        }
        const dropId = dropIdFromAuthKey(token);
        if (!dropId) {
            fail(res, 401, 'UNAUTHORIZED', 'dropAuthKey không hợp lệ.');
            return null;
        }

        const current = now();
        const dropRow = qGetDrop.get(dropId);
        if (!dropRow) {
            fail(res, 404, 'NOT_FOUND', 'Hòm nhận tệp không tồn tại hoặc đã bị thu hồi.');
            return null;
        }
        if (isExpiredAt(dropRow.expires_at, current)) {
            await purgeSingleDrop(dropRow);
            fail(res, 404, 'EXPIRED', 'Hòm nhận tệp đã hết hạn.');
            return null;
        }

        const secretRow = qGet.get(dropRow.secret_id);
        if (!secretRow || isExpiredAt(secretRow.expires_at, current)) {
            await purgeSingleDrop(dropRow);
            fail(res, 404, 'EXPIRED', 'Kho chứa hòm nhận tệp không còn tồn tại hoặc đã hết hạn.');
            return null;
        }

        let effectiveExpiresAt = 0;
        if (dropRow.expires_at > 0 && secretRow.expires_at > 0) {
            effectiveExpiresAt = Math.min(dropRow.expires_at, secretRow.expires_at);
        } else {
            effectiveExpiresAt = dropRow.expires_at || secretRow.expires_at || 0;
        }

        const effectiveMaxFileBytes = dropRow.max_file_bytes > 0
            ? Math.min(dropRow.max_file_bytes, cfg.maxTotalBytes)
            : cfg.maxTotalBytes;
        const pendingCount = qCountDropItemsByDrop.get(dropId).cnt;

        return {
            dropRow,
            secretRow,
            effectiveExpiresAt,
            effectiveMaxFileBytes,
            pendingCount,
            current
        };
    }

    async function handleCreateDrop(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const resolved = await resolveActiveVaultForOwnerDrop(req, res);
        if (!resolved) return undefined;
        const { secretId, current } = resolved;

        const dropId = String(req.headers['x-zkv-drop-id'] || '').trim();
        if (!BLOB_ID_RE.test(dropId)) {
            return fail(res, 400, 'BAD_DROP_ID', 'Header X-ZKV-Drop-Id phải gồm đúng 32 ký tự hex chữ thường.');
        }

        let ttlSeconds = 0;
        if (req.headers['x-zkv-ttl'] !== undefined) {
            const parsedTtl = parseTtlSeconds(req.headers['x-zkv-ttl']);
            if (!parsedTtl.ok) return fail(res, 400, parsedTtl.error, parsedTtl.message);
            ttlSeconds = parsedTtl.ttlSeconds;
        }

        let maxItems = DEFAULT_DROP_MAX_ITEMS;
        if (req.headers['x-zkv-drop-max-items'] !== undefined) {
            const rawMaxItems = String(req.headers['x-zkv-drop-max-items']).trim();
            if (!/^\d+$/.test(rawMaxItems)) {
                return fail(res, 400, 'BAD_DROP_LIMIT', 'X-ZKV-Drop-Max-Items phải là số nguyên dương.');
            }
            maxItems = Number(rawMaxItems);
            if (!Number.isSafeInteger(maxItems) || maxItems < 1 || maxItems > MAX_DROP_MAX_ITEMS) {
                return fail(res, 400, 'BAD_DROP_LIMIT', 'X-ZKV-Drop-Max-Items phải nằm trong khoảng 1..' + MAX_DROP_MAX_ITEMS + '.');
            }
        }

        let maxFileBytes = 0;
        if (req.headers['x-zkv-drop-max-file-bytes'] !== undefined) {
            const rawMaxBytes = String(req.headers['x-zkv-drop-max-file-bytes']).trim();
            if (!/^\d+$/.test(rawMaxBytes)) {
                return fail(res, 400, 'BAD_DROP_LIMIT', 'X-ZKV-Drop-Max-File-Bytes phải là số nguyên không âm.');
            }
            maxFileBytes = Number(rawMaxBytes);
            if (!Number.isSafeInteger(maxFileBytes) || maxFileBytes < 0 || maxFileBytes > cfg.maxTotalBytes) {
                return fail(res, 400, 'BAD_DROP_LIMIT', 'X-ZKV-Drop-Max-File-Bytes vượt giới hạn tối đa của hệ thống.');
            }
        }

        let body;
        try {
            body = await readBody(req, MAX_DROP_INFO_BYTES);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        if (body.length < MIN_CONTAINER_BYTES || body[0] !== VERSION_DROP_INFO) {
            return fail(res, 400, 'BAD_DROP_CONTAINER', 'Gói Drop Info không hợp lệ (cần byte đầu 0x08 và thẻ GCM).');
        }

        if (qGetDrop.get(dropId)) {
            return fail(res, 409, 'DROP_EXISTS', 'Mã hòm nhận tệp này đã tồn tại.');
        }

        const activeCount = qCountDropsBySecret.get(secretId).cnt;
        if (activeCount >= MAX_DROPS_PER_VAULT) {
            return fail(res, 400, 'TOO_MANY_DROPS', 'Kho đã đạt giới hạn tối đa ' + MAX_DROPS_PER_VAULT + ' hòm nhận tệp.');
        }

        const expiresAt = computeExpiresAt(ttlSeconds, current);
        await putS3ObjectSafe(dropInfoObjectKey(dropId), body);
        qInsertDrop.run(dropId, secretId, maxItems, maxFileBytes, current, expiresAt);

        return json(res, 201, {
            ok: true,
            dropId,
            maxItems,
            maxFileBytes,
            createdAt: current,
            expiresAt,
            ttlSeconds
        });
    }

    async function handleListDrops(req, res) {
        if (limited(clientIp(req), 'get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const resolved = await resolveActiveVaultForOwnerDrop(req, res);
        if (!resolved) return undefined;
        const { secretId, current } = resolved;

        const rows = qListDropsBySecret.all(secretId);
        const active = [];
        for (const r of rows) {
            if (isExpiredAt(r.expires_at, current)) {
                await purgeSingleDrop(r);
                continue;
            }
            const pendingCount = qCountDropItemsByDrop.get(r.drop_id).cnt;
            active.push({
                dropId: r.drop_id,
                maxItems: r.max_items,
                maxFileBytes: r.max_file_bytes,
                pendingCount,
                createdAt: r.created_at,
                expiresAt: r.expires_at
            });
        }

        return json(res, 200, { ok: true, drops: active });
    }

    async function handleDeleteDrop(req, res, urlObj) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const resolved = await resolveActiveVaultForOwnerDrop(req, res);
        if (!resolved) return undefined;
        const { secretId } = resolved;

        const dropId = (urlObj.searchParams.get('dropId') || '').trim();
        if (!BLOB_ID_RE.test(dropId)) {
            return fail(res, 400, 'BAD_DROP_ID', 'Tham số dropId phải gồm đúng 32 ký tự hex chữ thường.');
        }

        const dropRow = qGetDrop.get(dropId);
        if (!dropRow || dropRow.secret_id !== secretId) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy hòm nhận tệp này trong kho của bạn.');
        }

        await purgeSingleDrop(dropRow);
        return json(res, 200, { ok: true, dropId });
    }

    async function handleListDropItems(req, res, urlObj) {
        if (limited(clientIp(req), 'get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const resolved = await resolveActiveVaultForOwnerDrop(req, res);
        if (!resolved) return undefined;
        const { secretId, current } = resolved;

        const filterDropId = (urlObj.searchParams.get('dropId') || '').trim();
        if (filterDropId && !BLOB_ID_RE.test(filterDropId)) {
            return fail(res, 400, 'BAD_DROP_ID', 'Tham số dropId không hợp lệ.');
        }

        const dropRows = qListDropsBySecret.all(secretId);
        const activeDropIds = new Set();
        for (const d of dropRows) {
            if (isExpiredAt(d.expires_at, current)) {
                await purgeSingleDrop(d);
            } else {
                activeDropIds.add(d.drop_id);
            }
        }

        const itemRows = filterDropId
            ? qListDropItemsByDrop.all(filterDropId)
            : qListDropItemsBySecret.all(secretId);

        const eligible = itemRows.filter((it) =>
            it.secret_id === secretId &&
            activeDropIds.has(it.drop_id) &&
            !isExpiredAt(it.expires_at, current)
        );

        const loaded = await Promise.all(eligible.map(async (it) => {
            const envBuf = await s3.getObject(dropItemObjectKey(it.drop_id, it.item_id));
            if (!envBuf) return null;
            return {
                itemId: it.item_id,
                dropId: it.drop_id,
                blobId: it.blob_id,
                sizeBytes: it.size_bytes,
                chunkCount: it.chunk_count,
                createdAt: it.created_at,
                expiresAt: it.expires_at,
                envelopeB64: Buffer.from(envBuf).toString('base64url')
            };
        }));

        return json(res, 200, { ok: true, items: loaded.filter(Boolean) });
    }

    async function handleDeleteDropItem(req, res, urlObj) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const resolved = await resolveActiveVaultForOwnerDrop(req, res);
        if (!resolved) return undefined;
        const { secretId } = resolved;

        const itemId = (urlObj.searchParams.get('itemId') || '').trim();
        if (!BLOB_ID_RE.test(itemId)) {
            return fail(res, 400, 'BAD_DROP_ITEM_ID', 'Tham số itemId phải gồm đúng 32 ký tự hex chữ thường.');
        }

        const itemRow = qGetDropItem.get(itemId);
        if (!itemRow || itemRow.secret_id !== secretId) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy tệp chờ duyệt này trong kho của bạn.');
        }

        const keepBlob = urlObj.searchParams.get('keepBlob') === '1';
        const current = now();
        runInTransaction(() => {
            qDelDropItem.run(itemId);
            qDelDropBlobById.run(itemRow.blob_id);
            qEnqueueS3Delete.run(dropItemObjectKey(itemRow.drop_id, itemId), current);
            if (!keepBlob) {
                deleteChunksForBlobInTx(secretId, itemRow.blob_id, current);
            }
        });
        await flushPendingS3Deletes();

        return json(res, 200, { ok: true, itemId, keptBlob: keepBlob });
    }

    function computeEffectiveMaxDropBytes(dropRow, effectiveMaxFileBytes) {
        let limit = cfg.maxVaultBytes;
        if (cfg.maxDropBytes > 0) {
            limit = Math.min(limit, cfg.maxDropBytes);
        }
        const itemsBound = dropRow.max_items * effectiveMaxFileBytes;
        if (dropRow.max_file_bytes > 0 && Number.isSafeInteger(itemsBound) && itemsBound > 0) {
            limit = Math.min(limit, itemsBound);
        }
        return limit;
    }

    async function handleGetDropInfo(req, res) {
        if (limited(clientIp(req), 'get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const resolved = await resolveActiveDropForUploader(req, res);
        if (!resolved) return undefined;
        const { dropRow, effectiveExpiresAt, effectiveMaxFileBytes, pendingCount, current } = resolved;

        const body = await s3.getObject(dropInfoObjectKey(dropRow.drop_id));
        if (!body) {
            await purgeSingleDrop(dropRow);
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy gói thông tin hòm nhận tệp trên MinIO.');
        }

        const staleThreshold = current - effectiveDropOrphanTtlSeconds() * 1000;
        const activeUnsubmitted = qCountUnsubmittedDropBlobsByDrop.get(dropRow.drop_id, staleThreshold).cnt;
        const remainingItems = Math.max(0, dropRow.max_items - pendingCount - activeUnsubmitted);
        const effectiveMaxDropBytes = computeEffectiveMaxDropBytes(dropRow, effectiveMaxFileBytes);
        res.writeHead(200, {
            ...responseSecurityHeaders,
            'Content-Type': 'application/octet-stream',
            'Content-Length': body.length,
            'Cache-Control': 'no-store',
            'X-ZKV-Drop-Expires': String(effectiveExpiresAt),
            'X-ZKV-Drop-Max-File-Bytes': String(effectiveMaxFileBytes),
            'X-ZKV-Drop-Max-Total-Bytes': String(effectiveMaxDropBytes),
            'X-ZKV-Drop-Max-Items': String(dropRow.max_items),
            'X-ZKV-Drop-Remaining-Items': String(remainingItems)
        });
        res.end(body);
        return undefined;
    }

    async function handlePutDropChunk(req, res, urlObj) {
        const ip = clientIp(req);
        if (limited(ip, 'chunk_put')) {
            return fail(res, 429, 'RATE_LIMITED', 'Tốc độ tải khối quá nhanh. Thử lại sau giây lát.');
        }

        const resolved = await resolveActiveDropForUploader(req, res);
        if (!resolved) return undefined;
        const { dropRow, effectiveMaxFileBytes, pendingCount, current } = resolved;

        if (pendingCount >= dropRow.max_items) {
            return fail(res, 403, 'DROP_FULL', 'Hòm nhận tệp đã đầy, không thể nhận thêm tệp lúc này.');
        }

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

        const secretId = dropRow.secret_id;
        let existingDropBlob = qGetDropBlob.get(parsed.blobId);
        const staleThreshold = current - effectiveDropOrphanTtlSeconds() * 1000;
        if (existingDropBlob && existingDropBlob.item_id === '' && existingDropBlob.created_at <= staleThreshold) {
            qDelDropBlobById.run(existingDropBlob.blob_id);
            await purgeChunksForBlob(existingDropBlob.secret_id, existingDropBlob.blob_id);
            existingDropBlob = undefined;
        }

        if (existingDropBlob) {
            if (existingDropBlob.drop_id !== dropRow.drop_id || existingDropBlob.item_id !== '') {
                return fail(res, 409, 'BLOB_CONFLICT', 'Mã blobId này đã thuộc về một tệp khác và không thể ghi đè.');
            }
        } else {
            if (qHasAnyChunkForBlob.get(secretId, parsed.blobId)) {
                return fail(res, 409, 'BLOB_CONFLICT', 'Mã blobId trùng với tệp đã có trong kho và không thể ghi đè.');
            }

            let activeUnsubmitted = qCountUnsubmittedDropBlobsByDrop.get(dropRow.drop_id, staleThreshold).cnt;
            if (
                pendingCount + activeUnsubmitted >= dropRow.max_items ||
                (cfg.maxDropUnsubmittedBlobs > 0 && activeUnsubmitted >= cfg.maxDropUnsubmittedBlobs)
            ) {
                await purgeStaleDropBlobsForDrop(dropRow.drop_id, current);
                activeUnsubmitted = qCountUnsubmittedDropBlobsByDrop.get(dropRow.drop_id, staleThreshold).cnt;
            }
            if (pendingCount + activeUnsubmitted >= dropRow.max_items) {
                return fail(
                    res,
                    403,
                    'DROP_FULL',
                    'Hòm nhận tệp đã đạt giới hạn tối đa số bài nhận (kể cả tệp đang tải dở).'
                );
            }
            if (cfg.maxDropUnsubmittedBlobs > 0 && activeUnsubmitted >= cfg.maxDropUnsubmittedBlobs) {
                return fail(
                    res,
                    403,
                    'DROP_TOO_MANY_PENDING',
                    'Hòm nhận tệp đang có quá nhiều tệp tải dở chưa hoàn tất. Vui lòng thử lại sau.'
                );
            }
        }

        const otherSum = qSumBlobOtherChunks.get(secretId, parsed.blobId, parsed.index, current).total;
        if (otherSum + body.length > effectiveMaxFileBytes) {
            return fail(
                res,
                413,
                'PAYLOAD_TOO_LARGE',
                'Tổng dung lượng các khối của tệp vượt quá giới hạn ' + Math.round(effectiveMaxFileBytes / (1024 * 1024)) + ' MB.'
            );
        }

        const effectiveMaxDropBytes = computeEffectiveMaxDropBytes(dropRow, effectiveMaxFileBytes);
        let dropOtherSum = qSumDropOtherChunks.get(dropRow.drop_id, parsed.blobId, parsed.index, current).total;
        if (dropOtherSum + getMapBytes(inFlightDropBytes, dropRow.drop_id) + body.length > effectiveMaxDropBytes) {
            await purgeStaleDropBlobsForDrop(dropRow.drop_id, current);
            dropOtherSum = qSumDropOtherChunks.get(dropRow.drop_id, parsed.blobId, parsed.index, current).total;
        }
        if (dropOtherSum + getMapBytes(inFlightDropBytes, dropRow.drop_id) + body.length > effectiveMaxDropBytes) {
            return fail(
                res,
                413,
                'DROP_QUOTA_EXCEEDED',
                'Tổng dung lượng chờ trong hòm nhận tệp đã vượt giới hạn cho phép.'
            );
        }

        const vaultOtherSum = qSumVaultOtherChunks.get(secretId, parsed.blobId, parsed.index, current).total;
        if (vaultOtherSum + getMapBytes(inFlightVaultBytes, secretId) + body.length > cfg.maxVaultBytes) {
            return fail(
                res,
                413,
                'PAYLOAD_TOO_LARGE',
                'Tổng dung lượng toàn bộ kho vượt quá giới hạn ' + Math.round(cfg.maxVaultBytes / (1024 * 1024)) + ' MB.'
            );
        }

        const globalCheck = checkGlobalChunkQuotas(secretId, parsed.blobId, parsed.index, body.length, current);
        if (!globalCheck.ok) {
            return fail(res, globalCheck.status, globalCheck.code, globalCheck.message);
        }

        if (uploadBytesLimited(ip, body.length)) {
            return fail(
                res,
                429,
                'UPLOAD_QUOTA_EXCEEDED',
                'Bạn đã vượt quá giới hạn dung lượng tải lên theo giờ. Vui lòng thử lại sau.'
            );
        }

        const insertedNewDropBlob = !existingDropBlob;
        if (insertedNewDropBlob) {
            qInsertDropBlob.run(parsed.blobId, dropRow.drop_id, secretId, current);
        }

        const chunkExpiresAt = current + effectiveDropOrphanTtlSeconds() * 1000;
        inFlightGlobalBytes += body.length;
        inFlightOrphanBytes += body.length;
        addMapBytes(inFlightVaultBytes, secretId, body.length);
        addMapBytes(inFlightDropBytes, dropRow.drop_id, body.length);
        try {
            await putS3ObjectSafe(chunkObjectKey(secretId, parsed.blobId, parsed.index), body);
            qPutChunk.run(secretId, parsed.blobId, parsed.index, body.length, current, chunkExpiresAt);
        } catch (err) {
            if (insertedNewDropBlob && !qHasAnyChunkForBlob.get(secretId, parsed.blobId)) {
                qDelDropBlobById.run(parsed.blobId);
            }
            throw err;
        } finally {
            inFlightGlobalBytes -= body.length;
            inFlightOrphanBytes -= body.length;
            addMapBytes(inFlightVaultBytes, secretId, -body.length);
            addMapBytes(inFlightDropBytes, dropRow.drop_id, -body.length);
        }

        return json(res, 201, {
            ok: true,
            blobId: parsed.blobId,
            index: parsed.index,
            size: body.length
        });
    }

    async function handleSubmitDropItem(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều yêu cầu. Thử lại sau một phút.');
        }

        const resolved = await resolveActiveDropForUploader(req, res);
        if (!resolved) return undefined;
        const { dropRow, effectiveExpiresAt, effectiveMaxFileBytes, pendingCount, current } = resolved;

        if (pendingCount >= dropRow.max_items) {
            return fail(res, 403, 'DROP_FULL', 'Hòm nhận tệp đã đầy, không thể nộp thêm tệp.');
        }

        const blobId = String(req.headers['x-zkv-blob-id'] || '').trim();
        if (!BLOB_ID_RE.test(blobId)) {
            return fail(res, 400, 'BAD_BLOB_ID', 'Header X-ZKV-Blob-Id phải gồm đúng 32 ký tự hex chữ thường.');
        }

        const secretId = dropRow.secret_id;
        const dropBlobRow = qGetDropBlob.get(blobId);
        if (!dropBlobRow || dropBlobRow.drop_id !== dropRow.drop_id || dropBlobRow.secret_id !== secretId || dropBlobRow.item_id !== '') {
            return fail(res, 400, 'BAD_BLOB_ID', 'Tệp chưa có dữ liệu hợp lệ trên hòm nhận hoặc đã được nộp trước đó.');
        }
        const staleThreshold = current - effectiveDropOrphanTtlSeconds() * 1000;
        if (dropBlobRow.created_at <= staleThreshold) {
            qDelDropBlobById.run(blobId);
            await purgeChunksForBlob(secretId, blobId);
            return fail(res, 400, 'BAD_BLOB_ID', 'Phiên tải tệp lên hòm nhận đã quá hạn. Vui lòng tải lại tệp.');
        }

        let body;
        try {
            body = await readBody(req, MAX_DROP_ENVELOPE_BYTES);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        if (body.length < MIN_DROP_ENVELOPE_BYTES || body[0] !== VERSION_DROP_ENVELOPE) {
            return fail(res, 400, 'BAD_DROP_ENVELOPE', 'Phong bì hòm nhận tệp không hợp lệ (cần byte đầu 0x07).');
        }

        const stats = qCheckBlobContinuity.get(secretId, blobId, current);
        if (!stats || stats.cnt === 0 || stats.min_idx !== 0 || stats.max_idx !== stats.cnt - 1) {
            return fail(res, 400, 'INCOMPLETE_CHUNKS', 'Chưa tải lên đủ và liên tục các khối dữ liệu cho tệp này.');
        }
        if (stats.total > effectiveMaxFileBytes) {
            return fail(res, 413, 'PAYLOAD_TOO_LARGE', 'Kích thước tệp vượt quá giới hạn của hòm nhận tệp.');
        }
        const effectiveMaxDropBytes = computeEffectiveMaxDropBytes(dropRow, effectiveMaxFileBytes);
        const dropOtherSum = qSumDropOtherChunks.get(dropRow.drop_id, blobId, -1, current).total;
        if (dropOtherSum > effectiveMaxDropBytes) {
            return fail(
                res,
                413,
                'DROP_QUOTA_EXCEEDED',
                'Tổng dung lượng chờ trong hòm nhận tệp đã vượt giới hạn cho phép.'
            );
        }

        const itemId = crypto.randomBytes(16).toString('hex');
        await putS3ObjectSafe(dropItemObjectKey(dropRow.drop_id, itemId), body);
        qInsertDropItem.run(itemId, dropRow.drop_id, secretId, blobId, stats.total, stats.cnt, current, effectiveExpiresAt);
        qMarkDropBlobSubmitted.run(itemId, blobId, dropRow.drop_id);
        qRefreshBlobExpiry.run(effectiveExpiresAt, secretId, blobId);

        return json(res, 201, {
            ok: true,
            itemId,
            blobId,
            chunkCount: stats.cnt,
            sizeBytes: stats.total,
            createdAt: current
        });
    }

    const SOURCE_ASSETS = new Map([
        ['/crypto.js', path.join(__dirname, 'crypto.js')],
        ['/keycode.js', path.join(__dirname, 'keycode.js')],
        ['/zip.js', path.join(__dirname, 'zip.js')],
        ['/diff.js', path.join(__dirname, 'diff.js')],
        ['/search.js', path.join(__dirname, 'search.js')]
    ]);

    function resolveStatic(pathname) {
        const alias = SOURCE_ASSETS.get(pathname);
        if (alias) return { file: alias };

        let decoded;
        try {
            decoded = decodeURIComponent(pathname);
        } catch {
            return { error: 'BAD_URL' };
        }
        const rel = pathname === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
        const rootDir = path.resolve(publicDir);
        const file = path.resolve(rootDir, rel);
        if (file !== rootDir && !file.startsWith(rootDir + path.sep)) {
            return { error: 'FORBIDDEN' };
        }
        return { file };
    }

    async function serveStatic(req, res, pathname) {
        const resolved = resolveStatic(pathname);
        if (resolved.error === 'BAD_URL') {
            return fail(res, 400, 'BAD_REQUEST', 'Đường dẫn URL không hợp lệ.');
        }
        if (resolved.error === 'FORBIDDEN' || !resolved.file) {
            return fail(res, 403, 'FORBIDDEN', 'Đường dẫn không hợp lệ.');
        }

        const file = resolved.file;
        let stat;
        try {
            stat = await fsp.stat(file);
        } catch {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy trang.');
        }
        if (stat.isDirectory()) return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy trang.');

        res.writeHead(200, {
            ...responseSecurityHeaders,
            'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
            'Content-Length': stat.size,
            'Cache-Control': 'no-cache'
        });
        if (req.method === 'HEAD') {
            res.end();
            return undefined;
        }
        fs.createReadStream(file).pipe(res);
        return undefined;
    }

    /* ---------------- readiness & router ---------------- */

    let lastS3ReadyAt = 0;
    let lastS3ReadyOk = false;
    let s3ReadyInFlight = null;

    async function probeS3Readiness() {
        const current = now();
        if (cfg.readyCacheMs > 0 && lastS3ReadyAt > 0 && (current - lastS3ReadyAt) < cfg.readyCacheMs) {
            return lastS3ReadyOk;
        }
        if (s3ReadyInFlight) {
            return await s3ReadyInFlight;
        }

        s3ReadyInFlight = (async () => {
            let ok = false;
            try {
                if (typeof s3.headBucket === 'function') {
                    await s3.headBucket();
                } else if (typeof s3.ensureBucket === 'function') {
                    await s3.ensureBucket();
                } else {
                    await s3.getObject('__ready_probe__');
                }
                ok = true;
            } catch (err) {
                logEvent('error', { event: 'ready_s3_error', error: err && err.message ? err.message : String(err) });
            }
            lastS3ReadyOk = ok;
            lastS3ReadyAt = now();
            return ok;
        })();

        try {
            return await s3ReadyInFlight;
        } finally {
            s3ReadyInFlight = null;
        }
    }

    async function handleReady(req, res) {
        if (limited(clientIp(req), 'get')) {
            return fail(res, 429, 'RATE_LIMITED', 'Quá nhiều yêu cầu. Thử lại sau giây lát.');
        }

        if (closing) {
            return json(res, 503, {
                ok: false,
                service: 'zk-vault-drive',
                status: 'shutting_down',
                checks: { db: false, s3: false },
                pendingS3Deletes: null,
                time: now()
            });
        }

        let dbOk = false;
        let pendingS3Deletes = null;
        try {
            dbOk = qHealthPing.get()?.ok === 1;
            pendingS3Deletes = qCountPendingS3Deletes.get().cnt;
        } catch (err) {
            logEvent('error', { event: 'ready_db_error', error: err && err.message ? err.message : String(err) });
        }

        const s3Ok = await probeS3Readiness();
        const ready = dbOk && s3Ok;
        return json(res, ready ? 200 : 503, {
            ok: ready,
            service: 'zk-vault-drive',
            checks: { db: dbOk, s3: s3Ok },
            pendingS3Deletes,
            time: now()
        });
    }

    const server = http.createServer(async (req, res) => {
        const rawReqId = req.headers['x-request-id'];
        const requestId = (typeof rawReqId === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(rawReqId.trim()))
            ? rawReqId.trim()
            : crypto.randomBytes(8).toString('hex');
        res.setHeader('X-Request-Id', requestId);

        const startedAt = Date.now();
        let safePath = '/';
        if (closing) {
            res.setHeader('Connection', 'close');
        }
        res.on('finish', () => {
            if (cfg.accessLog) {
                logEvent('info', {
                    event: 'http_request',
                    requestId,
                    method: req.method,
                    path: safePath,
                    status: res.statusCode,
                    durationMs: Date.now() - startedAt,
                    ip: clientIp(req)
                });
            }
            if (closing) {
                setImmediate(() => server.closeIdleConnections?.());
            }
        });

        try {
            const urlObj = new URL(req.url, 'http://localhost');
            const { pathname } = urlObj;
            safePath = pathname;

            if (pathname === '/api/health') {
                return json(res, 200, {
                    ok: true,
                    service: 'zk-vault-drive',
                    storage: 'minio-s3',
                    maxFileBytes: cfg.maxTotalBytes,
                    maxVaultBytes: cfg.maxVaultBytes,
                    maxGlobalBytes: cfg.maxGlobalBytes,
                    maxGlobalOrphanBytes: cfg.maxGlobalOrphanBytes,
                    maxDropBytes: cfg.maxDropBytes,
                    maxDropUnsubmittedBlobs: cfg.maxDropUnsubmittedBlobs,
                    dropOrphanTtlSeconds: effectiveDropOrphanTtlSeconds(),
                    maxChunkBytes: cfg.maxChunkBytes,
                    defaultTtlSeconds: cfg.ttlSeconds,
                    minTtlSeconds: cfg.minTtlSeconds,
                    maxTtlSeconds: cfg.maxTtlSeconds,
                    time: now()
                });
            }
            if (pathname === '/api/ready') {
                if (req.method === 'GET') return await handleReady(req, res);
                res.setHeader('Allow', 'GET');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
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
                if (req.method === 'DELETE') return await handleDeleteAllShares(req, res);
                res.setHeader('Allow', 'GET, DELETE');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/share/chunk') {
                if (req.method === 'GET') return await handleGetShareChunk(req, res, urlObj);
                res.setHeader('Allow', 'GET');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/drop') {
                if (req.method === 'POST') return await handleCreateDrop(req, res);
                if (req.method === 'GET') return await handleGetDropInfo(req, res);
                if (req.method === 'DELETE') return await handleDeleteDrop(req, res, urlObj);
                res.setHeader('Allow', 'GET, POST, DELETE');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/drops') {
                if (req.method === 'GET') return await handleListDrops(req, res);
                res.setHeader('Allow', 'GET');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/drop/chunk') {
                if (req.method === 'PUT') return await handlePutDropChunk(req, res, urlObj);
                res.setHeader('Allow', 'PUT');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/drop/submit') {
                if (req.method === 'POST') return await handleSubmitDropItem(req, res);
                res.setHeader('Allow', 'POST');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/drop/items') {
                if (req.method === 'GET') return await handleListDropItems(req, res, urlObj);
                res.setHeader('Allow', 'GET');
                return fail(res, 405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.');
            }
            if (pathname === '/api/drop/item') {
                if (req.method === 'DELETE') return await handleDeleteDropItem(req, res, urlObj);
                res.setHeader('Allow', 'DELETE');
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
            logEvent('error', {
                event: 'http_error',
                requestId,
                method: req.method,
                path: safePath,
                error: err && err.message ? err.message : String(err)
            });
            if (!res.headersSent) {
                fail(
                    res,
                    500,
                    'INTERNAL',
                    cfg.exposeErrorDetails ? ('Lỗi máy chủ: ' + (err && err.message ? err.message : String(err))) : 'Lỗi máy chủ nội bộ.'
                );
            } else {
                res.destroy();
            }
            return undefined;
        }
    });

    server.keepAliveTimeout = cfg.keepAliveTimeoutMs;
    server.headersTimeout = Math.max(cfg.headersTimeoutMs, cfg.keepAliveTimeoutMs + 1000);
    server.requestTimeout = cfg.requestTimeoutMs;

    const closeOriginal = server.close.bind(server);
    let closeStarted = false;
    let closedDone = false;
    const closeWaiters = [];
    server.close = (cb) => {
        if (closedDone) {
            if (cb) queueMicrotask(cb);
            return;
        }
        if (cb) closeWaiters.push(cb);
        if (closeStarted) return;
        closeStarted = true;
        closing = true;
        clearTimeout(startupSweepTimer);
        clearInterval(sweeper);
        clearInterval(deleteFlusher);
        clearInterval(bucketCleaner);
        closeOriginal(() => {
            const pendingFlush = flushInFlight ? flushInFlight.catch(() => {}) : Promise.resolve();
            pendingFlush.finally(() => {
                try { db.close(); } catch { /* bỏ qua */ }
                closedDone = true;
                while (closeWaiters.length > 0) {
                    const waiter = closeWaiters.shift();
                    try { waiter(); } catch { /* bỏ qua */ }
                }
            });
        });
        server.closeIdleConnections?.();
    };

    return {
        server,
        db,
        cfg,
        dataDir,
        s3,
        sweepExpired,
        flushPendingS3Deletes,
        getStats: () => ({
            rateBuckets: buckets.size,
            uploadByteBuckets: uploadByteBuckets.size,
            pendingS3Deletes: qCountPendingS3Deletes.get().cnt
        })
    };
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

function validateProductionConfig(cfg, s3Cfg, env = process.env) {
    return validateProductionS3Config(s3Cfg || {}, env);
}

function attachShutdownHandlers(server, options = {}) {
    const proc = options.proc || process;
    const timeoutMs = Math.max(100, Number(options.timeoutMs ?? DEFAULTS.shutdownTimeoutMs));
    const exit = options.exit || ((code) => process.exit(code));
    const log = options.log || ((level, fields) => {
        const stream = level === 'error' || level === 'warn' ? process.stderr : process.stdout;
        try {
            stream.write(JSON.stringify({
                ts: new Date().toISOString(),
                level,
                service: 'zk-vault-drive',
                ...fields
            }) + '\n');
        } catch { /* bỏ qua */ }
    });

    let shuttingDown = false;
    const onSignal = (signal) => {
        if (shuttingDown) return;
        shuttingDown = true;
        log('info', { event: 'shutdown_start', signal });

        const timer = setTimeout(() => {
            log('error', { event: 'shutdown_timeout', signal, timeoutMs });
            try { server.closeAllConnections?.(); } catch { /* bỏ qua */ }
            exit(1);
        }, timeoutMs);

        try {
            server.close(() => {
                clearTimeout(timer);
                log('info', { event: 'shutdown_complete', signal });
                exit(0);
            });
        } catch (err) {
            clearTimeout(timer);
            log('error', { event: 'shutdown_error', signal, error: err && err.message ? err.message : String(err) });
            exit(1);
        }
    };

    const onSigterm = () => onSignal('SIGTERM');
    const onSigint = () => onSignal('SIGINT');
    proc.on('SIGTERM', onSigterm);
    proc.on('SIGINT', onSigint);

    return function detachShutdownHandlers() {
        proc.off?.('SIGTERM', onSigterm);
        proc.off?.('SIGINT', onSigint);
        proc.removeListener?.('SIGTERM', onSigterm);
        proc.removeListener?.('SIGINT', onSigint);
    };
}

if (require.main === module) {
    (async () => {
        const s3Client = createS3Client();
        try {
            validateProductionConfig(DEFAULTS, s3Client.cfg, process.env);
        } catch (err) {
            console.error('[LỖI CẤU HÌNH PRODUCTION]', err.message);
            process.exit(1);
        }

        try {
            await ensureMinioReady(s3Client);
        } catch (err) {
            console.error('[LỖI KHỞI ĐỘNG MINIO]', err.message);
            process.exit(1);
        }

        const { server, cfg, dataDir } = createServer({ s3: s3Client });
        attachShutdownHandlers(server, { timeoutMs: cfg.shutdownTimeoutMs });
        server.listen(cfg.port, cfg.host, () => {
            if (cfg.host === '127.0.0.1') {
                console.log('ZK-Vault Drive chạy tại http://localhost:' + cfg.port + ' (hoặc http://127.0.0.1:' + cfg.port + ')');
            } else {
                console.log('ZK-Vault Drive chạy tại http://' + cfg.host + ':' + cfg.port);
            }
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

module.exports = { createServer, ensureMinioReady, validateProductionConfig, attachShutdownHandlers };
