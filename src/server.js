/*!
 * server.js — nhận, giữ và trả lại bản mã theo mô hình Hybrid toàn thời gian:
 *   - SQLite (data/vault.db) : chỉ lưu metadata (id, created_at, expires_at)
 *   - MinIO S3 (bucket)      : lưu 100% gói bản mã (<id>.zkv)
 *
 *   node src/server.js         →  tự bật MinIO (docker compose up -d) + chạy http://127.0.0.1:8787
 *   PORT=9000 node src/server.js
 *
 * Server này cố tình "ngố": nó chỉ biết
 *   - một chuỗi hex gọi là `id` (do client tính ra từ key)
 *   - một cục byte đã mã hoá (lưu thành <id>.zkv trên MinIO)
 *   - thời điểm hết hạn (lưu trong SQLite)
 * Nó không có bảng user, không có mật khẩu, không có `encKey`, không log nội dung.
 *
 * API
 *   POST   /api/secret         Authorization: Bearer <authKey>   body: gói tin v1/v2/v3 (tạo mới / ghi đè)
 *   GET    /api/secret         Authorization: Bearer <authKey>
 *   PUT    /api/secret         Authorization: Bearer <authKey>   body: gói tin v1/v2/v3 (sửa bản mã hiện có)
 *   DELETE /api/secret         Authorization: Bearer <authKey>
 *   PUT    /api/secret/chunk   Authorization: Bearer <authKey>   ?blobId=<32hex>&index=<n>  body: gói .part (0x04)
 *   GET    /api/secret/chunk   Authorization: Bearer <authKey>   ?blobId=<32hex>&index=<n>
 *   GET    /api/secret/chunks  Authorization: Bearer <authKey>   ?blobId=<32hex> (danh sách khối đã tải lên)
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
    maxBytes: 25 * 1024 * 1024,                                     // 25 MB — gói tin đơn / Manifest (v1/v2/v3/v5)
    maxChunkBytes: 8 * 1024 * 1024,                                 // 8 MB — giới hạn mỗi khối .part riêng lẻ
    maxTotalBytes: Number(process.env.MAX_FILE_MB || 2048) * 1024 * 1024,  // 2 GB mặc định cho tổng các khối 1 tệp
    maxVaultBytes: Number(process.env.MAX_VAULT_MB || 5120) * 1024 * 1024, // 5 GB mặc định cho tổng cả Kho lưu trữ
    maxFilesPerVault: 2000,                                         // tối đa 2.000 tệp trong cùng 1 kho
    maxChunks: 10000,                                               // tối đa 10.000 khối / tệp
    ttlSeconds: 7 * 24 * 3600,                                      // 7 ngày
    rateWindowMs: 60 * 1000,
    rateMaxPost: 20,
    rateMaxGet: 120,
    rateMaxChunkPut: 1200,
    rateMaxChunkGet: 2400
};

const SECURITY_HEADERS = {
    'Content-Security-Policy': [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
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
    '.ico': 'image/x-icon'
};

const MIN_CONTAINER_BYTES = 1 + 12 + 16; // version + IV + tag
const MIN_CHUNK_PART_BYTES = 1 + 16;     // version (0x04) + GCM tag
const VERSION_CHUNKED = 0x03;
const VERSION_CHUNK_PART = 0x04;
const VERSION_DRIVE = 0x05;
const BLOB_ID_RE = /^[0-9a-f]{32}$/;

/* ------------------------------------------------------------------ */

function createServer(options = {}) {
    const cfg = { ...DEFAULTS, ...options };
    if (options.maxVaultBytes == null && cfg.maxVaultBytes < cfg.maxTotalBytes) {
        cfg.maxVaultBytes = cfg.maxTotalBytes;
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
    `);

    // Tự động di trú bảng cũ nếu database từng có cột `body BLOB`
    const cols = db.prepare('PRAGMA table_info(secrets)').all();
    if (cols.some((c) => c.name === 'body')) {
        db.exec(`
            BEGIN;
            CREATE TABLE secrets_migrated (
                id          TEXT PRIMARY KEY,
                created_at  INTEGER NOT NULL,
                expires_at  INTEGER NOT NULL
            );
            INSERT INTO secrets_migrated (id, created_at, expires_at)
                SELECT id, created_at, expires_at FROM secrets WHERE length(body) = 0;
            DROP TABLE secrets;
            ALTER TABLE secrets_migrated RENAME TO secrets;
            CREATE INDEX IF NOT EXISTS idx_secrets_expires ON secrets(expires_at);
            COMMIT;
        `);
    }

    const qGet = db.prepare('SELECT expires_at FROM secrets WHERE id = ?');
    const qPut = db.prepare(`
        INSERT INTO secrets (id, created_at, expires_at) VALUES (?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET expires_at = excluded.expires_at
    `);
    const qDel = db.prepare('DELETE FROM secrets WHERE id = ?');
    const qExpired = db.prepare('SELECT id FROM secrets WHERE expires_at <= ?');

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
        'SELECT chunk_index, size FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND expires_at > ? ORDER BY chunk_index ASC'
    );
    const qCheckBlobContinuity = db.prepare(`
        SELECT COUNT(*) AS cnt, MIN(chunk_index) AS min_idx, MAX(chunk_index) AS max_idx, COALESCE(SUM(size), 0) AS total
        FROM secret_chunks WHERE secret_id = ? AND blob_id = ? AND expires_at > ?
    `);
    const qRefreshBlobExpiry = db.prepare(
        'UPDATE secret_chunks SET expires_at = ? WHERE secret_id = ? AND blob_id = ?'
    );
    const qAllChunksOfSecret = db.prepare(
        'SELECT blob_id, chunk_index FROM secret_chunks WHERE secret_id = ?'
    );
    const qDelAllChunksOfSecret = db.prepare(
        'DELETE FROM secret_chunks WHERE secret_id = ?'
    );
    const qExpiredChunks = db.prepare(
        'SELECT secret_id, blob_id, chunk_index FROM secret_chunks WHERE expires_at <= ?'
    );

    const chunkObjectKey = (secretId, blobId, index) => `${secretId}/${blobId}/${index}.part`;

    async function purgeAllChunksForSecret(secretId) {
        const rows = qAllChunksOfSecret.all(secretId);
        if (rows.length === 0) return;
        qDelAllChunksOfSecret.run(secretId);
        await Promise.allSettled(
            rows.map((r) => s3.deleteObject(chunkObjectKey(secretId, r.blob_id, r.chunk_index)))
        );
    }

    /**
     * Giữ lại đúng các khối thuộc tập `keepBlobSet` (đồng thời gia hạn `expiresAt`),
     * và xoá sạch mọi khối của các `blobId` đã bị người dùng xoá khỏi Kho!
     */
    async function syncAndPurgeVaultBlobs(secretId, keepBlobIds, expiresAt) {
        const keepSet = new Set(keepBlobIds);
        if (keepSet.size === 0) {
            await purgeAllChunksForSecret(secretId);
            return;
        }

        for (const blobId of keepSet) {
            qRefreshBlobExpiry.run(expiresAt, secretId, blobId);
        }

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

    /**
     * authKey (Base64URL) -> id (hex 32 ký tự).
     * Đây là toàn bộ "khoá ngoài đời" của server: nó không thể đảo ngược để lấy key.
     */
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

    /* ---------------- dọn dữ liệu hết hạn ---------------- */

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
        }

        // Dọn cả những khối upload dở dang đã hết hạn (mồ côi chưa chốt manifest)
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
                    // Ngừng đọc nhưng chưa huỷ socket, để còn kịp trả lời 413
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
     * Kiểm tra tính toàn vẹn danh sách các blob trên server khi nhận Manifest v3 (`0x03`)
     * hoặc Drive Manifest đa tệp v5 (`0x05`).
     */
    function validateManifestBlobs(req, id, body) {
        const pkgVer = body[0];
        const rawSingle = req.headers['x-zkv-blob-id'];
        const rawMulti = req.headers['x-zkv-blob-ids'];

        let blobIds = [];

        if (pkgVer === VERSION_DRIVE) {
            if (rawMulti === undefined) {
                return {
                    ok: false,
                    status: 400,
                    code: 'BAD_BLOB_ID',
                    message: 'Gói Drive Manifest (v5) cần gửi kèm header X-ZKV-Blob-Ids.'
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
        } else if (pkgVer === VERSION_CHUNKED || rawSingle !== undefined) {
            const single = typeof rawSingle === 'string' ? rawSingle.trim() : '';
            if (!BLOB_ID_RE.test(single)) {
                return {
                    ok: false,
                    status: 400,
                    code: 'BAD_BLOB_ID',
                    message: 'Gói Manifest chia khối thiếu hoặc sai header X-ZKV-Blob-Id.'
                };
            }
            blobIds = [single];
        } else {
            return { ok: true, blobIds: [], totalChunkBytes: 0 };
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
                    message: 'Chưa tải lên đủ và liên tục các khối dữ liệu cho blob ' + blobId.slice(0, 8) + '…'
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

    /* ---------------- API gói chính (/api/secret) ---------------- */

    async function handlePost(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều. Thử lại sau một phút.');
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

        if (body.length < MIN_CONTAINER_BYTES) {
            return fail(res, 400, 'BAD_CONTAINER', 'Dữ liệu quá ngắn để là một gói tin ZK-Vault.');
        }

        const check = validateManifestBlobs(req, id, body);
        if (!check.ok) {
            return fail(res, check.status || 400, check.code, check.message);
        }

        const createdAt = now();
        const expiresAt = createdAt + cfg.ttlSeconds * 1000;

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
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy văn bản với key này (hoặc đã hết hạn).');
        }
        if (row.expires_at <= now()) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await s3.deleteObject(id + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(id);
            return fail(res, 404, 'EXPIRED', 'Văn bản đã hết hạn và bị xoá khỏi server.');
        }

        const body = await s3.getObject(id + '.zkv');
        if (!body) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await purgeAllChunksForSecret(id);
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy gói bản mã trên MinIO.');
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
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const id = idFromAuthKey(token);
        if (!id) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const row = qGet.get(id);
        if (!row) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy văn bản với key này (hoặc đã hết hạn).');
        }
        if (row.expires_at <= now()) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await s3.deleteObject(id + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(id);
            return fail(res, 404, 'EXPIRED', 'Văn bản đã hết hạn và bị xoá khỏi server.');
        }

        // Kiểm tra Optimistic Locking (chống ghi đè khi 2 tab/thiết bị cùng sửa 1 kho)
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
                        currentVersion + '). Hãy tải lại kho trước khi lưu.'
                });
            }
        }

        let body;
        try {
            body = await readBody(req, cfg.maxBytes);
        } catch (err) {
            return sendPayloadTooLarge(req, res, err.message);
        }

        if (body.length < MIN_CONTAINER_BYTES) {
            return fail(res, 400, 'BAD_CONTAINER', 'Dữ liệu quá ngắn để là một gói tin ZK-Vault.');
        }

        const check = validateManifestBlobs(req, id, body);
        if (!check.ok) {
            return fail(res, check.status || 400, check.code, check.message);
        }

        const updatedAt = now();
        const expiresAt = updatedAt + cfg.ttlSeconds * 1000;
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

    async function handleDelete(req, res) {
        if (limited(clientIp(req), 'post')) {
            return fail(res, 429, 'RATE_LIMITED', 'Bạn gửi quá nhiều. Thử lại sau một phút.');
        }

        const token = tokenFrom(req);
        if (!token) return fail(res, 401, 'UNAUTHORIZED', 'Thiếu hoặc sai header Authorization.');
        const id = idFromAuthKey(token);
        if (!id) return fail(res, 401, 'UNAUTHORIZED', 'authKey không hợp lệ.');

        const row = qGet.get(id);
        if (!row) {
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy văn bản với key này (hoặc đã hết hạn).');
        }
        if (row.expires_at <= now()) {
            qDel.run(id);
            qDelVaultMeta.run(id);
            await s3.deleteObject(id + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(id);
            return fail(res, 404, 'EXPIRED', 'Văn bản đã hết hạn và bị xoá khỏi server.');
        }

        await s3.deleteObject(id + '.zkv');
        await purgeAllChunksForSecret(id);
        qDelVaultMeta.run(id);
        qDel.run(id);
        return json(res, 200, { ok: true, id });
    }

    /* ---------------- API chia khối (/api/secret/chunk & /chunks) ---------------- */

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
        const expiresAt = createdAt + cfg.ttlSeconds * 1000;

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
            return fail(res, 404, 'NOT_FOUND', 'Không tìm thấy dữ liệu với key này.');
        }
        if (secretRow.expires_at <= current) {
            qDel.run(id);
            await s3.deleteObject(id + '.zkv').catch(() => {});
            await purgeAllChunksForSecret(id);
            return fail(res, 404, 'EXPIRED', 'Dữ liệu đã hết hạn và bị xoá khỏi server.');
        }

        const chunkRow = qGetChunk.get(id, parsed.blobId, parsed.index);
        if (!chunkRow || chunkRow.expires_at <= current) {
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

    /* ---------------- file tĩnh ---------------- */

    // Dùng chung thư viện mã hoá ở src/ thay vì copy sang public/
    const SOURCE_ASSETS = new Map([
        ['/crypto.js', path.join(__dirname, 'crypto.js')],
        ['/keycode.js', path.join(__dirname, 'keycode.js')]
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
                    service: 'zk-vault',
                    storage: 'minio-s3',
                    maxFileBytes: cfg.maxTotalBytes,
                    maxVaultBytes: cfg.maxVaultBytes,
                    maxChunkBytes: cfg.maxChunkBytes,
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

/**
 * Đảm bảo MinIO S3 đang chạy và bucket đã sẵn sàng.
 * Nếu chưa kết nối được và AUTO_START_MINIO !== '0', tự động chạy `docker compose up -d`
 * rồi chờ MinIO khởi động xong (tối đa 20 giây).
 */
async function ensureMinioReady(s3Client) {
    try {
        await s3Client.ensureBucket();
        return;
    } catch (firstErr) {
        if (process.env.AUTO_START_MINIO === '0') {
            throw new Error(
                'Không kết nối được MinIO tại ' + s3Client.cfg.endpoint + ': ' + firstErr.message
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
            console.log('ZK-Vault chạy tại http://' + cfg.host + ':' + cfg.port);
            console.log('  hạn mức kho: ' + Math.round(cfg.maxVaultBytes / (1024 * 1024)) + ' MB / kho (tệp tối đa ' +
                Math.round(cfg.maxTotalBytes / (1024 * 1024)) + ' MB, chia khối 4 MB)');
            console.log('  TTL        : ' + Math.round(cfg.ttlSeconds / 86400) + ' ngày');
            console.log('  metadata   : SQLite (' + path.join(dataDir, 'vault.db') + ')');
            console.log('  bản mã     : MinIO S3 (' + s3Client.cfg.endpoint + ' / bucket: ' + s3Client.cfg.bucket + ')');
        });
    })();
}

module.exports = { createServer, ensureMinioReady };
