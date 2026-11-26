/**
 * Test API server: lưu / trả lại bản mã, TTL, giới hạn, phân quyền.
 * Chạy: node --test test/server.test.js
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const http = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const { createServer } = require('../src/server.js');
const { createS3Client } = require('../src/s3.js');
const zk = require('../src/crypto.js');

let counter = 0;

/** S3 lưu tạm trên RAM để test nhanh mà không cần bật Docker MinIO. */
function createMemoryS3() {
    const objects = new Map();
    return {
        objects,
        async putObject(key, data) {
            objects.set(key, Buffer.from(data));
            return true;
        },
        async getObject(key) {
            return objects.has(key) ? Buffer.from(objects.get(key)) : null;
        },
        async deleteObject(key) {
            objects.delete(key);
            return true;
        }
    };
}

async function startServer(options = {}) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkv-test-' + (counter++) + '-'));
    const s3 = options.s3 || createMemoryS3();
    const vault = createServer({ dataDir, ...options, s3 });
    await new Promise((r) => vault.server.listen(0, '127.0.0.1', r));

    return {
        vault,
        s3,
        base: 'http://127.0.0.1:' + vault.server.address().port,
        async close() {
            await new Promise((r) => vault.server.close(r));
            fs.rmSync(dataDir, { recursive: true, force: true });
        }
    };
}

/** Mã hoá văn bản y như client thật, trả về dữ liệu cần cho fetch. */
async function seal(text) {
    const rootKey = zk.randomKey();
    const sealed = await zk.encryptText(text, rootKey);
    return { rootKey, ...sealed };
}

const auth = (authKeyB64) => ({ Authorization: 'Bearer ' + authKeyB64 });

/* ------------------------------------------------------------------ */

test('health check', async () => {
    const s = await startServer();
    try {
        const res = await fetch(s.base + '/api/health');
        assert.equal(res.status, 200);
        assert.equal((await res.json()).ok, true);
    } finally {
        await s.close();
    }
});

test('gửi rồi lấy lại đúng byte bản mã', async () => {
    const s = await startServer();
    try {
        const sealed = await seal('mã két sắt 4821');

        const up = await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(sealed.authKeyB64), body: sealed.container
        });
        assert.equal(up.status, 201);
        const info = await up.json();
        assert.equal(info.id, sealed.id);
        assert.equal(info.size, sealed.container.length);

        const down = await fetch(s.base + '/api/secret', { headers: auth(sealed.authKeyB64) });
        assert.equal(down.status, 200);
        assert.deepEqual(Buffer.from(await down.arrayBuffer()), Buffer.from(sealed.container));
    } finally {
        await s.close();
    }
});

test('đi trọn vòng: gửi bằng máy A, đọc lại bằng key ở máy B', async () => {
    const s = await startServer();
    try {
        const text = 'Hợp đồng thuê nhà số 42 — 12 triệu/tháng';
        const rootKey = zk.randomKey();
        const sealed = await zk.encryptText(text, rootKey);

        await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(sealed.authKeyB64), body: sealed.container
        });

        // "Máy B" chỉ có key, không có gì khác
        const keyText = require('../src/keycode.js').encode(rootKey);
        const keyBytes = require('../src/keycode.js').decode(keyText);
        const derived = await zk.deriveKeys(keyBytes);

        const res = await fetch(s.base + '/api/secret', { headers: auth(derived.authKeyB64) });
        const container = new Uint8Array(await res.arrayBuffer());

        assert.equal(await zk.decryptText(container, keyBytes), text);
    } finally {
        await s.close();
    }
});

test('server không lưu được nội dung đọc được (SQLite chỉ có metadata, S3 chỉ có bản mã)', async () => {
    const s = await startServer();
    try {
        const sealed = await seal('nội dung tuyệt mật hop-dong');
        await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(sealed.authKeyB64), body: sealed.container
        });

        // SQLite chỉ chứa metadata (id, created_at, expires_at), không có cột body hay key
        const rows = s.vault.db.prepare('SELECT * FROM secrets').all();
        assert.equal(rows.length, 1);
        assert.deepEqual(Object.keys(rows[0]), ['id', 'created_at', 'expires_at']);
        assert.equal(rows[0].id, sealed.id);

        // S3 chỉ lưu bản mã nhị phân, không chứa plaintext
        const obj = s.s3.objects.get(sealed.id + '.zkv');
        assert.ok(obj);
        const stored = obj.toString('latin1');
        assert.equal(stored.includes('hop-dong'), false);
        assert.equal(stored.includes('tuyệt mật'), false);
    } finally {
        await s.close();
    }
});

test('key khác thì không tìm thấy gì', async () => {
    const s = await startServer();
    try {
        const sealed = await seal('x');
        await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(sealed.authKeyB64), body: sealed.container
        });

        const other = await zk.deriveKeys(zk.randomKey());
        const res = await fetch(s.base + '/api/secret', { headers: auth(other.authKeyB64) });
        assert.equal(res.status, 404);
    } finally {
        await s.close();
    }
});

test('thiếu Authorization -> 401', async () => {
    const s = await startServer();
    try {
        assert.equal((await fetch(s.base + '/api/secret')).status, 401);
        assert.equal((await fetch(s.base + '/api/secret', {
            method: 'POST', body: Buffer.alloc(30)
        })).status, 401);
    } finally {
        await s.close();
    }
});

test('hết hạn TTL thì văn bản bị xoá', async () => {
    let clock = Date.now();
    const s = await startServer({ now: () => clock, ttlSeconds: 60 });
    try {
        const sealed = await seal('sống ngắn');
        await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(sealed.authKeyB64), body: sealed.container
        });

        assert.equal((await fetch(s.base + '/api/secret', { headers: auth(sealed.authKeyB64) })).status, 200);

        clock += 61_000;
        assert.equal((await fetch(s.base + '/api/secret', { headers: auth(sealed.authKeyB64) })).status, 404);

        const rows = s.vault.db.prepare('SELECT COUNT(*) AS n FROM secrets').get();
        assert.equal(rows.n, 0);
        assert.equal(s.s3.objects.has(sealed.id + '.zkv'), false);
    } finally {
        await s.close();
    }
});

test('dữ liệu vượt giới hạn -> 413', async () => {
    const s = await startServer({ maxBytes: 256 });
    try {
        const sealed = await seal('a'.repeat(1000));
        const res = await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(sealed.authKeyB64), body: sealed.container
        });
        assert.equal(res.status, 413);
    } finally {
        await s.close();
    }
});

test('gói tin quá ngắn -> 400', async () => {
    const s = await startServer();
    try {
        const d = await zk.deriveKeys(zk.randomKey());
        const res = await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(d.authKeyB64), body: Buffer.alloc(5)
        });
        assert.equal(res.status, 400);
    } finally {
        await s.close();
    }
});

test('rate limit chặn gửi dồn dập', async () => {
    const s = await startServer({ rateMaxPost: 3 });
    try {
        const statuses = [];
        for (let i = 0; i < 5; i++) {
            const sealed = await seal('r');
            const res = await fetch(s.base + '/api/secret', {
                method: 'POST', headers: auth(sealed.authKeyB64), body: sealed.container
            });
            statuses.push(res.status);
        }
        assert.deepEqual(statuses.slice(0, 3), [201, 201, 201]);
        assert.deepEqual(statuses.slice(3), [429, 429]);
    } finally {
        await s.close();
    }
});

test('không phục vụ file ngoài thư mục public', async () => {
    const s = await startServer();
    try {
        const res = await fetch(s.base + '/../../src/server.js');
        assert.ok(res.status === 403 || res.status === 404, 'phải chặn, nhận ' + res.status);
    } finally {
        await s.close();
    }
});

test('trang chủ trả HTML kèm CSP chặt', async () => {
    const s = await startServer();
    try {
        const res = await fetch(s.base + '/');
        assert.equal(res.status, 200);
        assert.match(res.headers.get('content-type'), /text\/html/);

        const csp = res.headers.get('content-security-policy');
        assert.match(csp, /default-src 'self'/);
        assert.match(csp, /frame-ancestors 'none'/);
        assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    } finally {
        await s.close();
    }
});

test('thư viện dùng chung được phục vụ từ src/', async () => {
    const s = await startServer();
    try {
        for (const p of ['/crypto.js', '/keycode.js', '/app.js', '/style.css']) {
            assert.equal((await fetch(s.base + p)).status, 200, 'phải phục vụ được ' + p);
        }
    } finally {
        await s.close();
    }
});

test('PUT /api/secret sửa lại văn bản theo cùng key (IV mới)', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const v1 = await zk.encryptText('nội dung ban đầu', rootKey);

        const postRes = await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(v1.authKeyB64), body: v1.container
        });
        assert.equal(postRes.status, 201);

        const v2 = await zk.encryptText('nội dung đã chỉnh sửa lần 2', rootKey);
        assert.equal(v2.id, v1.id);
        // IV 12 byte ở vị trí [1..13] phải khác nhau giữa 2 lần mã hoá
        assert.notDeepEqual(v1.container.slice(1, 13), v2.container.slice(1, 13));

        const putRes = await fetch(s.base + '/api/secret', {
            method: 'PUT', headers: auth(v2.authKeyB64), body: v2.container
        });
        assert.equal(putRes.status, 200);
        const putInfo = await putRes.json();
        assert.equal(putInfo.ok, true);
        assert.equal(putInfo.id, v1.id);
        assert.equal(putInfo.size, v2.container.length);

        const getRes = await fetch(s.base + '/api/secret', { headers: auth(v1.authKeyB64) });
        assert.equal(getRes.status, 200);
        const container = new Uint8Array(await getRes.arrayBuffer());
        assert.equal(await zk.decryptText(container, rootKey), 'nội dung đã chỉnh sửa lần 2');

        // PUT với key chưa tồn tại -> 404
        const unknown = await seal('không tồn tại');
        const badPut = await fetch(s.base + '/api/secret', {
            method: 'PUT', headers: auth(unknown.authKeyB64), body: unknown.container
        });
        assert.equal(badPut.status, 404);
    } finally {
        await s.close();
    }
});

test('DELETE /api/secret xoá văn bản theo key', async () => {
    const s = await startServer();
    try {
        const sealed = await seal('bí mật cần xoá ngay');
        await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(sealed.authKeyB64), body: sealed.container
        });

        const delRes = await fetch(s.base + '/api/secret', {
            method: 'DELETE', headers: auth(sealed.authKeyB64)
        });
        assert.equal(delRes.status, 200);
        const delInfo = await delRes.json();
        assert.equal(delInfo.ok, true);
        assert.equal(delInfo.id, sealed.id);

        // Đọc lại hoặc xoá lần 2 đều trả 404
        assert.equal((await fetch(s.base + '/api/secret', { headers: auth(sealed.authKeyB64) })).status, 404);
        assert.equal((await fetch(s.base + '/api/secret', {
            method: 'DELETE', headers: auth(sealed.authKeyB64)
        })).status, 404);
    } finally {
        await s.close();
    }
});

test('MinIO S3 (AWS4-HMAC-SHA256): lưu, đọc, sửa và xoá tệp đính kèm mã hoá trên S3 bucket', async () => {
    // Dựng S3/MinIO server giả lập kiểm tra chữ ký AWS4-HMAC-SHA256
    const buckets = new Set();
    const objects = new Map();

    const mockMinio = http.createServer((req, res) => {
        const authHeader = req.headers['authorization'] || '';
        const contentSha = req.headers['x-amz-content-sha256'] || '';
        const amzDate = req.headers['x-amz-date'] || '';

        if (!authHeader.startsWith('AWS4-HMAC-SHA256 Credential=minioadmin/') || !contentSha || !amzDate) {
            res.writeHead(403);
            return res.end('Invalid SigV4');
        }

        const parts = req.url.split('/').filter(Boolean);
        const bucket = parts[0];
        const key = parts.slice(1).join('/');

        if (!key) {
            if (req.method === 'HEAD') {
                res.writeHead(buckets.has(bucket) ? 200 : 404);
                return res.end();
            }
            if (req.method === 'PUT') {
                buckets.add(bucket);
                res.writeHead(200);
                return res.end();
            }
        }

        const fullKey = `${bucket}/${key}`;
        if (req.method === 'PUT') {
            const chunks = [];
            req.on('data', (c) => chunks.push(c));
            req.on('end', () => {
                objects.set(fullKey, Buffer.concat(chunks));
                res.writeHead(200);
                res.end();
            });
            return undefined;
        }
        if (req.method === 'GET') {
            if (!objects.has(fullKey)) {
                res.writeHead(404);
                return res.end();
            }
            const buf = objects.get(fullKey);
            res.writeHead(200, { 'Content-Length': buf.length });
            return res.end(buf);
        }
        if (req.method === 'DELETE') {
            objects.delete(fullKey);
            res.writeHead(204);
            return res.end();
        }
        res.writeHead(405);
        return res.end();
    });

    await new Promise((r) => mockMinio.listen(0, '127.0.0.1', r));
    const minioEndpoint = 'http://127.0.0.1:' + mockMinio.address().port;

    const s3 = createS3Client({
        endpoint: minioEndpoint,
        bucket: 'zk-vault',
        accessKey: 'minioadmin',
        secretKey: 'minioadmin'
    });
    await s3.ensureBucket();
    assert.equal(buckets.has('zk-vault'), true);

    const s = await startServer({ s3 });
    try {
        const rootKey = zk.randomKey();
        const fileContent = new Uint8Array([10, 20, 30, 40, 50, 60]);
        const v1 = await zk.encryptPayload(
            {
                text: 'Tài liệu mật gửi lên MinIO',
                file: { name: 'so-do-mang.png', type: 'image/png', data: fileContent }
            },
            rootKey
        );

        // 1. POST lên server -> lưu vào MinIO S3, SQLite chỉ giữ metadata (body rỗng)
        const up = await fetch(s.base + '/api/secret', {
            method: 'POST', headers: auth(v1.authKeyB64), body: v1.container
        });
        assert.equal(up.status, 201);
        const upInfo = await up.json();
        assert.equal(upInfo.storage, 'minio-s3');

        // Kiểm tra: MinIO có object <id>.zkv, còn SQLite chỉ chứa metadata (không có cột body)
        assert.equal(objects.has(`zk-vault/${v1.id}.zkv`), true);
        const sqliteRow = s.vault.db.prepare('SELECT * FROM secrets WHERE id = ?').get(v1.id);
        assert.deepEqual(Object.keys(sqliteRow), ['id', 'created_at', 'expires_at']);
        assert.equal(sqliteRow.id, v1.id);

        // 2. GET tải về và giải mã lại đúng cả text lẫn file
        const down = await fetch(s.base + '/api/secret', { headers: auth(v1.authKeyB64) });
        assert.equal(down.status, 200);
        const decrypted = await zk.decryptPayload(new Uint8Array(await down.arrayBuffer()), rootKey);
        assert.equal(decrypted.text, 'Tài liệu mật gửi lên MinIO');
        assert.equal(decrypted.file.name, 'so-do-mang.png');
        assert.deepEqual(decrypted.file.data, fileContent);

        // 3. DELETE xoá cả trên MinIO lẫn SQLite
        const del = await fetch(s.base + '/api/secret', {
            method: 'DELETE', headers: auth(v1.authKeyB64)
        });
        assert.equal(del.status, 200);
        assert.equal(objects.has(`zk-vault/${v1.id}.zkv`), false);
    } finally {
        await s.close();
        await new Promise((r) => mockMinio.close(r));
    }
});

test('createServer bắt buộc phải có cấu hình S3/MinIO (không fallback SQLite BLOB)', () => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkv-nos3-'));
    try {
        assert.throws(() => createServer({ dataDir }), /MinIO S3/);
    } finally {
        fs.rmSync(dataDir, { recursive: true, force: true });
    }
});

test('tự động di trú database cũ có cột body BLOB sang schema Hybrid chỉ giữ metadata', async () => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkv-migrate-'));
    const dbPath = path.join(dataDir, 'vault.db');
    const oldDb = new DatabaseSync(dbPath);
    oldDb.exec(`
        CREATE TABLE secrets (
            id TEXT PRIMARY KEY,
            body BLOB NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );
    `);
    const future = Date.now() + 3600_000;
    // Một dòng cũ kiểu MinIO (body rỗng) và một dòng cũ kiểu SQLite BLOB (body > 0)
    oldDb.prepare('INSERT INTO secrets VALUES (?, ?, ?, ?)').run('minio-row', Buffer.alloc(0), 1000, future);
    oldDb.prepare('INSERT INTO secrets VALUES (?, ?, ?, ?)').run('blob-row', Buffer.from('old-blob'), 1000, future);
    oldDb.close();

    const s3 = createMemoryS3();
    const vault = createServer({ dataDir, s3 });
    try {
        const cols = vault.db.prepare('PRAGMA table_info(secrets)').all().map((c) => c.name);
        assert.deepEqual(cols, ['id', 'created_at', 'expires_at']);

        const rows = vault.db.prepare('SELECT id FROM secrets').all();
        assert.deepEqual(rows.map((r) => r.id), ['minio-row']);
    } finally {
        await new Promise((r) => vault.server.close(r));
        fs.rmSync(dataDir, { recursive: true, force: true });
    }
});

/* ---------------- Tệp lớn chia khối (/api/secret/chunk & /chunks) ---------------- */

test('tệp lớn chia khối (v3/v4): tải nhiều khối, mở lại, sửa dọn blob cũ và xoá sạch trên MinIO', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);

        // Tạo tệp giả lập 9.000 byte, cắt mỗi khối 2.048 byte -> 5 khối
        const rawData = new Uint8Array(9000);
        for (let i = 0; i < rawData.length; i++) rawData[i] = (i * 17 + 3) & 0xff;

        const split = await zk.splitAndEncryptBytes(rawData, { chunkSize: 2048 });
        assert.equal(split.totalChunks, 5);

        // 1. Đẩy từng khối .part lên /api/secret/chunk
        for (let idx = 0; idx < split.parts.length; idx++) {
            const upPart = await fetch(
                `${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=${idx}`,
                {
                    method: 'PUT',
                    headers: auth(derived.authKeyB64),
                    body: split.parts[idx]
                }
            );
            assert.equal(upPart.status, 201);
        }

        // 2. Tra cứu danh sách khối đã tải lên (phục vụ resume)
        const listRes = await fetch(
            `${s.base}/api/secret/chunks?blobId=${split.cipher.blobId}`,
            { headers: auth(derived.authKeyB64) }
        );
        assert.equal(listRes.status, 200);
        const listInfo = await listRes.json();
        assert.deepEqual(listInfo.uploadedIndices, [0, 1, 2, 3, 4]);

        // 3. Chốt Manifest v3 qua POST /api/secret kèm X-ZKV-Blob-Id
        const manifest = await zk.encryptManifest(
            {
                text: 'Bản thiết kế hệ thống nhiều khối',
                file: {
                    name: 'kien-truc-lon.bin',
                    type: 'application/octet-stream',
                    size: rawData.length,
                    blobId: split.cipher.blobId,
                    fileKey: split.cipher.fileKey,
                    noncePrefix: split.cipher.noncePrefix,
                    chunkSize: 2048,
                    totalChunks: split.totalChunks
                }
            },
            rootKey
        );

        const postRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: {
                ...auth(manifest.authKeyB64),
                'X-ZKV-Blob-Id': split.cipher.blobId
            },
            body: manifest.container
        });
        assert.equal(postRes.status, 201);
        const postInfo = await postRes.json();
        assert.ok(postInfo.chunkBytes > rawData.length);
        assert.equal(s.s3.objects.has(`${derived.id}/${split.cipher.blobId}/0.part`), true);
        assert.equal(s.s3.objects.has(`${derived.id}/${split.cipher.blobId}/4.part`), true);

        // 4. Máy người nhận: tải Manifest vài trăm byte, sau đó tải từng khối và ghép lại
        const getManifestRes = await fetch(`${s.base}/api/secret`, {
            headers: auth(derived.authKeyB64)
        });
        assert.equal(getManifestRes.status, 200);
        const opened = await zk.decryptPayload(new Uint8Array(await getManifestRes.arrayBuffer()), rootKey);
        assert.equal(opened.file.chunked, true);
        assert.equal(opened.file.name, 'kien-truc-lon.bin');

        const downloadedParts = [];
        for (let idx = 0; idx < opened.file.totalChunks; idx++) {
            const pRes = await fetch(
                `${s.base}/api/secret/chunk?blobId=${opened.file.blobId}&index=${idx}`,
                { headers: auth(derived.authKeyB64) }
            );
            assert.equal(pRes.status, 200);
            downloadedParts.push(new Uint8Array(await pRes.arrayBuffer()));
        }
        const rebuilt = await zk.decryptAndJoinChunks(downloadedParts, opened.file);
        assert.deepEqual(rebuilt, rawData);

        // 5. PUT cập nhật sang chỉ văn bản (bỏ tệp) -> toàn bộ .part của blob cũ phải bị dọn sạch
        const textOnly = await zk.encryptText('Đã gỡ tệp lớn, chỉ giữ ghi chú', rootKey);
        const putRes = await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: auth(textOnly.authKeyB64),
            body: textOnly.container
        });
        assert.equal(putRes.status, 200);

        const remainChunks = s.vault.db
            .prepare('SELECT COUNT(*) AS n FROM secret_chunks WHERE secret_id = ?')
            .get(derived.id);
        assert.equal(remainChunks.n, 0);
        assert.equal(s.s3.objects.has(`${derived.id}/${split.cipher.blobId}/0.part`), false);

        // 6. DELETE xoá nốt secret
        const delRes = await fetch(`${s.base}/api/secret`, {
            method: 'DELETE',
            headers: auth(derived.authKeyB64)
        });
        assert.equal(delRes.status, 200);
    } finally {
        await s.close();
    }
});

test('chốt Manifest v3 khi thiếu khối ở giữa hoặc thiếu X-ZKV-Blob-Id bị chặn 400', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const split = await zk.splitAndEncryptBytes(new Uint8Array(5000), { chunkSize: 2000 }); // 3 khối: 0, 1, 2

        // Cố tình chỉ tải lên khối 0 và khối 2 (bỏ sót khối 1)
        for (const idx of [0, 2]) {
            await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=${idx}`, {
                method: 'PUT',
                headers: auth(derived.authKeyB64),
                body: split.parts[idx]
            });
        }

        const manifest = await zk.encryptManifest(
            {
                text: 'thiếu khối 1',
                file: {
                    name: 'loi.bin',
                    type: 'application/octet-stream',
                    size: 5000,
                    blobId: split.cipher.blobId,
                    fileKey: split.cipher.fileKey,
                    noncePrefix: split.cipher.noncePrefix,
                    chunkSize: 2000,
                    totalChunks: 3
                }
            },
            rootKey
        );

        // Thiếu X-ZKV-Blob-Id -> 400 BAD_BLOB_ID
        const noHeaderRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(derived.authKeyB64),
            body: manifest.container
        });
        assert.equal(noHeaderRes.status, 400);
        assert.equal((await noHeaderRes.json()).error, 'BAD_BLOB_ID');

        // Có X-ZKV-Blob-Id nhưng lủng khối 1 -> 400 INCOMPLETE_CHUNKS
        const gapRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: { ...auth(derived.authKeyB64), 'X-ZKV-Blob-Id': split.cipher.blobId },
            body: manifest.container
        });
        assert.equal(gapRes.status, 400);
        assert.equal((await gapRes.json()).error, 'INCOMPLETE_CHUNKS');
    } finally {
        await s.close();
    }
});

test('tổng dung lượng các khối vượt maxTotalBytes bị chặn 413', async () => {
    const s = await startServer({ maxTotalBytes: 3000 });
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const split = await zk.splitAndEncryptBytes(new Uint8Array(4000), { chunkSize: 2000 }); // 2 khối ~2017 byte/khối

        const r0 = await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=0`, {
            method: 'PUT',
            headers: auth(derived.authKeyB64),
            body: split.parts[0]
        });
        assert.equal(r0.status, 201);

        // Khối thứ 2 làm tổng dung lượng vượt 3000 byte -> 413
        const r1 = await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=1`, {
            method: 'PUT',
            headers: auth(derived.authKeyB64),
            body: split.parts[1]
        });
        assert.equal(r1.status, 413);
    } finally {
        await s.close();
    }
});

test('sweepExpired dọn sạch cả khối mồ côi (upload dở dang chưa chốt Manifest)', async () => {
    let clock = Date.now();
    const s = await startServer({ now: () => clock, ttlSeconds: 60 });
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const split = await zk.splitAndEncryptBytes(new Uint8Array(1000), { chunkSize: 1000 });

        await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=0`, {
            method: 'PUT',
            headers: auth(derived.authKeyB64),
            body: split.parts[0]
        });
        assert.equal(s.s3.objects.has(`${derived.id}/${split.cipher.blobId}/0.part`), true);

        // Người dùng đóng tab luôn không gọi POST /api/secret; sau khi quá hạn TTL, sweepExpired dọn sạch
        clock += 61_000;
        s.vault.sweepExpired();
        await new Promise((r) => setTimeout(r, 20));

        const cnt = s.vault.db.prepare('SELECT COUNT(*) AS n FROM secret_chunks').get().n;
        assert.equal(cnt, 0);
        assert.equal(s.s3.objects.has(`${derived.id}/${split.cipher.blobId}/0.part`), false);
    } finally {
        await s.close();
    }
});

/* ---------------- Kho đa tệp & cây thư mục (Drive v5 + Optimistic Locking) ---------------- */

test('Kho đa tệp & thư mục (v5): lưu nhiều tệp, chặn xung đột phiên bản (409) và xoá chọn lọc đúng blob bị gỡ', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);

        const f1Bytes = new TextEncoder().encode('Nội dung tệp 1 trong thư mục A');
        const f2Bytes = new TextEncoder().encode('Nội dung tệp 2 trong thư mục B');
        const split1 = await zk.splitAndEncryptBytes(f1Bytes, { chunkSize: 1024 });
        const split2 = await zk.splitAndEncryptBytes(f2Bytes, { chunkSize: 1024 });

        for (const sp of [split1, split2]) {
            const r = await fetch(`${s.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(derived.authKeyB64),
                body: sp.parts[0]
            });
            assert.equal(r.status, 201);
        }

        const initialNodes = [
            { id: 'f_a', type: 'folder', parentId: 'root', name: 'Thư mục A' },
            { id: 'f_b', type: 'folder', parentId: 'f_a', name: 'Thư mục con B' },
            {
                id: 'n_1', type: 'file', parentId: 'f_a', name: 'tep-1.txt', mime: 'text/plain',
                size: split1.size, blobId: split1.cipher.blobId, fileKey: split1.cipher.fileKey,
                noncePrefix: split1.cipher.noncePrefix, chunkSize: 1024, totalChunks: 1
            },
            {
                id: 'n_2', type: 'file', parentId: 'f_b', name: 'tep-2.txt', mime: 'text/plain',
                size: split2.size, blobId: split2.cipher.blobId, fileKey: split2.cipher.fileKey,
                noncePrefix: split2.cipher.noncePrefix, chunkSize: 1024, totalChunks: 1
            }
        ];

        const driveV1 = await zk.encryptDriveManifest({ text: 'Kho dự án chung', nodes: initialNodes }, rootKey);
        const postRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: {
                ...auth(driveV1.authKeyB64),
                'X-ZKV-Blob-Ids': driveV1.blobIds.join(',')
            },
            body: driveV1.container
        });
        assert.equal(postRes.status, 201);
        const postJson = await postRes.json();
        assert.equal(postJson.version, 1);
        assert.equal(postJson.fileCount, 2);

        // GET trả về header X-ZKV-Version: 1
        const getRes = await fetch(`${s.base}/api/secret`, { headers: auth(derived.authKeyB64) });
        assert.equal(getRes.status, 200);
        assert.equal(getRes.headers.get('x-zkv-version'), '1');

        // Xoá "Thư mục con B" (kéo theo xoá tep-2.txt, nhưng giữ lại tep-1.txt)
        const afterDeleteB = initialNodes.filter((n) => n.id !== 'f_b' && n.id !== 'n_2');
        const driveV2 = await zk.encryptDriveManifest({ text: 'Kho dự án chung', nodes: afterDeleteB }, rootKey);

        const putOk = await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: {
                ...auth(driveV2.authKeyB64),
                'X-ZKV-Blob-Ids': driveV2.blobIds.join(','),
                'X-ZKV-If-Version': '1'
            },
            body: driveV2.container
        });
        assert.equal(putOk.status, 200);
        const putJson = await putOk.json();
        assert.equal(putJson.version, 2);

        // Kiểm tra MinIO: khối của tep-1.txt CÒN NGUYÊN, khối của tep-2.txt ĐÃ BỊ XOÁ SẠCH!
        assert.equal(s.s3.objects.has(`${derived.id}/${split1.cipher.blobId}/0.part`), true);
        assert.equal(s.s3.objects.has(`${derived.id}/${split2.cipher.blobId}/0.part`), false);

        // Một tab khác vẫn cầm version cũ (1) cố tình PUT đè -> bị chặn 409 VERSION_CONFLICT!
        const stalePut = await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: {
                ...auth(driveV1.authKeyB64),
                'X-ZKV-Blob-Ids': 'none',
                'X-ZKV-If-Version': '1'
            },
            body: driveV2.container
        });
        assert.equal(stalePut.status, 409);
        const conflictInfo = await stalePut.json();
        assert.equal(conflictInfo.error, 'VERSION_CONFLICT');
        assert.equal(conflictInfo.currentVersion, 2);
        // Và dữ liệu của tep-1.txt không hề bị xoá nhầm khi xung đột!
        assert.equal(s.s3.objects.has(`${derived.id}/${split1.cipher.blobId}/0.part`), true);
    } finally {
        await s.close();
    }
});

test('tạo Kho trống (v5 với X-ZKV-Blob-Ids: none) hoạt động trơn tru', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const emptyDrive = await zk.encryptDriveManifest({ text: '', nodes: [] }, rootKey);

        const postRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: {
                ...auth(emptyDrive.authKeyB64),
                'X-ZKV-Blob-Ids': 'none'
            },
            body: emptyDrive.container
        });
        assert.equal(postRes.status, 201);

        const getRes = await fetch(`${s.base}/api/secret`, { headers: auth(emptyDrive.authKeyB64) });
        assert.equal(getRes.status, 200);
        const opened = await zk.decryptPayload(new Uint8Array(await getRes.arrayBuffer()), rootKey);
        assert.equal(opened.isDrive, true);
        assert.deepEqual(opened.nodes, []);
    } finally {
        await s.close();
    }
});
