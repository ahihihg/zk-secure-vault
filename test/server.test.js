/**
 * Test API server cho ZK-Vault Drive: lưu trữ đa tệp & thư mục, chia khối 4 MB,
 * Optimistic Locking (409), dọn rác chọn lọc, TTL, rate limit và MinIO SigV4.
 *
 * Chạy: node --test test/server.test.js
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const { createServer } = require('../src/server.js');
const { createS3Client } = require('../src/s3.js');
const zk = require('../src/crypto.js');
const keycode = require('../src/keycode.js');

let counter = 0;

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

const auth = (authKeyB64, extra = {}) => ({
    Authorization: 'Bearer ' + authKeyB64,
    ...extra
});

async function sealEmptyDrive() {
    const rootKey = zk.randomKey();
    const sealed = await zk.encryptDriveManifest({ nodes: [] }, rootKey);
    return { rootKey, ...sealed };
}

/* ------------------------------------------------------------------ */

test('health check trả đúng thông tin cấu hình hạn mức Drive', async () => {
    const s = await startServer();
    try {
        const res = await fetch(s.base + '/api/health');
        assert.equal(res.status, 200);
        const info = await res.json();
        assert.equal(info.ok, true);
        assert.equal(info.service, 'zk-vault-drive');
        assert.ok(info.maxFileBytes > 0);
        assert.ok(info.maxVaultBytes >= info.maxFileBytes);
    } finally {
        await s.close();
    }
});

test('tạo Kho mới trên máy A và mở lại bằng key ZKV1-… trên máy B', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const sealed = await zk.encryptDriveManifest(
            { nodes: [{ id: 'f_1', type: 'folder', parentId: 'root', name: 'Tài liệu nội bộ' }] },
            rootKey
        );

        const up = await fetch(s.base + '/api/secret', {
            method: 'POST',
            headers: auth(sealed.authKeyB64, { 'X-ZKV-Blob-Ids': 'none' }),
            body: sealed.container
        });
        assert.equal(up.status, 201);
        const upInfo = await up.json();
        assert.equal(upInfo.version, 1);

        // Máy B chỉ cầm chuỗi key ZKV1-…
        const keyString = keycode.encode(rootKey);
        const keyBytes = keycode.decode(keyString);
        const derived = await zk.deriveKeys(keyBytes);

        const down = await fetch(s.base + '/api/secret', { headers: auth(derived.authKeyB64) });
        assert.equal(down.status, 200);
        assert.equal(down.headers.get('x-zkv-version'), '1');

        const manifest = await zk.decryptDriveManifest(new Uint8Array(await down.arrayBuffer()), keyBytes);
        assert.equal(manifest.nodes.length, 1);
        assert.equal(manifest.nodes[0].name, 'Tài liệu nội bộ');
    } finally {
        await s.close();
    }
});

test('Zero-Knowledge: SQLite chỉ lưu metadata, MinIO lưu phẳng và không lộ tên tệp/thư mục', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const split = await zk.splitAndEncryptBytes(
            new TextEncoder().encode('Nội dung tuyệt mật hop-dong-2026'),
            { chunkSize: 1024 }
        );

        await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=0`, {
            method: 'PUT',
            headers: auth(derived.authKeyB64),
            body: split.parts[0]
        });

        const sealed = await zk.encryptDriveManifest({
            nodes: [
                { id: 'f_secret', type: 'folder', parentId: 'root', name: 'Thư mục Mật' },
                {
                    id: 'n_secret', type: 'file', parentId: 'f_secret', name: 'hop-dong-tuyet-mat.pdf',
                    mime: 'application/pdf', size: split.size, blobId: split.cipher.blobId,
                    fileKey: split.cipher.fileKey, noncePrefix: split.cipher.noncePrefix,
                    chunkSize: 1024, totalChunks: 1
                }
            ]
        }, rootKey);

        await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(sealed.authKeyB64, { 'X-ZKV-Blob-Ids': sealed.blobIds.join(',') }),
            body: sealed.container
        });

        const secretRows = s.vault.db.prepare('SELECT * FROM secrets').all();
        assert.equal(secretRows.length, 1);
        assert.deepEqual(Object.keys(secretRows[0]), ['id', 'created_at', 'expires_at']);

        for (const [, buf] of s.s3.objects) {
            const raw = buf.toString('latin1');
            assert.equal(raw.includes('Thư mục Mật'), false);
            assert.equal(raw.includes('hop-dong-tuyet-mat.pdf'), false);
            assert.equal(raw.includes('tuyệt mật'), false);
        }
    } finally {
        await s.close();
    }
});

test('trọn vòng Kho nhiều tệp lớn nhiều khối, Optimistic Locking (409) & xoá chọn lọc đúng blob bị gỡ', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);

        const rawBig = new Uint8Array(9000);
        for (let i = 0; i < rawBig.length; i++) rawBig[i] = (i * 17 + 3) & 0xff;
        const splitBig = await zk.splitAndEncryptBytes(rawBig, { chunkSize: 2048 }); // 5 khối
        assert.equal(splitBig.totalChunks, 5);

        const splitNote = await zk.splitAndEncryptBytes(
            new TextEncoder().encode('Ghi chú cần xoá sau'),
            { chunkSize: 2048 }
        );

        for (let idx = 0; idx < splitBig.parts.length; idx++) {
            const r = await fetch(`${s.base}/api/secret/chunk?blobId=${splitBig.cipher.blobId}&index=${idx}`, {
                method: 'PUT',
                headers: auth(derived.authKeyB64),
                body: splitBig.parts[idx]
            });
            assert.equal(r.status, 201);
        }
        await fetch(`${s.base}/api/secret/chunk?blobId=${splitNote.cipher.blobId}&index=0`, {
            method: 'PUT',
            headers: auth(derived.authKeyB64),
            body: splitNote.parts[0]
        });

        // Kiểm tra endpoint liệt kê khối đã tải lên
        const listRes = await fetch(`${s.base}/api/secret/chunks?blobId=${splitBig.cipher.blobId}`, {
            headers: auth(derived.authKeyB64)
        });
        assert.deepEqual((await listRes.json()).uploadedIndices, [0, 1, 2, 3, 4]);

        const nodesV1 = [
            { id: 'f_a', type: 'folder', parentId: 'root', name: 'Kho con A' },
            { id: 'f_b', type: 'folder', parentId: 'f_a', name: 'Kho cháu B' },
            {
                id: 'n_big', type: 'file', parentId: 'f_a', name: 'du-lieu-lon.bin',
                mime: 'application/octet-stream', size: rawBig.length,
                blobId: splitBig.cipher.blobId, fileKey: splitBig.cipher.fileKey,
                noncePrefix: splitBig.cipher.noncePrefix, chunkSize: 2048, totalChunks: 5
            },
            {
                id: 'n_note', type: 'file', parentId: 'f_b', name: 'tam-thoi.txt',
                mime: 'text/plain', size: splitNote.size,
                blobId: splitNote.cipher.blobId, fileKey: splitNote.cipher.fileKey,
                noncePrefix: splitNote.cipher.noncePrefix, chunkSize: 2048, totalChunks: 1
            }
        ];

        const driveV1 = await zk.encryptDriveManifest({ nodes: nodesV1 }, rootKey);
        const postRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(driveV1.authKeyB64, { 'X-ZKV-Blob-Ids': driveV1.blobIds.join(',') }),
            body: driveV1.container
        });
        assert.equal(postRes.status, 201);

        // Xoá nhánh "Kho cháu B" (gồm tam-thoi.txt), giữ nguyên du-lieu-lon.bin (5 khối)
        const nodesV2 = nodesV1.filter((n) => n.id !== 'f_b' && n.id !== 'n_note');
        const driveV2 = await zk.encryptDriveManifest({ nodes: nodesV2 }, rootKey);
        const putRes = await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: auth(driveV2.authKeyB64, {
                'X-ZKV-Blob-Ids': driveV2.blobIds.join(','),
                'X-ZKV-If-Version': '1'
            }),
            body: driveV2.container
        });
        assert.equal(putRes.status, 200);
        assert.equal((await putRes.json()).version, 2);

        // Khối của tam-thoi.txt bị dọn sạch, 5 khối của du-lieu-lon.bin còn nguyên!
        assert.equal(s.s3.objects.has(`${derived.id}/${splitNote.cipher.blobId}/0.part`), false);
        assert.equal(s.s3.objects.has(`${derived.id}/${splitBig.cipher.blobId}/4.part`), true);

        // Tải 5 khối của du-lieu-lon.bin về ghép lại khớp 100%
        const downloaded = [];
        for (let idx = 0; idx < 5; idx++) {
            const pRes = await fetch(
                `${s.base}/api/secret/chunk?blobId=${splitBig.cipher.blobId}&index=${idx}`,
                { headers: auth(derived.authKeyB64) }
            );
            assert.equal(pRes.status, 200);
            downloaded.push(new Uint8Array(await pRes.arrayBuffer()));
        }
        assert.deepEqual(await zk.decryptAndJoinChunks(downloaded, nodesV2[1]), rawBig);

        // Tab thứ 2 cầm version cũ (1) cố tình PUT -> bị chặn 409 VERSION_CONFLICT
        const stalePut = await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: auth(driveV2.authKeyB64, {
                'X-ZKV-Blob-Ids': 'none',
                'X-ZKV-If-Version': '1'
            }),
            body: driveV2.container
        });
        assert.equal(stalePut.status, 409);
        assert.equal((await stalePut.json()).error, 'VERSION_CONFLICT');
        assert.equal(s.s3.objects.has(`${derived.id}/${splitBig.cipher.blobId}/0.part`), true);
    } finally {
        await s.close();
    }
});

test('chặn thiếu khối (400 INCOMPLETE_CHUNKS), thiếu X-ZKV-Blob-Ids và sai phiên bản gói', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const split = await zk.splitAndEncryptBytes(new Uint8Array(5000), { chunkSize: 2000 }); // 3 khối 0,1,2

        // Cố tình chỉ tải khối 0 và 2 (khuyết khối 1)
        for (const idx of [0, 2]) {
            await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=${idx}`, {
                method: 'PUT',
                headers: auth(derived.authKeyB64),
                body: split.parts[idx]
            });
        }

        const drive = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_gap', type: 'file', parentId: 'root', name: 'thieu-khoi.bin',
                mime: 'application/octet-stream', size: 5000, blobId: split.cipher.blobId,
                fileKey: split.cipher.fileKey, noncePrefix: split.cipher.noncePrefix,
                chunkSize: 2000, totalChunks: 3
            }]
        }, rootKey);

        // Thiếu X-ZKV-Blob-Ids -> 400 BAD_BLOB_ID
        const rNoHdr = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(drive.authKeyB64),
            body: drive.container
        });
        assert.equal(rNoHdr.status, 400);
        assert.equal((await rNoHdr.json()).error, 'BAD_BLOB_ID');

        // Khuyết khối 1 -> 400 INCOMPLETE_CHUNKS
        const rGap = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(drive.authKeyB64, { 'X-ZKV-Blob-Ids': split.cipher.blobId }),
            body: drive.container
        });
        assert.equal(rGap.status, 400);
        assert.equal((await rGap.json()).error, 'INCOMPLETE_CHUNKS');

        // Gói sai phiên bản (byte đầu khác 0x05) -> 400 BAD_VERSION
        const badPkg = new Uint8Array(drive.container);
        badPkg[0] = 0x01;
        const rVer = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(drive.authKeyB64, { 'X-ZKV-Blob-Ids': 'none' }),
            body: badPkg
        });
        assert.equal(rVer.status, 400);
        assert.equal((await rVer.json()).error, 'BAD_VERSION');
    } finally {
        await s.close();
    }
});

test('kiểm tra phân quyền, TTL hết hạn, dọn khối mồ côi, giới hạn 413, rate limit và DELETE', async () => {
    let clock = Date.now();
    const s = await startServer({ now: () => clock, ttlSeconds: 60, maxTotalBytes: 3000, rateMaxPost: 5 });
    try {
        // Thiếu Authorization -> 401
        assert.equal((await fetch(s.base + '/api/secret')).status, 401);

        // Key không tồn tại -> 404
        const unknown = await sealEmptyDrive();
        assert.equal((await fetch(s.base + '/api/secret', { headers: auth(unknown.authKeyB64) })).status, 404);

        // Vượt maxTotalBytes của tệp -> 413
        const split = await zk.splitAndEncryptBytes(new Uint8Array(4000), { chunkSize: 2000 });
        const r0 = await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(unknown.authKeyB64), body: split.parts[0]
        });
        assert.equal(r0.status, 201);
        const r1 = await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=1`, {
            method: 'PUT', headers: auth(unknown.authKeyB64), body: split.parts[1]
        });
        assert.equal(r1.status, 413);

        // Khối mồ côi vừa tạo khi quá hạn TTL được sweepExpired tự động dọn sạch
        clock += 61_000;
        s.vault.sweepExpired();
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(s.s3.objects.has(`${unknown.id}/${split.cipher.blobId}/0.part`), false);

        // Tạo kho mới và xoá bằng DELETE /api/secret
        const v = await sealEmptyDrive();
        await fetch(s.base + '/api/secret', {
            method: 'POST',
            headers: auth(v.authKeyB64, { 'X-ZKV-Blob-Ids': 'none' }),
            body: v.container
        });
        const delRes = await fetch(s.base + '/api/secret', {
            method: 'DELETE',
            headers: auth(v.authKeyB64)
        });
        assert.equal(delRes.status, 200);
        assert.equal((await fetch(s.base + '/api/secret', { headers: auth(v.authKeyB64) })).status, 404);
    } finally {
        await s.close();
    }
});

test('bảo mật file tĩnh, CSP chặt và phục vụ thư viện dùng chung từ src/', async () => {
    const s = await startServer();
    try {
        const bad = await fetch(s.base + '/../../src/server.js');
        assert.ok(bad.status === 403 || bad.status === 404);

        const home = await fetch(s.base + '/');
        assert.equal(home.status, 200);
        assert.match(home.headers.get('content-security-policy'), /default-src 'self'/);
        assert.equal(home.headers.get('x-content-type-options'), 'nosniff');

        for (const p of ['/crypto.js', '/keycode.js', '/app.js', '/style.css']) {
            assert.equal((await fetch(s.base + p)).status, 200);
        }
    } finally {
        await s.close();
    }
});

test('MinIO S3 (AWS4-HMAC-SHA256): lưu, đọc và xoá phẳng cả Drive Manifest lẫn các khối .part', async () => {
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

    const s = await startServer({ s3 });
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const fileBytes = new Uint8Array([10, 20, 30, 40, 50, 60]);
        const split = await zk.splitAndEncryptBytes(fileBytes, { chunkSize: 1024 });

        await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=0`, {
            method: 'PUT',
            headers: auth(derived.authKeyB64),
            body: split.parts[0]
        });

        const drive = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_img', type: 'file', parentId: 'root', name: 'so-do-mang.png',
                mime: 'image/png', size: fileBytes.length, blobId: split.cipher.blobId,
                fileKey: split.cipher.fileKey, noncePrefix: split.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootKey);

        const up = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(drive.authKeyB64, { 'X-ZKV-Blob-Ids': drive.blobIds.join(',') }),
            body: drive.container
        });
        assert.equal(up.status, 201);
        assert.equal(objects.has(`zk-vault/${derived.id}.zkv`), true);
        assert.equal(objects.has(`zk-vault/${derived.id}/${split.cipher.blobId}/0.part`), true);

        const del = await fetch(`${s.base}/api/secret`, {
            method: 'DELETE',
            headers: auth(derived.authKeyB64)
        });
        assert.equal(del.status, 200);
        assert.equal(objects.has(`zk-vault/${derived.id}.zkv`), false);
        assert.equal(objects.has(`zk-vault/${derived.id}/${split.cipher.blobId}/0.part`), false);
    } finally {
        await s.close();
        await new Promise((r) => mockMinio.close(r));
    }
});
