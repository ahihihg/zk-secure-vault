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
const { EventEmitter } = require('node:events');

const { createServer, ensureMinioReady, validateProductionConfig, attachShutdownHandlers } = require('../src/server.js');
const { createS3Client, validateProductionS3Config } = require('../src/s3.js');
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

const FRAMED_MANIFEST_CONTENT_TYPE = 'application/vnd.zkv.framed+octet-stream';

function packFramedManifest(blobIds, container) {
    const metaBytes = Buffer.from(JSON.stringify({ blobIds }), 'utf8');
    const body = Buffer.from(container);
    const out = Buffer.allocUnsafe(4 + metaBytes.length + body.length);
    out.writeUInt32BE(metaBytes.length, 0);
    metaBytes.copy(out, 4);
    body.copy(out, 4 + metaBytes.length);
    return out;
}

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

test('cấu hình thời gian tự huỷ: mặc định không tự huỷ, hẹn giờ tuỳ chỉnh & PATCH /api/secret/expiry', async () => {
    let clock = Date.now();
    const s = await startServer({ now: () => clock });
    try {
        // 1. Tạo kho kèm 1 tệp không truyền X-ZKV-TTL -> mặc định Không tự huỷ (expiresAt = 0)
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const split = await zk.splitAndEncryptBytes(new TextEncoder().encode('Dữ liệu lưu dài hạn'), { chunkSize: 1024 });

        const putChunkRes = await fetch(`${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=0`, {
            method: 'PUT',
            headers: auth(derived.authKeyB64),
            body: split.parts[0]
        });
        assert.equal(putChunkRes.status, 201);

        const sealed = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_perm', type: 'file', parentId: 'root', name: 'luu-dai-han.txt',
                mime: 'text/plain', size: split.size, blobId: split.cipher.blobId,
                fileKey: split.cipher.fileKey, noncePrefix: split.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootKey);

        const postRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(sealed.authKeyB64, { 'X-ZKV-Blob-Ids': sealed.blobIds.join(',') }),
            body: sealed.container
        });
        assert.equal(postRes.status, 201);
        const postInfo = await postRes.json();
        assert.equal(postInfo.expiresAt, 0);
        assert.equal(postInfo.ttlSeconds, 0);

        // Tua thời gian 365 ngày & chạy sweepExpired -> kho và khối vẫn còn nguyên
        clock += 365 * 86400 * 1000;
        assert.equal(s.vault.sweepExpired(), 0);
        const getAfterYear = await fetch(`${s.base}/api/secret`, { headers: auth(derived.authKeyB64) });
        assert.equal(getAfterYear.status, 200);
        assert.equal(getAfterYear.headers.get('x-zkv-expires'), '0');
        const chunkAfterYear = await fetch(
            `${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=0`,
            { headers: auth(derived.authKeyB64) }
        );
        assert.equal(chunkAfterYear.status, 200);

        // 2. Bật hẹn giờ tự huỷ sau 120 giây qua PATCH /api/secret/expiry
        const patchTimed = await fetch(`${s.base}/api/secret/expiry`, {
            method: 'PATCH',
            headers: auth(derived.authKeyB64, { 'X-ZKV-TTL': '120' })
        });
        assert.equal(patchTimed.status, 200);
        const timedInfo = await patchTimed.json();
        assert.equal(timedInfo.expiresAt, clock + 120_000);

        // PUT bản đồ không truyền X-ZKV-TTL phải giữ nguyên hạn tự huỷ đã cấu hình
        clock += 30_000;
        const putKeepRes = await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: auth(sealed.authKeyB64, {
                'X-ZKV-Blob-Ids': sealed.blobIds.join(','),
                'X-ZKV-If-Version': '1'
            }),
            body: sealed.container
        });
        assert.equal(putKeepRes.status, 200);
        assert.equal((await putKeepRes.json()).expiresAt, timedInfo.expiresAt);

        // 3. Tắt tự huỷ trở lại (X-ZKV-TTL: 0) -> vượt qua mốc 120s ban đầu vẫn sống bình thường
        const patchNever = await fetch(`${s.base}/api/secret/expiry`, {
            method: 'PATCH',
            headers: auth(derived.authKeyB64, { 'X-ZKV-TTL': '0' })
        });
        assert.equal(patchNever.status, 200);
        assert.equal((await patchNever.json()).expiresAt, 0);

        clock += 10 * 86400 * 1000;
        assert.equal(s.vault.sweepExpired(), 0);
        assert.equal((await fetch(`${s.base}/api/secret`, { headers: auth(derived.authKeyB64) })).status, 200);

        // 4. Tạo kho thứ 2 với hẹn giờ tự huỷ 90 giây -> quá 90 giây tự động hết hạn (404 EXPIRED)
        const timedVault = await sealEmptyDrive();
        const postTimed = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(timedVault.authKeyB64, {
                'X-ZKV-Blob-Ids': 'none',
                'X-ZKV-TTL': '90'
            }),
            body: timedVault.container
        });
        assert.equal(postTimed.status, 201);
        assert.equal((await postTimed.json()).expiresAt, clock + 90_000);

        clock += 91_000;
        const expiredRes = await fetch(`${s.base}/api/secret`, { headers: auth(timedVault.authKeyB64) });
        assert.equal(expiredRes.status, 404);
        assert.equal((await expiredRes.json()).error, 'EXPIRED');

        // 5. Chặn giá trị TTL không hợp lệ (< 60s hoặc âm hoặc chữ) -> 400 BAD_TTL
        for (const badTtl of ['30', '-10', 'abc']) {
            const r = await fetch(`${s.base}/api/secret/expiry`, {
                method: 'PATCH',
                headers: auth(derived.authKeyB64, { 'X-ZKV-TTL': badTtl })
            });
            assert.equal(r.status, 400);
            assert.equal((await r.json()).error, 'BAD_TTL');
        }
    } finally {
        await s.close();
    }
});

test('Chia sẻ riêng lẻ 1 tệp Read-Only (0x06): cách ly quyền, Zero-Knowledge, thu hồi & hết hạn độc lập', async () => {
    let clock = Date.now();
    const s = await startServer({ now: () => clock });
    try {
        const rootKey = zk.randomKey();
        const owner = await zk.deriveKeys(rootKey);

        const sharedPlain = new TextEncoder().encode('Nội dung hợp đồng được chia sẻ chỉ đọc');
        const secretPlain = new TextEncoder().encode('Tệp bí mật khác tuyệt đối không được lộ');
        const splitShared = await zk.splitAndEncryptBytes(sharedPlain, { chunkSize: 1024 });
        const splitSecret = await zk.splitAndEncryptBytes(secretPlain, { chunkSize: 1024 });

        for (const sp of [splitShared, splitSecret]) {
            const r = await fetch(`${s.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64),
                body: sp.parts[0]
            });
            assert.equal(r.status, 201);
        }

        const nodes = [
            {
                id: 'n_shared', type: 'file', parentId: 'root', name: 'hop-dong-chia-se.txt',
                mime: 'text/plain', size: splitShared.size, blobId: splitShared.cipher.blobId,
                fileKey: splitShared.cipher.fileKey, noncePrefix: splitShared.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            },
            {
                id: 'n_private', type: 'file', parentId: 'root', name: 'bi-mat-khac.txt',
                mime: 'text/plain', size: splitSecret.size, blobId: splitSecret.cipher.blobId,
                fileKey: splitSecret.cipher.fileKey, noncePrefix: splitSecret.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }
        ];

        const drive = await zk.encryptDriveManifest({ nodes }, rootKey);
        const postVault = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(drive.authKeyB64, { 'X-ZKV-Blob-Ids': drive.blobIds.join(',') }),
            body: drive.container
        });
        assert.equal(postVault.status, 201);

        // 1. Chủ kho tạo liên kết Read-Only chỉ cho n_shared
        const shareKey = zk.randomKey();
        const sealedShare = await zk.encryptShareManifest({
            mode: 'ro',
            nodeId: 'n_shared',
            name: 'hop-dong-chia-se.txt',
            mime: 'text/plain',
            size: splitShared.size,
            blobId: splitShared.cipher.blobId,
            fileKey: splitShared.cipher.fileKey,
            noncePrefix: splitShared.cipher.noncePrefix,
            chunkSize: 1024,
            totalChunks: 1
        }, shareKey);

        const createShareRes = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(owner.authKeyB64, {
                'X-ZKV-Share-Id': sealedShare.shareId,
                'X-ZKV-Blob-Id': splitShared.cipher.blobId,
                'X-ZKV-Share-Mode': 'ro',
                'X-ZKV-TTL': '0'
            }),
            body: sealedShare.container
        });
        assert.equal(createShareRes.status, 201);

        // Zero-Knowledge: MinIO shares/<shareId>.zks không chứa tên tệp rõ
        const storedShareBuf = s.s3.objects.get(`shares/${sealedShare.shareId}.zks`);
        assert.ok(storedShareBuf);
        assert.equal(storedShareBuf.toString('latin1').includes('hop-dong-chia-se.txt'), false);

        // 2. Người nhận chỉ cầm shareKey -> mở GET /api/share & GET /api/share/chunk?index=0
        const recipient = await zk.deriveShareKeys(sealedShare.shareKeyB64);
        const getShareRes = await fetch(`${s.base}/api/share`, {
            headers: auth(recipient.authKeyB64)
        });
        assert.equal(getShareRes.status, 200);
        assert.equal(getShareRes.headers.get('x-zkv-share-mode'), 'ro');
        assert.equal(getShareRes.headers.get('x-zkv-share-expires'), '0');

        const shareMeta = await zk.decryptShareManifest(
            new Uint8Array(await getShareRes.arrayBuffer()),
            sealedShare.shareKeyB64
        );
        assert.equal(shareMeta.name, 'hop-dong-chia-se.txt');

        const chunkRes = await fetch(`${s.base}/api/share/chunk?index=0`, {
            headers: auth(recipient.authKeyB64)
        });
        assert.equal(chunkRes.status, 200);
        const decoded = await zk.decryptAndJoinChunks([new Uint8Array(await chunkRes.arrayBuffer())], shareMeta);
        assert.deepEqual(decoded, sharedPlain);

        // 3. Cách ly quyền nghiêm ngặt: shareAuthKey KHÔNG thể đọc/xoá kho gốc hay đọc tệp khác hay tự thu hồi
        assert.equal((await fetch(`${s.base}/api/secret`, { headers: auth(recipient.authKeyB64) })).status, 404);
        assert.equal((await fetch(`${s.base}/api/secret`, { method: 'DELETE', headers: auth(recipient.authKeyB64) })).status, 404);
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${splitSecret.cipher.blobId}&index=0`, {
                headers: auth(recipient.authKeyB64)
            })).status,
            404
        );
        assert.equal(
            (await fetch(`${s.base}/api/share?shareId=${sealedShare.shareId}`, {
                method: 'DELETE',
                headers: auth(recipient.authKeyB64)
            })).status,
            404
        );

        // 4. Chủ kho liệt kê và thu hồi liên kết -> người nhận bị chặn 404, tệp gốc vẫn còn nguyên
        const listRes = await fetch(`${s.base}/api/shares?blobId=${splitShared.cipher.blobId}`, {
            headers: auth(owner.authKeyB64)
        });
        assert.equal(listRes.status, 200);
        assert.equal((await listRes.json()).shares.length, 1);

        const revokeRes = await fetch(`${s.base}/api/share?shareId=${sealedShare.shareId}`, {
            method: 'DELETE',
            headers: auth(owner.authKeyB64)
        });
        assert.equal(revokeRes.status, 200);
        assert.equal(s.s3.objects.has(`shares/${sealedShare.shareId}.zks`), false);
        assert.equal((await fetch(`${s.base}/api/share`, { headers: auth(recipient.authKeyB64) })).status, 404);
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${splitShared.cipher.blobId}&index=0`, {
                headers: auth(owner.authKeyB64)
            })).status,
            200
        );

        // 5. Liên kết có hẹn giờ tự huỷ độc lập (120s) -> quá hạn báo 404 EXPIRED, kho gốc vẫn sống
        const shareKey2 = zk.randomKey();
        const sealedShare2 = await zk.encryptShareManifest({
            mode: 'ro',
            name: 'hop-dong-chia-se.txt',
            mime: 'text/plain',
            size: splitShared.size,
            blobId: splitShared.cipher.blobId,
            fileKey: splitShared.cipher.fileKey,
            noncePrefix: splitShared.cipher.noncePrefix,
            chunkSize: 1024,
            totalChunks: 1
        }, shareKey2);
        const createTimed = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(owner.authKeyB64, {
                'X-ZKV-Share-Id': sealedShare2.shareId,
                'X-ZKV-Blob-Id': splitShared.cipher.blobId,
                'X-ZKV-TTL': '120'
            }),
            body: sealedShare2.container
        });
        assert.equal(createTimed.status, 201);

        clock += 121_000;
        const recipient2 = await zk.deriveShareKeys(sealedShare2.shareKeyB64);
        const expRes = await fetch(`${s.base}/api/share`, { headers: auth(recipient2.authKeyB64) });
        assert.equal(expRes.status, 404);
        assert.equal((await expRes.json()).error, 'EXPIRED');
        assert.equal((await fetch(`${s.base}/api/secret`, { headers: auth(owner.authKeyB64) })).status, 200);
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
        const csp = home.headers.get('content-security-policy');
        assert.match(csp, /default-src 'self'/);
        assert.match(csp, /img-src 'self' data: blob:/);
        assert.match(csp, /frame-src 'self' blob:/);
        assert.match(csp, /style-src 'self'/);
        assert.match(csp, /script-src 'self'/);
        assert.equal(home.headers.get('x-content-type-options'), 'nosniff');

        for (const p of ['/crypto.js', '/keycode.js', '/zip.js', '/diff.js', '/search.js', '/app.js', '/style.css']) {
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

test('ensureMinioReady: không gọi Docker khi endpoint là S3/R2 từ xa hoặc khi AUTO_START_MINIO=0', async () => {
    const remoteFakeS3 = {
        cfg: { endpoint: 'https://demo-account.r2.cloudflarestorage.com', bucket: 'zk-vault' },
        async ensureBucket() {
            throw new Error('ECONNREFUSED');
        }
    };
    await assert.rejects(
        () => ensureMinioReady(remoteFakeS3),
        (err) => /Không kết nối được S3\/MinIO/.test(err.message) && !/docker/i.test(err.message)
    );

    const prevEnv = process.env.AUTO_START_MINIO;
    process.env.AUTO_START_MINIO = '0';
    try {
        const localFakeS3 = {
            cfg: { endpoint: 'http://127.0.0.1:9000', bucket: 'zk-vault' },
            async ensureBucket() {
                throw new Error('ECONNREFUSED');
            }
        };
        await assert.rejects(
            () => ensureMinioReady(localFakeS3),
            (err) => /Không kết nối được S3\/MinIO/.test(err.message) && !/docker/i.test(err.message)
        );
    } finally {
        if (prevEnv === undefined) delete process.env.AUTO_START_MINIO;
        else process.env.AUTO_START_MINIO = prevEnv;
    }
});

test('Chia sẻ thư mục Read-Only (0x06) + Đồng bộ trực tiếp (PUT /api/share) & Cách ly quyền tuyệt đối', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const owner = await zk.deriveKeys(rootKey);

        const plain1 = new TextEncoder().encode('Nội dung file 1 trong thư mục');
        const plain2 = new TextEncoder().encode('Nội dung file 2 mới đồng bộ thêm');
        const plainPrivate = new TextEncoder().encode('Tệp bí mật nằm ngoài thư mục');

        const split1 = await zk.splitAndEncryptBytes(plain1, { chunkSize: 1024 });
        const split2 = await zk.splitAndEncryptBytes(plain2, { chunkSize: 1024 });
        const splitPrivate = await zk.splitAndEncryptBytes(plainPrivate, { chunkSize: 1024 });

        for (const sp of [split1, splitPrivate]) {
            const putChunk = await fetch(`${s.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64),
                body: sp.parts[0]
            });
            assert.equal(putChunk.status, 201);
        }

        const nodes = [
            { id: 'f_share', type: 'folder', parentId: 'root', name: 'Thư mục chia sẻ' },
            { id: 'f_child', type: 'folder', parentId: 'f_share', name: 'Báo cáo' },
            {
                id: 'n_1', type: 'file', parentId: 'f_child', name: 'file-1.txt',
                mime: 'text/plain', size: split1.size, blobId: split1.cipher.blobId,
                fileKey: split1.cipher.fileKey, noncePrefix: split1.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            },
            {
                id: 'n_priv', type: 'file', parentId: 'root', name: 'ngoai-thu-muc.txt',
                mime: 'text/plain', size: splitPrivate.size, blobId: splitPrivate.cipher.blobId,
                fileKey: splitPrivate.cipher.fileKey, noncePrefix: splitPrivate.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }
        ];

        const shareKey = zk.randomKey();
        const derivedShare = await zk.deriveShareKeys(shareKey);

        const drive1 = await zk.encryptDriveManifest({
            nodes,
            folderShares: [{
                shareId: derivedShare.shareId,
                folderId: 'f_share',
                shareKey: derivedShare.shareKeyB64,
                createdAt: Date.now()
            }]
        }, rootKey);
        const postVault = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(drive1.authKeyB64, { 'X-ZKV-Blob-Ids': drive1.blobIds.join(',') }),
            body: drive1.container
        });
        assert.equal(postVault.status, 201);

        // 1. Tạo liên kết chia sẻ thư mục f_share (chứa 1 tệp + 1 thư mục con)
        const sub1 = zk.buildFolderShareSubtree(nodes, 'f_share');
        const sealed1 = await zk.encryptShareManifest({
            kind: 'folder',
            mode: 'ro',
            rootFolderId: sub1.rootFolderId,
            name: sub1.name,
            nodes: sub1.nodes
        }, shareKey);

        const createRes = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(owner.authKeyB64, {
                'X-ZKV-Share-Id': sealed1.shareId,
                'X-ZKV-Share-Kind': 'folder',
                'X-ZKV-Blob-Ids': sealed1.blobIds.join(','),
                'X-ZKV-Share-Mode': 'ro',
                'X-ZKV-TTL': '0'
            }),
            body: sealed1.container
        });
        assert.equal(createRes.status, 201);

        // 2. Người nhận đọc thư mục chia sẻ & tải file-1.txt
        const get1 = await fetch(`${s.base}/api/share`, { headers: auth(derivedShare.authKeyB64) });
        assert.equal(get1.status, 200);
        assert.equal(get1.headers.get('x-zkv-share-kind'), 'folder');
        assert.equal(get1.headers.get('x-zkv-share-version'), '1');

        const dec1 = await zk.decryptShareManifest(new Uint8Array(await get1.arrayBuffer()), shareKey);
        assert.equal(dec1.kind, 'folder');
        assert.equal(dec1.nodes.length, 2);

        const chunk1Res = await fetch(`${s.base}/api/share/chunk?blobId=${split1.cipher.blobId}&index=0`, {
            headers: auth(derivedShare.authKeyB64)
        });
        assert.equal(chunk1Res.status, 200);
        assert.deepEqual(
            await zk.decryptAndJoinChunks([new Uint8Array(await chunk1Res.arrayBuffer())], dec1.nodes.find((n) => n.id === 'n_1')),
            plain1
        );

        // 3. Cách ly quyền tuyệt đối: không thể đọc blob nằm ngoài thư mục chia sẻ hoặc tự gọi PUT /api/share
        assert.equal(
            (await fetch(`${s.base}/api/share/chunk?blobId=${splitPrivate.cipher.blobId}&index=0`, {
                headers: auth(derivedShare.authKeyB64)
            })).status,
            404
        );
        assert.equal(
            (await fetch(`${s.base}/api/share`, {
                method: 'PUT',
                headers: auth(derivedShare.authKeyB64, {
                    'X-ZKV-Share-Id': sealed1.shareId,
                    'X-ZKV-Share-Kind': 'folder',
                    'X-ZKV-Blob-Ids': 'none'
                }),
                body: sealed1.container
            })).status,
            404
        );

        // 4. Chủ kho tải thêm file-2.txt vào nhánh chia sẻ và đồng bộ PUT /api/share
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${split2.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64),
                body: split2.parts[0]
            })).status,
            201
        );
        const nodes2 = nodes.concat([{
            id: 'n_2', type: 'file', parentId: 'f_child', name: 'file-2.txt',
            mime: 'text/plain', size: split2.size, blobId: split2.cipher.blobId,
            fileKey: split2.cipher.fileKey, noncePrefix: split2.cipher.noncePrefix,
            chunkSize: 1024, totalChunks: 1
        }]);
        const drive2 = await zk.encryptDriveManifest({
            nodes: nodes2,
            folderShares: drive1.folderShares
        }, rootKey);
        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'PUT',
                headers: auth(drive2.authKeyB64, {
                    'X-ZKV-Blob-Ids': drive2.blobIds.join(','),
                    'X-ZKV-If-Version': '1'
                }),
                body: drive2.container
            })).status,
            200
        );

        const sub2 = zk.buildFolderShareSubtree(nodes2, 'f_share');
        const sealed2 = await zk.encryptShareManifest({
            kind: 'folder',
            mode: 'ro',
            rootFolderId: sub2.rootFolderId,
            name: sub2.name,
            nodes: sub2.nodes
        }, shareKey);
        const updateShareRes = await fetch(`${s.base}/api/share`, {
            method: 'PUT',
            headers: auth(owner.authKeyB64, {
                'X-ZKV-Share-Id': sealed2.shareId,
                'X-ZKV-Share-Kind': 'folder',
                'X-ZKV-Blob-Ids': sealed2.blobIds.join(',')
            }),
            body: sealed2.container
        });
        assert.equal(updateShareRes.status, 200);
        assert.equal((await updateShareRes.json()).version, 2);

        // Người nhận dùng lại chính link cũ là thấy cả file-2.txt và tải được khối mới
        const get2 = await fetch(`${s.base}/api/share`, { headers: auth(derivedShare.authKeyB64) });
        assert.equal(get2.status, 200);
        assert.equal(get2.headers.get('x-zkv-share-version'), '2');
        const dec2 = await zk.decryptShareManifest(new Uint8Array(await get2.arrayBuffer()), shareKey);
        assert.equal(dec2.nodes.length, 3);
        const chunk2Res = await fetch(`${s.base}/api/share/chunk?blobId=${split2.cipher.blobId}&index=0`, {
            headers: auth(derivedShare.authKeyB64)
        });
        assert.equal(chunk2Res.status, 200);
        assert.deepEqual(
            await zk.decryptAndJoinChunks([new Uint8Array(await chunk2Res.arrayBuffer())], dec2.nodes.find((n) => n.id === 'n_2')),
            plain2
        );

        // 5. Khi kho không còn tệp nào (chỉ còn thư mục trống), share thư mục KHÔNG bị GC xoá oan
        const onlyEmptyNodes = [
            { id: 'f_share', type: 'folder', parentId: 'root', name: 'Thư mục chia sẻ' },
            { id: 'f_child', type: 'folder', parentId: 'f_share', name: 'Báo cáo' }
        ];
        const driveEmpty = await zk.encryptDriveManifest({
            nodes: onlyEmptyNodes,
            folderShares: drive1.folderShares
        }, rootKey);
        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'PUT',
                headers: auth(driveEmpty.authKeyB64, {
                    'X-ZKV-Blob-Ids': 'none',
                    'X-ZKV-If-Version': '2'
                }),
                body: driveEmpty.container
            })).status,
            200
        );
        const subEmpty = zk.buildFolderShareSubtree(onlyEmptyNodes, 'f_share');
        const sealedEmpty = await zk.encryptShareManifest({
            kind: 'folder',
            mode: 'ro',
            rootFolderId: subEmpty.rootFolderId,
            name: subEmpty.name,
            nodes: subEmpty.nodes
        }, shareKey);
        assert.equal(
            (await fetch(`${s.base}/api/share`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64, {
                    'X-ZKV-Share-Id': sealedEmpty.shareId,
                    'X-ZKV-Share-Kind': 'folder',
                    'X-ZKV-Blob-Ids': 'none'
                }),
                body: sealedEmpty.container
            })).status,
            200
        );
        assert.equal((await fetch(`${s.base}/api/share`, { headers: auth(derivedShare.authKeyB64) })).status, 200);
        assert.equal(
            (await fetch(`${s.base}/api/share/chunk?blobId=${split1.cipher.blobId}&index=0`, {
                headers: auth(derivedShare.authKeyB64)
            })).status,
            404
        );

        // 6. Thu hồi share thư mục -> người nhận bị chặn 404
        assert.equal(
            (await fetch(`${s.base}/api/share?shareId=${sealed1.shareId}`, {
                method: 'DELETE',
                headers: auth(owner.authKeyB64)
            })).status,
            200
        );
        assert.equal((await fetch(`${s.base}/api/share`, { headers: auth(derivedShare.authKeyB64) })).status, 404);
    } finally {
        await s.close();
    }
});

test('Lịch sử phiên bản tệp: giữ sống khối phiên bản cũ, khôi phục không mất lịch sử & GC dọn đúng bản bị xoá', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const owner = await zk.deriveKeys(rootKey);

        const plainV1 = new TextEncoder().encode('Nội dung bản v1');
        const plainV2 = new TextEncoder().encode('Nội dung bản v2 đã sửa');
        const plainV3 = new TextEncoder().encode('Nội dung bản v3 mới nhất');

        const sp1 = await zk.splitAndEncryptBytes(plainV1, { chunkSize: 1024 });
        const sp2 = await zk.splitAndEncryptBytes(plainV2, { chunkSize: 1024 });
        const sp3 = await zk.splitAndEncryptBytes(plainV3, { chunkSize: 1024 });

        // Upload khối v1 và khởi tạo kho
        assert.equal((await fetch(`${s.base}/api/secret/chunk?blobId=${sp1.cipher.blobId}&index=0`, {
            method: 'PUT',
            headers: auth(owner.authKeyB64),
            body: sp1.parts[0]
        })).status, 201);

        let node = {
            id: 'n_hist',
            type: 'file',
            parentId: 'root',
            name: 'ke-hoach.txt',
            mime: 'text/plain',
            size: sp1.size,
            blobId: sp1.cipher.blobId,
            fileKey: sp1.cipher.fileKey,
            noncePrefix: sp1.cipher.noncePrefix,
            chunkSize: 1024,
            totalChunks: 1,
            createdAt: 1000,
            updatedAt: 1000
        };

        const d1 = await zk.encryptDriveManifest({ nodes: [node] }, rootKey);
        assert.equal((await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(d1.authKeyB64, { 'X-ZKV-Blob-Ids': d1.blobIds.join(',') }),
            body: d1.container
        })).status, 201);

        // Upload khối v2 và v3 rồi cập nhật lên v2 -> v3
        for (const sp of [sp2, sp3]) {
            const putChunk = await fetch(`${s.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64),
                body: sp.parts[0]
            });
            assert.equal(putChunk.status, 201);
        }

        // Cập nhật lên v2 rồi v3
        node = zk.pushFileVersionSnapshot(node, {
            mime: 'text/plain', size: sp2.size, blobId: sp2.cipher.blobId,
            fileKey: sp2.cipher.fileKey, noncePrefix: sp2.cipher.noncePrefix,
            chunkSize: 1024, totalChunks: 1, updatedAt: 2000
        });
        node = zk.pushFileVersionSnapshot(node, {
            mime: 'text/plain', size: sp3.size, blobId: sp3.cipher.blobId,
            fileKey: sp3.cipher.fileKey, noncePrefix: sp3.cipher.noncePrefix,
            chunkSize: 1024, totalChunks: 1, updatedAt: 3000
        });
        const d3 = await zk.encryptDriveManifest({ nodes: [node] }, rootKey);
        assert.equal(d3.blobIds.length, 3);
        assert.equal((await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: auth(d3.authKeyB64, {
                'X-ZKV-Blob-Ids': d3.blobIds.join(','),
                'X-ZKV-If-Version': '1'
            }),
            body: d3.container
        })).status, 200);

        // Khôi phục v1 -> thành v4, cả 3 blob vẫn còn trên S3 và đọc giải mã được
        node = zk.restoreFileVersion(node, sp1.cipher.blobId, { now: 4000 });
        const d4 = await zk.encryptDriveManifest({ nodes: [node] }, rootKey);
        assert.equal((await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: auth(d4.authKeyB64, {
                'X-ZKV-Blob-Ids': d4.blobIds.join(','),
                'X-ZKV-If-Version': '2'
            }),
            body: d4.container
        })).status, 200);

        for (const sp of [sp1, sp2, sp3]) {
            assert.equal(s.s3.objects.has(`${owner.id}/${sp.cipher.blobId}/0.part`), true);
        }

        // Xoá v2 khỏi lịch sử -> server chỉ xoá khối của v2, giữ nguyên v1 (active) và v3
        node = zk.deleteFileVersion(node, sp2.cipher.blobId);
        const d5 = await zk.encryptDriveManifest({ nodes: [node] }, rootKey);
        assert.equal(d5.blobIds.length, 2);
        assert.equal((await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: auth(d5.authKeyB64, {
                'X-ZKV-Blob-Ids': d5.blobIds.join(','),
                'X-ZKV-If-Version': '3'
            }),
            body: d5.container
        })).status, 200);

        assert.equal(s.s3.objects.has(`${owner.id}/${sp2.cipher.blobId}/0.part`), false);
        assert.equal(s.s3.objects.has(`${owner.id}/${sp1.cipher.blobId}/0.part`), true);
        assert.equal(s.s3.objects.has(`${owner.id}/${sp3.cipher.blobId}/0.part`), true);

        const chunkV1Res = await fetch(`${s.base}/api/secret/chunk?blobId=${sp1.cipher.blobId}&index=0`, {
            headers: auth(owner.authKeyB64)
        });
        assert.equal(chunkV1Res.status, 200);
        assert.deepEqual(
            await zk.decryptAndJoinChunks([new Uint8Array(await chunkV1Res.arrayBuffer())], node),
            plainV1
        );
    } finally {
        await s.close();
    }
});

test('Hòm nhận tệp Zero-Knowledge (0x07/0x08): gửi ẩn danh nhiều khối, bảo vệ khối chờ, cách ly quyền & thu hồi', async () => {
    let clock = 5_000_000;
    const s = await startServer({ now: () => clock });
    try {
        const rootKey = zk.randomKey();
        const owner = await zk.deriveKeys(rootKey);

        // 1. Chủ kho tạo kho có sẵn 1 tệp + 1 thư mục đích cho Hòm nhận tệp
        const existingBytes = new TextEncoder().encode('Tệp riêng tư của chủ kho');
        const existingSplit = await zk.splitAndEncryptBytes(existingBytes, { chunkSize: 1024 });
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${existingSplit.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64),
                body: existingSplit.parts[0]
            })).status,
            201
        );

        const kp = await zk.generateDropKeyPair();
        const dropToken = zk.randomKey();
        const dropDerived = await zk.deriveDropKeys(dropToken);
        const dropInfoSealed = await zk.encryptDropInfo({
            title: 'Hòm nộp bài tập',
            description: 'Gửi qua kênh mã hoá một chiều',
            pubKey: kp.pubKeyB64,
            createdAt: clock
        }, dropToken);

        const initNodes = [
            { id: 'f_drop', type: 'folder', parentId: 'root', name: 'Bài nộp' },
            {
                id: 'n_priv', type: 'file', parentId: 'root', name: 'rieng-tu.txt',
                mime: 'text/plain', size: existingSplit.size, blobId: existingSplit.cipher.blobId,
                fileKey: existingSplit.cipher.fileKey, noncePrefix: existingSplit.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }
        ];
        const drive0 = await zk.encryptDriveManifest({
            nodes: initNodes,
            folderDrops: [{
                dropId: dropInfoSealed.dropId,
                folderId: 'f_drop',
                dropToken: dropInfoSealed.dropTokenB64,
                pubKey: kp.pubKeyB64,
                privKey: kp.privKeyB64,
                title: 'Hòm nộp bài tập',
                description: 'Gửi qua kênh mã hoá một chiều',
                createdAt: clock
            }]
        }, rootKey);

        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'POST',
                headers: auth(owner.authKeyB64, { 'X-ZKV-Blob-Ids': drive0.blobIds.join(',') }),
                body: drive0.container
            })).status,
            201
        );

        const createDropRes = await fetch(`${s.base}/api/drop`, {
            method: 'POST',
            headers: auth(owner.authKeyB64, {
                'X-ZKV-Drop-Id': dropInfoSealed.dropId,
                'X-ZKV-TTL': '3600',
                'X-ZKV-Drop-Max-Items': '10'
            }),
            body: dropInfoSealed.container
        });
        assert.equal(createDropRes.status, 201);

        const listDrops = await (await fetch(`${s.base}/api/drops`, { headers: auth(owner.authKeyB64) })).json();
        assert.equal(listDrops.drops.length, 1);
        assert.equal(listDrops.drops[0].dropId, dropInfoSealed.dropId);

        // 2. Người gửi mở link #d=... -> lấy thông tin 0x08 & kiểm tra cách ly quyền tuyệt đối
        const getDropRes = await fetch(`${s.base}/api/drop`, { headers: auth(dropDerived.authKeyB64) });
        assert.equal(getDropRes.status, 200);
        assert.equal(getDropRes.headers.get('x-zkv-drop-remaining-items'), '10');
        const openedDropInfo = await zk.decryptDropInfo(new Uint8Array(await getDropRes.arrayBuffer()), dropToken);
        assert.equal(openedDropInfo.title, 'Hòm nộp bài tập');

        assert.equal((await fetch(`${s.base}/api/secret`, { headers: auth(dropDerived.authKeyB64) })).status, 404);
        assert.equal((await fetch(`${s.base}/api/drop/items`, { headers: auth(dropDerived.authKeyB64) })).status, 404);
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${existingSplit.cipher.blobId}&index=0`, {
                headers: auth(dropDerived.authKeyB64)
            })).status,
            404
        );

        // Chặn ghi đè blobId đang thuộc kho chủ
        assert.equal(
            (await fetch(`${s.base}/api/drop/chunk?blobId=${existingSplit.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(dropDerived.authKeyB64),
                body: existingSplit.parts[0]
            })).status,
            409
        );

        // 3. Người gửi tải lên tệp đa khối (2.500 byte = 3 khối) + nộp phong bì 0x07
        const submitBytes1 = new Uint8Array(2500);
        for (let i = 0; i < submitBytes1.length; i++) submitBytes1[i] = (i * 19 + 5) & 0xff;
        const dropSplit1 = await zk.splitAndEncryptBytes(submitBytes1, { chunkSize: 1024 });
        for (let idx = 0; idx < dropSplit1.parts.length; idx++) {
            const cRes = await fetch(`${s.base}/api/drop/chunk?blobId=${dropSplit1.cipher.blobId}&index=${idx}`, {
                method: 'PUT',
                headers: auth(dropDerived.authKeyB64),
                body: dropSplit1.parts[idx]
            });
            assert.equal(cRes.status, 201);
        }

        const env1 = await zk.encryptDropEnvelope({
            name: 'bai-nop-1.bin',
            mime: 'application/octet-stream',
            size: submitBytes1.length,
            blobId: dropSplit1.cipher.blobId,
            fileKey: dropSplit1.cipher.fileKey,
            noncePrefix: dropSplit1.cipher.noncePrefix,
            chunkSize: 1024,
            totalChunks: dropSplit1.parts.length,
            note: 'Sinh viên 01',
            submittedAt: clock
        }, openedDropInfo.pubKey);

        const subRes1 = await fetch(`${s.base}/api/drop/submit`, {
            method: 'POST',
            headers: auth(dropDerived.authKeyB64, { 'X-ZKV-Blob-Id': dropSplit1.cipher.blobId }),
            body: env1.container
        });
        assert.equal(subRes1.status, 201);
        const subJson1 = await subRes1.json();

        assert.equal(
            (await fetch(`${s.base}/api/drop/chunk?blobId=${dropSplit1.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(dropDerived.authKeyB64),
                body: dropSplit1.parts[0]
            })).status,
            409
        );

        // 4. Chủ kho sửa kho (chưa nhập dropSplit1) -> server KHÔNG được xoá nhầm các khối đang chờ của dropSplit1!
        const driveEdit = await zk.encryptDriveManifest({
            nodes: initNodes.concat([{ id: 'f_extra', type: 'folder', parentId: 'root', name: 'Ghi chú thêm' }]),
            folderDrops: drive0.folderDrops
        }, rootKey);
        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64, {
                    'X-ZKV-Blob-Ids': existingSplit.cipher.blobId,
                    'X-ZKV-If-Version': '1'
                }),
                body: driveEdit.container
            })).status,
            200
        );

        // 5. Chủ kho lấy danh sách chờ, giải mã phong bì 0x07, nhập vào Drive Manifest & keepBlob=1
        const itemsRes = await fetch(`${s.base}/api/drop/items`, { headers: auth(owner.authKeyB64) });
        assert.equal(itemsRes.status, 200);
        const itemsJson = await itemsRes.json();
        assert.equal(itemsJson.items.length, 1);
        assert.equal(itemsJson.items[0].itemId, subJson1.itemId);

        const decEnv1 = await zk.decryptDropEnvelope(
            zk.base64UrlToBytes(itemsJson.items[0].envelopeB64),
            kp.privKeyB64,
            kp.pubKeyB64
        );
        assert.equal(decEnv1.name, 'bai-nop-1.bin');
        assert.equal(decEnv1.note, 'Sinh viên 01');

        const driveImported = await zk.encryptDriveManifest({
            nodes: initNodes.concat([{
                id: 'n_drop_1', type: 'file', parentId: 'f_drop', name: decEnv1.name,
                mime: decEnv1.mime, size: decEnv1.size, blobId: decEnv1.blobId,
                fileKey: decEnv1.fileKey, noncePrefix: decEnv1.noncePrefix,
                chunkSize: decEnv1.chunkSize, totalChunks: decEnv1.totalChunks
            }]),
            folderDrops: drive0.folderDrops
        }, rootKey);
        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64, {
                    'X-ZKV-Blob-Ids': driveImported.blobIds.join(','),
                    'X-ZKV-If-Version': '2'
                }),
                body: driveImported.container
            })).status,
            200
        );
        assert.equal(
            (await fetch(`${s.base}/api/drop/item?itemId=${subJson1.itemId}&keepBlob=1`, {
                method: 'DELETE',
                headers: auth(owner.authKeyB64)
            })).status,
            200
        );

        const downloadedParts = [];
        for (let idx = 0; idx < 3; idx++) {
            const pRes = await fetch(`${s.base}/api/secret/chunk?blobId=${decEnv1.blobId}&index=${idx}`, {
                headers: auth(owner.authKeyB64)
            });
            assert.equal(pRes.status, 200);
            downloadedParts.push(new Uint8Array(await pRes.arrayBuffer()));
        }
        const joined1 = await zk.decryptAndJoinChunks(downloadedParts, decEnv1);
        assert.deepEqual(joined1, submitBytes1);

        // 6. Người gửi gửi thêm tệp thứ 2 -> Chủ kho Từ chối (xoá cả khối dữ liệu)
        const submitBytes2 = new TextEncoder().encode('Tệp rác cần từ chối');
        const dropSplit2 = await zk.splitAndEncryptBytes(submitBytes2, { chunkSize: 1024 });
        assert.equal(
            (await fetch(`${s.base}/api/drop/chunk?blobId=${dropSplit2.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(dropDerived.authKeyB64),
                body: dropSplit2.parts[0]
            })).status,
            201
        );
        const env2 = await zk.encryptDropEnvelope({
            name: 'spam.txt', size: submitBytes2.length, blobId: dropSplit2.cipher.blobId,
            fileKey: dropSplit2.cipher.fileKey, noncePrefix: dropSplit2.cipher.noncePrefix,
            chunkSize: 1024, totalChunks: 1
        }, kp.pubKeyB64);
        const subJson2 = await (await fetch(`${s.base}/api/drop/submit`, {
            method: 'POST',
            headers: auth(dropDerived.authKeyB64, { 'X-ZKV-Blob-Id': dropSplit2.cipher.blobId }),
            body: env2.container
        })).json();

        assert.equal(
            (await fetch(`${s.base}/api/drop/item?itemId=${subJson2.itemId}`, {
                method: 'DELETE',
                headers: auth(owner.authKeyB64)
            })).status,
            200
        );
        const chunks2 = await (await fetch(`${s.base}/api/secret/chunks?blobId=${dropSplit2.cipher.blobId}`, {
            headers: auth(owner.authKeyB64)
        })).json();
        assert.deepEqual(chunks2.uploadedIndices, []);

        // 7. Người gửi gửi tệp thứ 3 -> Chủ kho Thu hồi Hòm nhận -> dọn tệp chờ, giữ nguyên tệp 1 đã nhập
        const dropSplit3 = await zk.splitAndEncryptBytes(new TextEncoder().encode('Tệp chờ khi thu hồi'), { chunkSize: 1024 });
        assert.equal(
            (await fetch(`${s.base}/api/drop/chunk?blobId=${dropSplit3.cipher.blobId}&index=0`, {
                method: 'PUT',
                headers: auth(dropDerived.authKeyB64),
                body: dropSplit3.parts[0]
            })).status,
            201
        );
        const env3 = await zk.encryptDropEnvelope({
            name: 'cho-duyet.txt', size: 22, blobId: dropSplit3.cipher.blobId,
            fileKey: dropSplit3.cipher.fileKey, noncePrefix: dropSplit3.cipher.noncePrefix,
            chunkSize: 1024, totalChunks: 1
        }, kp.pubKeyB64);
        await fetch(`${s.base}/api/drop/submit`, {
            method: 'POST',
            headers: auth(dropDerived.authKeyB64, { 'X-ZKV-Blob-Id': dropSplit3.cipher.blobId }),
            body: env3.container
        });

        assert.equal(
            (await fetch(`${s.base}/api/drop?dropId=${dropInfoSealed.dropId}`, {
                method: 'DELETE',
                headers: auth(owner.authKeyB64)
            })).status,
            200
        );
        assert.equal((await fetch(`${s.base}/api/drop`, { headers: auth(dropDerived.authKeyB64) })).status, 404);
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${dropSplit3.cipher.blobId}&index=0`, {
                method: 'GET',
                headers: auth(owner.authKeyB64)
            })).status,
            404
        );
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${decEnv1.blobId}&index=0`, {
                headers: auth(owner.authKeyB64)
            })).status,
            200
        );
    } finally {
        await s.close();
    }
});

test('Quản lý chia sẻ tập trung (DELETE /api/shares) & Vòng đời Thùng rác (giữ khối khi Soft Delete, dọn sạch khi Empty Trash)', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const owner = await zk.deriveKeys(rootKey);

        const f1Bytes = new TextEncoder().encode('Tệp 1');
        const split1 = await zk.splitAndEncryptBytes(f1Bytes, { chunkSize: 1024 });
        const f2Bytes = new TextEncoder().encode('Tệp 2');
        const split2 = await zk.splitAndEncryptBytes(f2Bytes, { chunkSize: 1024 });

        for (const sp of [split1, split2]) {
            assert.equal(
                (await fetch(`${s.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
                    method: 'PUT',
                    headers: auth(owner.authKeyB64),
                    body: sp.parts[0]
                })).status,
                201
            );
        }

        const drive1 = await zk.encryptDriveManifest({
            nodes: [
                { id: 'f_dir', type: 'folder', parentId: 'root', name: 'Thư mục' },
                {
                    id: 'n_1', type: 'file', parentId: 'root', name: 'tep1.txt',
                    mime: 'text/plain', size: split1.size, blobId: split1.cipher.blobId,
                    fileKey: split1.cipher.fileKey, noncePrefix: split1.cipher.noncePrefix,
                    chunkSize: 1024, totalChunks: 1
                },
                {
                    id: 'n_2', type: 'file', parentId: 'f_dir', name: 'tep2.txt',
                    mime: 'text/plain', size: split2.size, blobId: split2.cipher.blobId,
                    fileKey: split2.cipher.fileKey, noncePrefix: split2.cipher.noncePrefix,
                    chunkSize: 1024, totalChunks: 1
                }
            ]
        }, rootKey);
        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'POST',
                headers: auth(owner.authKeyB64, { 'X-ZKV-Blob-Ids': drive1.blobIds.join(',') }),
                body: drive1.container
            })).status,
            201
        );

        const kFile = zk.randomKey();
        const sFile = await zk.encryptShareManifest({
            kind: 'file', mode: 'ro', nodeId: 'n_1', name: 'tep1.txt', mime: 'text/plain',
            size: split1.size, blobId: split1.cipher.blobId, fileKey: split1.cipher.fileKey,
            noncePrefix: split1.cipher.noncePrefix, chunkSize: 1024, totalChunks: 1
        }, kFile);
        assert.equal(
            (await fetch(`${s.base}/api/share`, {
                method: 'POST',
                headers: auth(owner.authKeyB64, {
                    'X-ZKV-Share-Id': sFile.shareId,
                    'X-ZKV-Share-Kind': 'file',
                    'X-ZKV-Blob-Id': split1.cipher.blobId
                }),
                body: sFile.container
            })).status,
            201
        );

        const kDir = zk.randomKey();
        const sDir = await zk.encryptShareManifest({
            kind: 'folder', mode: 'ro', rootFolderId: 'f_dir', name: 'Thư mục',
            nodes: [{
                id: 'n_2', type: 'file', parentId: 'root', name: 'tep2.txt',
                mime: 'text/plain', size: split2.size, blobId: split2.cipher.blobId,
                fileKey: split2.cipher.fileKey, noncePrefix: split2.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, kDir);
        assert.equal(
            (await fetch(`${s.base}/api/share`, {
                method: 'POST',
                headers: auth(owner.authKeyB64, {
                    'X-ZKV-Share-Id': sDir.shareId,
                    'X-ZKV-Share-Kind': 'folder',
                    'X-ZKV-Blob-Ids': split2.cipher.blobId
                }),
                body: sDir.container
            })).status,
            201
        );

        const delAll = await fetch(`${s.base}/api/shares`, {
            method: 'DELETE',
            headers: auth(owner.authKeyB64)
        });
        assert.equal(delAll.status, 200);
        const delJson = await delAll.json();
        assert.equal(delJson.revokedCount, 2);
        const listAfter = await (await fetch(`${s.base}/api/shares`, { headers: auth(owner.authKeyB64) })).json();
        assert.deepEqual(listAfter.shares, []);

        const driveTrashed = await zk.encryptDriveManifest({
            nodes: [
                { id: 'f_dir', type: 'folder', parentId: 'root', name: 'Thư mục' },
                {
                    id: 'n_2', type: 'file', parentId: 'f_dir', name: 'tep2.txt',
                    mime: 'text/plain', size: split2.size, blobId: split2.cipher.blobId,
                    fileKey: split2.cipher.fileKey, noncePrefix: split2.cipher.noncePrefix,
                    chunkSize: 1024, totalChunks: 1
                }
            ],
            trash: [{
                id: 't_1',
                deletedAt: 1000,
                purgeAt: 9_999_999_999,
                originalParentId: 'root',
                originalPath: 'Kho gốc',
                rootNodeId: 'n_1',
                nodes: [{
                    id: 'n_1', type: 'file', parentId: 'root', name: 'tep1.txt',
                    mime: 'text/plain', size: split1.size, blobId: split1.cipher.blobId,
                    fileKey: split1.cipher.fileKey, noncePrefix: split1.cipher.noncePrefix,
                    chunkSize: 1024, totalChunks: 1
                }]
            }]
        }, rootKey);
        assert.equal(driveTrashed.blobIds.length, 2);
        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64, {
                    'X-ZKV-Blob-Ids': driveTrashed.blobIds.join(','),
                    'X-ZKV-If-Version': '1'
                }),
                body: driveTrashed.container
            })).status,
            200
        );
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${split1.cipher.blobId}&index=0`, {
                headers: auth(owner.authKeyB64)
            })).status,
            200
        );

        const driveEmptied = await zk.encryptDriveManifest({
            nodes: [
                { id: 'f_dir', type: 'folder', parentId: 'root', name: 'Thư mục' },
                {
                    id: 'n_2', type: 'file', parentId: 'f_dir', name: 'tep2.txt',
                    mime: 'text/plain', size: split2.size, blobId: split2.cipher.blobId,
                    fileKey: split2.cipher.fileKey, noncePrefix: split2.cipher.noncePrefix,
                    chunkSize: 1024, totalChunks: 1
                }
            ],
            trash: []
        }, rootKey);
        assert.equal(driveEmptied.blobIds.length, 1);
        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'PUT',
                headers: auth(owner.authKeyB64, {
                    'X-ZKV-Blob-Ids': driveEmptied.blobIds.join(','),
                    'X-ZKV-If-Version': '2'
                }),
                body: driveEmptied.container
            })).status,
            200
        );
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${split1.cipher.blobId}&index=0`, {
                headers: auth(owner.authKeyB64)
            })).status,
            404
        );
    } finally {
        await s.close();
    }
});

test('Hardening audit: HEAD tĩnh, URL lỗi mã hoá 400, PATCH expiry không gia hạn khối mồ côi & TRUST_PROXY', async () => {
    let clock = 2_000_000;
    const s = await startServer({ now: () => clock });
    try {
        const headRes = await fetch(s.base + '/', { method: 'HEAD' });
        assert.equal(headRes.status, 200);
        assert.ok(Number(headRes.headers.get('content-length')) > 0);
        assert.equal((await headRes.text()).length, 0);

        const badUri = await fetch(s.base + '/%E0%A4%A');
        assert.equal(badUri.status, 400);

        const rootKey = zk.randomKey();
        const owner = await zk.deriveKeys(rootKey);
        const committedSplit = await zk.splitAndEncryptBytes(new TextEncoder().encode('Đã gắn'), { chunkSize: 1024 });
        const orphanSplit = await zk.splitAndEncryptBytes(new TextEncoder().encode('Tải dở'), { chunkSize: 1024 });

        for (const sp of [committedSplit, orphanSplit]) {
            assert.equal(
                (await fetch(`${s.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
                    method: 'PUT',
                    headers: auth(owner.authKeyB64),
                    body: sp.parts[0]
                })).status,
                201
            );
        }

        const drive = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_c', type: 'file', parentId: 'root', name: 'attached.txt',
                mime: 'text/plain', size: committedSplit.size, blobId: committedSplit.cipher.blobId,
                fileKey: committedSplit.cipher.fileKey, noncePrefix: committedSplit.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootKey);
        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'POST',
                headers: auth(owner.authKeyB64, {
                    'X-ZKV-Blob-Ids': committedSplit.cipher.blobId,
                    'X-ZKV-TTL': '3600'
                }),
                body: drive.container
            })).status,
            201
        );

        assert.equal(
            (await fetch(`${s.base}/api/secret/expiry`, {
                method: 'PATCH',
                headers: auth(owner.authKeyB64, { 'X-ZKV-TTL': '0' })
            })).status,
            200
        );

        clock += 25 * 3600 * 1000;
        s.vault.sweepExpired();
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${orphanSplit.cipher.blobId}&index=0`, {
                headers: auth(owner.authKeyB64)
            })).status,
            404
        );
        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${committedSplit.cipher.blobId}&index=0`, {
                headers: auth(owner.authKeyB64)
            })).status,
            200
        );
    } finally {
        await s.close();
    }

    const sProxy = await startServer({ trustProxy: true, rateMaxPost: 1 });
    try {
        const res1 = await fetch(`${sProxy.base}/api/secret`, {
            method: 'POST',
            headers: { 'X-Forwarded-For': '203.0.113.10' }
        });
        assert.equal(res1.status, 401);
        const res2 = await fetch(`${sProxy.base}/api/secret`, {
            method: 'POST',
            headers: { 'X-Forwarded-For': '203.0.113.10' }
        });
        assert.equal(res2.status, 429);
        const resOtherIp = await fetch(`${sProxy.base}/api/secret`, {
            method: 'POST',
            headers: { 'X-Forwarded-For': '203.0.113.20' }
        });
        assert.equal(resOtherIp.status, 401);
    } finally {
        await sProxy.close();
    }
});

test('P0.1 framed manifest: vượt ngưỡng header 16 KB (600 blob), share file/folder và kiểm tra frame lỗi', async () => {
    const s = await startServer({ rateMaxChunkPut: 2000 });
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);

        const folderId = 'f_600';
        const nodes = [
            { id: folderId, type: 'folder', parentId: 'root', name: 'Thư mục lớn', createdAt: 1000, updatedAt: 1000 }
        ];
        const uploadedFiles = [];

        // Tạo và tải lên 600 tệp nhỏ theo lô song song để vượt ngưỡng header 16 KB (~19.8 KB)
        for (let i = 0; i < 600; i++) {
            const split = await zk.splitAndEncryptBytes(Buffer.from('f-' + i), { chunkSize: 1024 });
            uploadedFiles.push({ idx: i, split });
            nodes.push({
                id: 'n_' + i,
                type: 'file',
                parentId: folderId,
                name: `tep-${i}.txt`,
                mime: 'text/plain',
                size: split.size,
                blobId: split.cipher.blobId,
                fileKey: split.cipher.fileKey,
                noncePrefix: split.cipher.noncePrefix,
                chunkSize: 1024,
                totalChunks: 1,
                createdAt: 1000 + i,
                updatedAt: 1000 + i
            });
        }

        for (let start = 0; start < uploadedFiles.length; start += 50) {
            const batch = uploadedFiles.slice(start, start + 50);
            await Promise.all(batch.map(async ({ split }) => {
                const putChunkRes = await fetch(
                    `${s.base}/api/secret/chunk?blobId=${split.cipher.blobId}&index=0`,
                    {
                        method: 'PUT',
                        headers: auth(derived.authKeyB64),
                        body: split.parts[0]
                    }
                );
                assert.equal(putChunkRes.status, 201);
            }));
        }

        const drive600 = await zk.encryptDriveManifest({ nodes }, rootKey);
        assert.equal(drive600.blobIds.length, 600);

        // 1) Gửi qua header X-ZKV-Blob-Ids cũ (~19.8 KB) -> Node HTTP parser chặn 431 hoặc ngắt kết nối
        let legacyBlocked = false;
        try {
            const legacyRes = await fetch(`${s.base}/api/secret`, {
                method: 'POST',
                headers: auth(drive600.authKeyB64, {
                    'X-ZKV-Blob-Ids': drive600.blobIds.join(',')
                }),
                body: drive600.container
            });
            legacyBlocked = legacyRes.status === 431;
        } catch {
            legacyBlocked = true;
        }
        assert.equal(legacyBlocked, true);

        // 2) Gửi qua framed body -> POST /api/secret thành công 201, S3 chỉ giữ đúng gói 0x05
        const postRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(drive600.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
            body: packFramedManifest(drive600.blobIds, drive600.container)
        });
        assert.equal(postRes.status, 201);
        const postJson = await postRes.json();
        assert.equal(postJson.fileCount, 600);
        assert.equal(postJson.manifestSize, drive600.container.length);

        const storedZkv = await s.s3.getObject(`${drive600.id}.zkv`);
        assert.ok(storedZkv);
        assert.equal(storedZkv[0], zk.VERSION_DRIVE);
        assert.equal(storedZkv.length, drive600.container.length);

        const getRes = await fetch(`${s.base}/api/secret`, { headers: auth(drive600.authKeyB64) });
        assert.equal(getRes.status, 200);
        const decrypted600 = await zk.decryptDriveManifest(new Uint8Array(await getRes.arrayBuffer()), rootKey);
        assert.equal(decrypted600.blobIds.length, 600);
        assert.equal(decrypted600.nodes.length, 601);

        // 3) PUT /api/secret (framed) bỏ bớt 1 tệp -> còn 599, dọn đúng blob bị gỡ trên S3
        const removedBlobId = uploadedFiles[0].split.cipher.blobId;
        const nodes599 = nodes.filter((n) => n.id !== 'n_0');
        const drive599 = await zk.encryptDriveManifest({ nodes: nodes599 }, rootKey);
        assert.equal(drive599.blobIds.length, 599);

        const putRes = await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: auth(drive599.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-If-Version': '1'
            }),
            body: packFramedManifest(drive599.blobIds, drive599.container)
        });
        assert.equal(putRes.status, 200);
        const putJson = await putRes.json();
        assert.equal(putJson.version, 2);
        assert.equal(putJson.fileCount, 599);
        assert.equal(s.s3.objects.has(`${drive599.id}/${removedBlobId}/0.part`), false);
        assert.equal(s.s3.objects.has(`${drive599.id}/${uploadedFiles[1].split.cipher.blobId}/0.part`), true);

        // 4) POST & PUT /api/share (framed) cho thư mục chứa toàn bộ 599 tệp
        const folderShareKey = zk.randomKey();
        const subtree599 = zk.buildFolderShareSubtree(nodes599, folderId);
        const sealedFolder599 = await zk.encryptShareManifest({
            kind: 'folder',
            mode: 'ro',
            rootFolderId: subtree599.rootFolderId,
            name: subtree599.name,
            nodes: subtree599.nodes,
            updatedAt: Date.now()
        }, folderShareKey);
        assert.equal(sealedFolder599.blobIds.length, 599);

        const postFolderShare = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(drive599.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-Share-Id': sealedFolder599.shareId,
                'X-ZKV-Share-Kind': 'folder',
                'X-ZKV-Share-Mode': 'ro'
            }),
            body: packFramedManifest(sealedFolder599.blobIds, sealedFolder599.container)
        });
        assert.equal(postFolderShare.status, 201);

        const storedZks = await s.s3.getObject(`shares/${sealedFolder599.shareId}.zks`);
        assert.ok(storedZks);
        assert.equal(storedZks[0], zk.VERSION_SHARE);
        assert.equal(storedZks.length, sealedFolder599.container.length);

        const getFolderShare = await fetch(`${s.base}/api/share`, {
            headers: auth(sealedFolder599.authKeyB64)
        });
        assert.equal(getFolderShare.status, 200);
        const openedFolder = await zk.decryptShareManifest(
            new Uint8Array(await getFolderShare.arrayBuffer()),
            folderShareKey
        );
        assert.equal(openedFolder.kind, 'folder');
        assert.equal(openedFolder.blobIds.length, 599);

        // Đồng bộ PUT /api/share (framed) với 598 tệp
        const nodes598 = nodes599.filter((n) => n.id !== 'n_1');
        const subtree598 = zk.buildFolderShareSubtree(nodes598, folderId);
        const sealedFolder598 = await zk.encryptShareManifest({
            kind: 'folder',
            mode: 'ro',
            rootFolderId: subtree598.rootFolderId,
            name: subtree598.name,
            nodes: subtree598.nodes,
            updatedAt: Date.now()
        }, folderShareKey);
        const putFolderShare = await fetch(`${s.base}/api/share`, {
            method: 'PUT',
            headers: auth(drive599.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-Share-Id': sealedFolder598.shareId,
                'X-ZKV-Share-Kind': 'folder'
            }),
            body: packFramedManifest(sealedFolder598.blobIds, sealedFolder598.container)
        });
        assert.equal(putFolderShare.status, 200);
        assert.equal((await putFolderShare.json()).version, 2);

        // 5) POST /api/share (framed) cho file đơn lẻ: đúng 1 blobId thành công; 0 hoặc 2 bị chặn 400 BAD_BLOB_ID
        const fileNode = nodes599.find((n) => n.id === 'n_1');
        const fileShareKey = zk.randomKey();
        const sealedFileShare = await zk.encryptShareManifest({
            kind: 'file',
            mode: 'ro',
            nodeId: fileNode.id,
            name: fileNode.name,
            mime: fileNode.mime,
            size: fileNode.size,
            blobId: fileNode.blobId,
            fileKey: fileNode.fileKey,
            noncePrefix: fileNode.noncePrefix,
            chunkSize: fileNode.chunkSize,
            totalChunks: fileNode.totalChunks,
            updatedAt: Date.now()
        }, fileShareKey);

        const badFileShare0 = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(drive599.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-Share-Id': sealedFileShare.shareId,
                'X-ZKV-Share-Kind': 'file'
            }),
            body: packFramedManifest([], sealedFileShare.container)
        });
        assert.equal(badFileShare0.status, 400);
        assert.equal((await badFileShare0.json()).error, 'BAD_BLOB_ID');

        const badFileShare2 = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(drive599.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-Share-Id': sealedFileShare.shareId,
                'X-ZKV-Share-Kind': 'file'
            }),
            body: packFramedManifest([fileNode.blobId, uploadedFiles[2].split.cipher.blobId], sealedFileShare.container)
        });
        assert.equal(badFileShare2.status, 400);
        assert.equal((await badFileShare2.json()).error, 'BAD_BLOB_ID');

        const okFileShare = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(drive599.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-Share-Id': sealedFileShare.shareId,
                'X-ZKV-Share-Kind': 'file'
            }),
            body: packFramedManifest([fileNode.blobId], sealedFileShare.container)
        });
        assert.equal(okFileShare.status, 201);

        // 6) Kiểm tra validation các trường hợp framed body bị hỏng / sai cấu trúc
        const badFrames = [
            { body: Buffer.from([1, 2]), expectedStatus: 400, expectedCode: 'BAD_CONTAINER' },
            { body: Buffer.from([0, 0, 0, 0, 0x05]), expectedStatus: 400, expectedCode: 'BAD_CONTAINER' },
            { body: Buffer.from([0, 0, 0, 50, 0x7b, 0x7d]), expectedStatus: 400, expectedCode: 'BAD_CONTAINER' },
            {
                body: (() => {
                    const meta = Buffer.from('{bad-json', 'utf8');
                    const out = Buffer.alloc(4 + meta.length + 32);
                    out.writeUInt32BE(meta.length, 0);
                    meta.copy(out, 4);
                    return out;
                })(),
                expectedStatus: 400,
                expectedCode: 'BAD_CONTAINER'
            },
            {
                body: (() => {
                    const meta = Buffer.from('[]', 'utf8');
                    const out = Buffer.alloc(4 + meta.length + 32);
                    out.writeUInt32BE(meta.length, 0);
                    meta.copy(out, 4);
                    return out;
                })(),
                expectedStatus: 400,
                expectedCode: 'BAD_CONTAINER'
            },
            {
                body: (() => {
                    const meta = Buffer.from(JSON.stringify({ blobIds: 'not-array' }), 'utf8');
                    const out = Buffer.alloc(4 + meta.length + 32);
                    out.writeUInt32BE(meta.length, 0);
                    meta.copy(out, 4);
                    return out;
                })(),
                expectedStatus: 400,
                expectedCode: 'BAD_BLOB_ID'
            },
            {
                body: packFramedManifest(['not-a-valid-hex-id'], drive599.container),
                expectedStatus: 400,
                expectedCode: 'BAD_BLOB_ID'
            }
        ];

        const emptyOther = await sealEmptyDrive();
        for (const tc of badFrames) {
            const res = await fetch(`${s.base}/api/secret`, {
                method: 'POST',
                headers: auth(emptyOther.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
                body: tc.body
            });
            assert.equal(res.status, tc.expectedStatus);
            assert.equal((await res.json()).error, tc.expectedCode);
        }

        // Gói framed hợp lệ nhưng phiên bản container bên trong sai (0x01)
        const badDrivePkg = new Uint8Array(emptyOther.container);
        badDrivePkg[0] = 0x01;
        const badVerSecret = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(emptyOther.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
            body: packFramedManifest([], badDrivePkg)
        });
        assert.equal(badVerSecret.status, 400);
        assert.equal((await badVerSecret.json()).error, 'BAD_VERSION');

        const badSharePkg = new Uint8Array(sealedFileShare.container);
        badSharePkg[0] = 0x01;
        const badVerShare = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(drive599.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-Share-Id': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                'X-ZKV-Share-Kind': 'folder'
            }),
            body: packFramedManifest([], badSharePkg)
        });
        assert.equal(badVerShare.status, 400);
        assert.equal((await badVerShare.json()).error, 'BAD_SHARE_CONTAINER');
    } finally {
        await s.close();
    }

    // Kiểm tra TOO_MANY_FILES trong framed metadata & PAYLOAD_TOO_LARGE khi manifest vượt maxBytes
    const sLimited = await startServer({ maxFilesPerVault: 2, maxBytes: 64 });
    try {
        const other = await sealEmptyDrive();
        const tooManyRes = await fetch(`${sLimited.base}/api/secret`, {
            method: 'POST',
            headers: auth(other.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
            body: packFramedManifest(
                [
                    '11111111111111111111111111111111',
                    '22222222222222222222222222222222',
                    '33333333333333333333333333333333'
                ],
                other.container
            )
        });
        assert.equal(tooManyRes.status, 400);
        assert.equal((await tooManyRes.json()).error, 'TOO_MANY_FILES');

        const oversizedManifest = Buffer.alloc(100, 0x05);
        const tooLargeRes = await fetch(`${sLimited.base}/api/secret`, {
            method: 'POST',
            headers: auth(other.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
            body: packFramedManifest([], oversizedManifest)
        });
        assert.equal(tooLargeRes.status, 413);
        assert.equal((await tooLargeRes.json()).error, 'PAYLOAD_TOO_LARGE');
    } finally {
        await sLimited.close();
    }
});

test('P0.2 hạn mức toàn hệ thống (507), trần khối mồ côi, quota byte/IP và chống spam Hòm nhận tệp', async () => {
    // 1) Global Storage Quota (507 STORAGE_FULL) + tự động dọn khối hết hạn trước khi từ chối
    let clock = 1_700_000_000_000;
    const sGlobal = await startServer({
        now: () => clock,
        maxTotalBytes: 200,
        maxVaultBytes: 200,
        maxGlobalBytes: 260,
        maxGlobalOrphanBytes: 260,
        orphanChunkTtlSeconds: 60,
        rateMaxUploadBytes: 0
    });
    try {
        const k1 = await zk.deriveKeys(zk.randomKey());
        const k2 = await zk.deriveKeys(zk.randomKey());
        const k3 = await zk.deriveKeys(zk.randomKey());
        const p1 = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 1024 }); // ~117 B
        const p2 = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 1024 }); // ~117 B
        const p3 = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 1024 }); // ~117 B

        const up1 = await fetch(`${sGlobal.base}/api/secret/chunk?blobId=${p1.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(k1.authKeyB64), body: p1.parts[0]
        });
        assert.equal(up1.status, 201);

        const up2 = await fetch(`${sGlobal.base}/api/secret/chunk?blobId=${p2.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(k2.authKeyB64), body: p2.parts[0]
        });
        assert.equal(up2.status, 201);

        // 117 + 117 + 117 = 351 > 260 -> chặn ngay 507 STORAGE_FULL dù là kho khác hoàn toàn
        const up3Blocked = await fetch(`${sGlobal.base}/api/secret/chunk?blobId=${p3.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(k3.authKeyB64), body: p3.parts[0]
        });
        assert.equal(up3Blocked.status, 507);
        assert.equal((await up3Blocked.json()).error, 'STORAGE_FULL');

        // Hết hạn 60s -> lần upload mới tự gọi sweepExpired() dọn chỗ và cho phép lưu tiếp
        clock += 61_000;
        const up3Recovered = await fetch(`${sGlobal.base}/api/secret/chunk?blobId=${p3.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(k3.authKeyB64), body: p3.parts[0]
        });
        assert.equal(up3Recovered.status, 201);
    } finally {
        await sGlobal.close();
    }

    // 2) Global Orphan Quota (maxGlobalOrphanBytes): kho đã commit không chiếm quota mồ côi, nhưng rác vô danh bị chặn ở trần orphan
    const sOrphan = await startServer({
        maxTotalBytes: 300,
        maxVaultBytes: 300,
        maxGlobalBytes: 1000,
        maxGlobalOrphanBytes: 180,
        rateMaxUploadBytes: 0
    });
    try {
        const rootOwner = zk.randomKey();
        const owner = await zk.deriveKeys(rootOwner);
        const committedSplit = await zk.splitAndEncryptBytes(new Uint8Array(120), { chunkSize: 1024 }); // ~137 B
        assert.equal(
            (await fetch(`${sOrphan.base}/api/secret/chunk?blobId=${committedSplit.cipher.blobId}&index=0`, {
                method: 'PUT', headers: auth(owner.authKeyB64), body: committedSplit.parts[0]
            })).status,
            201
        );
        const drive = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_com', type: 'file', parentId: 'root', name: 'com.bin',
                mime: 'application/octet-stream', size: committedSplit.size, blobId: committedSplit.cipher.blobId,
                fileKey: committedSplit.cipher.fileKey, noncePrefix: committedSplit.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootOwner);
        assert.equal(
            (await fetch(`${sOrphan.base}/api/secret`, {
                method: 'POST',
                headers: auth(owner.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
                body: packFramedManifest(drive.blobIds, drive.container)
            })).status,
            201
        );

        // Sau khi commit, orphan = 0 B -> anon1 (~137 B <= 180 B) tải lên được
        const anon1 = await zk.deriveKeys(zk.randomKey());
        const anon2 = await zk.deriveKeys(zk.randomKey());
        const a1 = await zk.splitAndEncryptBytes(new Uint8Array(120), { chunkSize: 1024 });
        const a2 = await zk.splitAndEncryptBytes(new Uint8Array(120), { chunkSize: 1024 });

        assert.equal(
            (await fetch(`${sOrphan.base}/api/secret/chunk?blobId=${a1.cipher.blobId}&index=0`, {
                method: 'PUT', headers: auth(anon1.authKeyB64), body: a1.parts[0]
            })).status,
            201
        );
        // anon2 sẽ đẩy orphan lên 274 B > 180 B -> 507 STORAGE_FULL (dù global 411 < 1000)
        const resAnon2 = await fetch(`${sOrphan.base}/api/secret/chunk?blobId=${a2.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(anon2.authKeyB64), body: a2.parts[0]
        });
        assert.equal(resAnon2.status, 507);
        assert.equal((await resAnon2.json()).error, 'STORAGE_FULL');
    } finally {
        await sOrphan.close();
    }

    // 3) Giữ chỗ In-Flight đồng thời: 4 request PUT song song vào S3 chậm không thể vượt trần maxGlobalBytes
    const baseMemS3 = createMemoryS3();
    const slowS3 = {
        ...baseMemS3,
        async putObject(key, data) {
            await new Promise((r) => setTimeout(r, 40));
            return baseMemS3.putObject(key, data);
        }
    };
    const sConcurrent = await startServer({
        s3: slowS3,
        maxTotalBytes: 300,
        maxVaultBytes: 300,
        maxGlobalBytes: 250,
        maxGlobalOrphanBytes: 250,
        rateMaxUploadBytes: 0
    });
    try {
        const bursts = await Promise.all([0, 1, 2, 3].map(async () => {
            const k = await zk.deriveKeys(zk.randomKey());
            const sp = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 1024 }); // ~117 B
            return fetch(`${sConcurrent.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
                method: 'PUT', headers: auth(k.authKeyB64), body: sp.parts[0]
            });
        }));
        const statuses = bursts.map((r) => r.status).sort();
        // 2 request thành công (234 B <= 250 B), 2 request còn lại bị chặn 507 (không burst vượt trần)
        assert.deepEqual(statuses, [201, 201, 507, 507]);
    } finally {
        await sConcurrent.close();
    }

    // 4) Hạn mức byte tải lên theo IP / cửa sổ thời gian (429 UPLOAD_QUOTA_EXCEEDED)
    let ipClock = 1_700_000_000_000;
    const sIpQuota = await startServer({
        now: () => ipClock,
        maxTotalBytes: 1000,
        maxVaultBytes: 1000,
        maxGlobalBytes: 10000,
        rateMaxUploadBytes: 250,
        uploadByteWindowMs: 60_000
    });
    try {
        const k = await zk.deriveKeys(zk.randomKey());
        const b1 = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 1024 }); // ~117 B
        const b2 = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 1024 }); // ~117 B
        const b3 = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 1024 }); // ~117 B

        assert.equal((await fetch(`${sIpQuota.base}/api/secret/chunk?blobId=${b1.cipher.blobId}&index=0`, { method: 'PUT', headers: auth(k.authKeyB64), body: b1.parts[0] })).status, 201);
        assert.equal((await fetch(`${sIpQuota.base}/api/secret/chunk?blobId=${b2.cipher.blobId}&index=0`, { method: 'PUT', headers: auth(k.authKeyB64), body: b2.parts[0] })).status, 201);
        const r3 = await fetch(`${sIpQuota.base}/api/secret/chunk?blobId=${b3.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(k.authKeyB64), body: b3.parts[0]
        });
        assert.equal(r3.status, 429);
        assert.equal((await r3.json()).error, 'UPLOAD_QUOTA_EXCEEDED');

        ipClock += 61_000;
        const r3After = await fetch(`${sIpQuota.base}/api/secret/chunk?blobId=${b3.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(k.authKeyB64), body: b3.parts[0]
        });
        assert.equal(r3After.status, 201);
    } finally {
        await sIpQuota.close();
    }

    // 5) Bảo vệ Hòm nhận tệp (#d=...): đếm cả drop_blobs chưa submit, chặn spam song song, giới hạn dung lượng Drop Box và dọn sớm dropOrphanTtlSeconds
    let dropClock = 1_700_000_000_000;
    const sDrop = await startServer({
        now: () => dropClock,
        maxTotalBytes: 400,
        maxVaultBytes: 1000,
        maxDropBytes: 350,
        maxDropUnsubmittedBlobs: 2,
        dropOrphanTtlSeconds: 120,
        orphanChunkTtlSeconds: 86400,
        rateMaxUploadBytes: 0
    });
    try {
        const rootKey = zk.randomKey();
        const owner = await zk.deriveKeys(rootKey);
        const ownerDrive = await zk.encryptDriveManifest({ nodes: [] }, rootKey);
        assert.equal(
            (await fetch(`${sDrop.base}/api/secret`, {
                method: 'POST',
                headers: auth(owner.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
                body: packFramedManifest(ownerDrive.blobIds, ownerDrive.container)
            })).status,
            201
        );

        const dropToken = zk.randomKey();
        const dropDerived = await zk.deriveDropKeys(dropToken);
        const kp = await zk.generateDropKeyPair();
        const dropInfo = await zk.encryptDropInfo({
            title: 'Drop chống spam',
            description: '',
            pubKey: kp.pubKeyB64,
            createdAt: dropClock
        }, dropToken);
        assert.equal(
            (await fetch(`${sDrop.base}/api/drop`, {
                method: 'POST',
                headers: auth(owner.authKeyB64, {
                    'X-ZKV-Drop-Id': dropInfo.dropId,
                    'X-ZKV-Drop-Max-Items': '3'
                }),
                body: dropInfo.container
            })).status,
            201
        );

        // Kiểm tra header X-ZKV-Drop-Max-Total-Bytes trên GET /api/drop
        const infoRes = await fetch(`${sDrop.base}/api/drop`, { headers: auth(dropDerived.authKeyB64) });
        assert.equal(infoRes.status, 200);
        assert.equal(infoRes.headers.get('x-zkv-drop-max-total-bytes'), '350');
        assert.equal(infoRes.headers.get('x-zkv-drop-remaining-items'), '3');

        // Tải dở 2 blob chưa submit (mỗi blob 2 khối = 200 B? dùng 100 B = 117 B mỗi blob, mỗi blob có thể thêm chunk khác của chính nó)
        const u1 = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 60 }); // 2 khối: ~77 B + ~57 B = ~134 B
        const u2 = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 60 }); // 2 khối: ~134 B
        const u3 = await zk.splitAndEncryptBytes(new Uint8Array(100), { chunkSize: 1024 }); // ~117 B

        assert.equal((await fetch(`${sDrop.base}/api/drop/chunk?blobId=${u1.cipher.blobId}&index=0`, { method: 'PUT', headers: auth(dropDerived.authKeyB64), body: u1.parts[0] })).status, 201);
        assert.equal((await fetch(`${sDrop.base}/api/drop/chunk?blobId=${u2.cipher.blobId}&index=0`, { method: 'PUT', headers: auth(dropDerived.authKeyB64), body: u2.parts[0] })).status, 201);

        // Blob u1 vẫn được phép tải nốt khối index=1 của chính nó
        assert.equal((await fetch(`${sDrop.base}/api/drop/chunk?blobId=${u1.cipher.blobId}&index=1`, { method: 'PUT', headers: auth(dropDerived.authKeyB64), body: u1.parts[1] })).status, 201);

        // Mở blob thứ 3 chưa submit -> vượt maxDropUnsubmittedBlobs=2 -> 403 DROP_TOO_MANY_PENDING
        const rTooManyPending = await fetch(`${sDrop.base}/api/drop/chunk?blobId=${u3.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(dropDerived.authKeyB64), body: u3.parts[0]
        });
        assert.equal(rTooManyPending.status, 403);
        assert.equal((await rTooManyPending.json()).error, 'DROP_TOO_MANY_PENDING');

        // Submit u1 -> giải phóng 1 slot unsubmitted, nhưng u3 (~117 B) + u1 (~134 B) + u2 (~77 B) = 328 B <= 350 B; thử u2 tải tiếp khối 1 (+57 B => 385 B > 350 B) bị chặn 413 DROP_QUOTA_EXCEEDED
        const env1 = await zk.encryptDropEnvelope({
            name: 'u1.bin', mime: 'application/octet-stream', size: u1.size,
            blobId: u1.cipher.blobId, fileKey: u1.cipher.fileKey, noncePrefix: u1.cipher.noncePrefix,
            chunkSize: 60, totalChunks: 2, submittedAt: dropClock
        }, kp.pubKeyB64);
        assert.equal((await fetch(`${sDrop.base}/api/drop/submit`, {
            method: 'POST', headers: auth(dropDerived.authKeyB64, { 'X-ZKV-Blob-Id': u1.cipher.blobId }), body: env1.container
        })).status, 201);

        // Lúc này: pendingCount = 1 (u1), activeUnsubmitted = 1 (u2). Mở u3 thêm: pending + unsubmitted = 2 < 3 -> cho phép.
        // Nhưng thử bơm u3 kích thước 200 B (vượt trần tổng Drop Box 350 B) -> bị chặn 413 DROP_QUOTA_EXCEEDED mà kho chủ (1000 B) vẫn tải bình thường!
        const uHuge = await zk.splitAndEncryptBytes(new Uint8Array(200), { chunkSize: 1024 }); // ~217 B; 134 + 77 + 217 = 428 > 350
        const rDropQuota = await fetch(`${sDrop.base}/api/drop/chunk?blobId=${uHuge.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(dropDerived.authKeyB64), body: uHuge.parts[0]
        });
        assert.equal(rDropQuota.status, 413);
        assert.equal((await rDropQuota.json()).error, 'DROP_QUOTA_EXCEEDED');

        // Chủ kho vẫn tải lên kho mình bình thường dù Drop Box đã gần đầy trần riêng (350 B << 1000 B)
        const ownerFile = await zk.splitAndEncryptBytes(new Uint8Array(250), { chunkSize: 1024 });
        assert.equal((await fetch(`${sDrop.base}/api/secret/chunk?blobId=${ownerFile.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(owner.authKeyB64), body: ownerFile.parts[0]
        })).status, 201);

        // Giả lập u3 mở tiếp để chiếm đủ 3/3 slot (1 submitted + 2 unsubmitted = max_items 3) -> blob thứ 4 bị chặn 403 DROP_FULL
        assert.equal((await fetch(`${sDrop.base}/api/drop/chunk?blobId=${u3.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(dropDerived.authKeyB64), body: u3.parts[0]
        })).status, 201);
        const u4 = await zk.splitAndEncryptBytes(new Uint8Array(10), { chunkSize: 1024 });
        const rDropFull = await fetch(`${sDrop.base}/api/drop/chunk?blobId=${u4.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(dropDerived.authKeyB64), body: u4.parts[0]
        });
        assert.equal(rDropFull.status, 403);
        assert.equal((await rDropFull.json()).error, 'DROP_FULL');

        // Sau dropOrphanTtlSeconds (120s), các drop_blobs chưa submit (u2, u3) hết hạn sớm hơn nhiều so với 24h -> tự giải phóng slot & dung lượng để u4 tải lên!
        dropClock += 121_000;
        assert.equal((await fetch(`${sDrop.base}/api/drop/chunk?blobId=${u4.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(dropDerived.authKeyB64), body: u4.parts[0]
        })).status, 201);

        // Chạy sweepExpired() -> u2, u3 (chưa submit đã quá hạn 120s) bị xoá sạch khỏi S3, còn u1 (đã submit) và u4 (mới tải) vẫn được giữ
        sDrop.vault.sweepExpired();
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(sDrop.s3.objects.has(`${owner.id}/${u2.cipher.blobId}/0.part`), false);
        assert.equal(sDrop.s3.objects.has(`${owner.id}/${u3.cipher.blobId}/0.part`), false);
        assert.equal(sDrop.s3.objects.has(`${owner.id}/${u1.cipher.blobId}/0.part`), true);
        assert.equal(sDrop.s3.objects.has(`${owner.id}/${u4.cipher.blobId}/0.part`), true);

        // Chờ thêm 121s cho u4 quá hạn -> khi chủ kho lưu PUT /api/secret, syncAndPurgeVaultBlobs cũng tự dọn u4 thay vì bảo vệ vô thời hạn, vẫn giữ u1
        dropClock += 121_000;
        const ownerSaveDrive = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_own', type: 'file', parentId: 'root', name: 'own.bin',
                mime: 'application/octet-stream', size: ownerFile.size, blobId: ownerFile.cipher.blobId,
                fileKey: ownerFile.cipher.fileKey, noncePrefix: ownerFile.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootKey);
        assert.equal((await fetch(`${sDrop.base}/api/secret`, {
            method: 'PUT',
            headers: auth(owner.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-If-Version': '1'
            }),
            body: packFramedManifest(ownerSaveDrive.blobIds, ownerSaveDrive.container)
        })).status, 200);
        assert.equal(sDrop.s3.objects.has(`${owner.id}/${u4.cipher.blobId}/0.part`), false);
        assert.equal(sDrop.s3.objects.has(`${owner.id}/${u1.cipher.blobId}/0.part`), true);
    } finally {
        await sDrop.close();
    }
});

test('P0.3 chống giả mạo IP Reverse Proxy (X-Forwarded-For / trustProxyHeader) & giới hạn kích thước Map', async () => {
    // 1) Lấy IP từ phải sang trái theo trustProxyHops=1 -> bỏ qua IP giả mạo ở đầu X-Forwarded-For
    const sRightMost = await startServer({ trustProxy: true, trustProxyHops: 1, rateMaxPost: 1 });
    try {
        const r1 = await fetch(`${sRightMost.base}/api/secret`, {
            method: 'POST',
            headers: { 'X-Forwarded-For': '1.1.1.1, 203.0.113.50' }
        });
        assert.equal(r1.status, 401);

        // Attacker đổi IP giả mạo ở bên trái nhưng hop thật bên phải vẫn là 203.0.113.50 -> bị chặn 429
        const r2Spoofed = await fetch(`${sRightMost.base}/api/secret`, {
            method: 'POST',
            headers: { 'X-Forwarded-For': '2.2.2.2, 203.0.113.50' }
        });
        assert.equal(r2Spoofed.status, 429);

        // IP thật khác ở bên phải -> không bị ảnh hưởng
        const rOther = await fetch(`${sRightMost.base}/api/secret`, {
            method: 'POST',
            headers: { 'X-Forwarded-For': '1.1.1.1, 203.0.113.99' }
        });
        assert.equal(rOther.status, 401);
    } finally {
        await sRightMost.close();
    }

    // 2) Cấu hình 2 hop proxy tin cậy (CDN -> Nginx -> Node)
    const sTwoHops = await startServer({ trustProxy: true, trustProxyHops: 2, rateMaxPost: 1 });
    try {
        const r1 = await fetch(`${sTwoHops.base}/api/secret`, {
            method: 'POST',
            headers: { 'X-Forwarded-For': '9.9.9.9, 198.51.100.7, 10.0.0.5' }
        });
        assert.equal(r1.status, 401);

        const r2 = await fetch(`${sTwoHops.base}/api/secret`, {
            method: 'POST',
            headers: { 'X-Forwarded-For': '8.8.8.8, 198.51.100.7, 10.0.0.9' }
        });
        assert.equal(r2.status, 429);
    } finally {
        await sTwoHops.close();
    }

    // 3) Đọc header chuyên dụng do Proxy ghi đè cứng (vd CF-Connecting-IP), bỏ qua X-Forwarded-For giả mạo
    const sHeader = await startServer({ trustProxy: true, trustProxyHeader: 'cf-connecting-ip', rateMaxPost: 1 });
    try {
        const r1 = await fetch(`${sHeader.base}/api/secret`, {
            method: 'POST',
            headers: {
                'X-Forwarded-For': '1.1.1.1',
                'CF-Connecting-IP': '203.0.113.77'
            }
        });
        assert.equal(r1.status, 401);

        const r2 = await fetch(`${sHeader.base}/api/secret`, {
            method: 'POST',
            headers: {
                'X-Forwarded-For': '2.2.2.2',
                'CF-Connecting-IP': '203.0.113.77'
            }
        });
        assert.equal(r2.status, 429);
    } finally {
        await sHeader.close();
    }

    // 4) Giới hạn kích thước buckets Map (maxRateBuckets) chống OOM khi bị flood IP giả
    const sBounded = await startServer({ trustProxy: true, maxRateBuckets: 100, rateMaxGet: 10 });
    try {
        for (let i = 0; i < 150; i++) {
            await fetch(`${sBounded.base}/api/health`, {
                headers: { 'X-Forwarded-For': `198.51.100.${i}` }
            });
        }
        assert.ok(sBounded.vault.getStats().rateBuckets <= 100);
    } finally {
        await sBounded.close();
    }
});

test('P0.4 chặn POST ghi đè kho (409 VAULT_EXISTS), bắt buộc X-ZKV-If-Version & tuần tự hoá PUT đồng thời', async () => {
    let clock = 1_700_000_000_000;
    const baseMemS3 = createMemoryS3();
    const slowManifestS3 = {
        ...baseMemS3,
        async putObject(key, data) {
            if (key.endsWith('.zkv')) {
                await new Promise((r) => setTimeout(r, 40));
            }
            return baseMemS3.putObject(key, data);
        }
    };

    const s = await startServer({ s3: slowManifestS3, now: () => clock });
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);

        const splitInit = await zk.splitAndEncryptBytes(Buffer.from('Tệp gốc'), { chunkSize: 1024 });

        assert.equal(
            (await fetch(`${s.base}/api/secret/chunk?blobId=${splitInit.cipher.blobId}&index=0`, {
                method: 'PUT', headers: auth(derived.authKeyB64), body: splitInit.parts[0]
            })).status,
            201
        );

        const driveV1 = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_init', type: 'file', parentId: 'root', name: 'init.txt',
                mime: 'text/plain', size: splitInit.size, blobId: splitInit.cipher.blobId,
                fileKey: splitInit.cipher.fileKey, noncePrefix: splitInit.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootKey);

        assert.equal(
            (await fetch(`${s.base}/api/secret`, {
                method: 'POST',
                headers: auth(driveV1.authKeyB64, {
                    'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                    'X-ZKV-TTL': '120'
                }),
                body: packFramedManifest(driveV1.blobIds, driveV1.container)
            })).status,
            201
        );

        // 1) POST /api/secret lần 2 trên cùng kho đang sống -> phải bị chặn 409 VAULT_EXISTS (không được ghi đè!)
        const emptyDrive = await zk.encryptDriveManifest({ nodes: [] }, rootKey);
        const dupPostRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(emptyDrive.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
            body: packFramedManifest([], emptyDrive.container)
        });
        assert.equal(dupPostRes.status, 409);
        assert.equal((await dupPostRes.json()).error, 'VAULT_EXISTS');

        // 2) PUT /api/secret thiếu X-ZKV-If-Version -> bị chặn 400 BAD_VERSION_HEADER
        const missingIfVer = await fetch(`${s.base}/api/secret`, {
            method: 'PUT',
            headers: auth(driveV1.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
            body: packFramedManifest(driveV1.blobIds, driveV1.container)
        });
        assert.equal(missingIfVer.status, 400);
        assert.equal((await missingIfVer.json()).error, 'BAD_VERSION_HEADER');

        // 3) Hai PUT đồng thời cùng X-ZKV-If-Version: 1 (một giữ blobA, một giữ blobB) -> chính xác 1 thắng (200), 1 thua (409) và manifest trên S3 khớp 100% với chunk còn sống!
        const splitA = await zk.splitAndEncryptBytes(Buffer.from('Tệp A'), { chunkSize: 1024 });
        const splitB = await zk.splitAndEncryptBytes(Buffer.from('Tệp B'), { chunkSize: 1024 });
        for (const sp of [splitA, splitB]) {
            assert.equal(
                (await fetch(`${s.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
                    method: 'PUT', headers: auth(derived.authKeyB64), body: sp.parts[0]
                })).status,
                201
            );
        }

        const driveA = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_a', type: 'file', parentId: 'root', name: 'a.txt',
                mime: 'text/plain', size: splitA.size, blobId: splitA.cipher.blobId,
                fileKey: splitA.cipher.fileKey, noncePrefix: splitA.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootKey);
        const driveB = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_b', type: 'file', parentId: 'root', name: 'b.txt',
                mime: 'text/plain', size: splitB.size, blobId: splitB.cipher.blobId,
                fileKey: splitB.cipher.fileKey, noncePrefix: splitB.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootKey);

        const [resA, resB] = await Promise.all([
            fetch(`${s.base}/api/secret`, {
                method: 'PUT',
                headers: auth(derived.authKeyB64, {
                    'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                    'X-ZKV-If-Version': '1'
                }),
                body: packFramedManifest(driveA.blobIds, driveA.container)
            }),
            fetch(`${s.base}/api/secret`, {
                method: 'PUT',
                headers: auth(derived.authKeyB64, {
                    'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                    'X-ZKV-If-Version': '1'
                }),
                body: packFramedManifest(driveB.blobIds, driveB.container)
            })
        ]);

        const statuses = [resA.status, resB.status].sort();
        assert.deepEqual(statuses, [200, 409]);
        const loserJson = await (resA.status === 409 ? resA : resB).json();
        assert.equal(loserJson.error, 'VERSION_CONFLICT');
        assert.equal(loserJson.currentVersion, 2);

        // Kiểm tra dữ liệu thực tế trên S3 khớp hoàn toàn, không bị lỗi "manifest trỏ vào blob vừa bị xoá"
        const getWinner = await fetch(`${s.base}/api/secret`, { headers: auth(derived.authKeyB64) });
        assert.equal(getWinner.status, 200);
        assert.equal(getWinner.headers.get('x-zkv-version'), '2');
        const winnerManifest = await zk.decryptDriveManifest(new Uint8Array(await getWinner.arrayBuffer()), rootKey);
        assert.equal(winnerManifest.nodes.length, 1);
        const survivingBlobId = winnerManifest.nodes[0].blobId;
        const survivingChunk = await fetch(
            `${s.base}/api/secret/chunk?blobId=${survivingBlobId}&index=0`,
            { headers: auth(derived.authKeyB64) }
        );
        assert.equal(survivingChunk.status, 200);

        // 4) Khi kho hết hạn, POST /api/secret lại với cùng key được phép dọn kho cũ và tạo mới 201
        clock += 121_000;
        const repostAfterExpire = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(emptyDrive.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
            body: packFramedManifest([], emptyDrive.container)
        });
        assert.equal(repostAfterExpire.status, 201);
    } finally {
        await s.close();
    }
});

test('P0.5 hàng đợi xoá S3 bền vững (pending_s3_deletes), giới hạn concurrency, huỷ khi ghi đè & dọn lúc khởi động', async () => {
    // 1) Lỗi deleteObject tạm thời -> giữ key trong pending_s3_deletes với exponential backoff và xoá sạch khi S3 phục hồi
    let clock = 1_700_000_000_000;
    let failDeletes = true;
    const mem1 = createMemoryS3();
    const flakyS3 = {
        ...mem1,
        async deleteObject(key) {
            if (failDeletes) throw new Error('Simulated S3 503');
            return mem1.deleteObject(key);
        }
    };

    const s1 = await startServer({
        s3: flakyS3,
        now: () => clock,
        s3DeleteRetryBaseMs: 1000
    });
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const sp = await zk.splitAndEncryptBytes(Buffer.from('dữ liệu cần xoá bền vững'), { chunkSize: 1024 });
        assert.equal(
            (await fetch(`${s1.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
                method: 'PUT', headers: auth(derived.authKeyB64), body: sp.parts[0]
            })).status,
            201
        );
        const drive = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_1', type: 'file', parentId: 'root', name: 'del.txt',
                mime: 'text/plain', size: sp.size, blobId: sp.cipher.blobId,
                fileKey: sp.cipher.fileKey, noncePrefix: sp.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootKey);
        assert.equal(
            (await fetch(`${s1.base}/api/secret`, {
                method: 'POST',
                headers: auth(derived.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
                body: packFramedManifest(drive.blobIds, drive.container)
            })).status,
            201
        );

        // Xoá kho khi S3 đang lỗi -> SQLite đã xoá, còn S3 key nằm bền vững trong pending_s3_deletes
        assert.equal((await fetch(`${s1.base}/api/secret`, { method: 'DELETE', headers: auth(derived.authKeyB64) })).status, 200);
        assert.equal(s1.vault.getStats().pendingS3Deletes, 2); // <id>.zkv + <id>/<blobId>/0.part
        assert.equal(mem1.objects.has(`${derived.id}.zkv`), true);

        // S3 phục hồi nhưng chưa tới hạn retry backoff (1000ms) -> chưa xoá; tua đồng hồ -> flush xoá sạch!
        failDeletes = false;
        assert.equal(await s1.vault.flushPendingS3Deletes(), 0);
        clock += 1500;
        const flushed = await s1.vault.flushPendingS3Deletes();
        assert.equal(flushed, 2);
        assert.equal(s1.vault.getStats().pendingS3Deletes, 0);
        assert.equal(mem1.objects.has(`${derived.id}.zkv`), false);
        assert.equal(mem1.objects.has(`${derived.id}/${sp.cipher.blobId}/0.part`), false);
    } finally {
        await s1.close();
    }

    // 2) Giới hạn concurrency khi xoá nhiều khối (s3DeleteConcurrency: 3)
    const mem2 = createMemoryS3();
    let activeDeletes = 0;
    let peakDeletes = 0;
    const meteredS3 = {
        ...mem2,
        async deleteObject(key) {
            activeDeletes++;
            if (activeDeletes > peakDeletes) peakDeletes = activeDeletes;
            await new Promise((r) => setTimeout(r, 20));
            activeDeletes--;
            return mem2.deleteObject(key);
        }
    };
    const s2 = await startServer({ s3: meteredS3, s3DeleteConcurrency: 3 });
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const sp = await zk.splitAndEncryptBytes(new Uint8Array(15 * 100), { chunkSize: 100 }); // 15 khối
        for (let i = 0; i < sp.parts.length; i++) {
            assert.equal(
                (await fetch(`${s2.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=${i}`, {
                    method: 'PUT', headers: auth(derived.authKeyB64), body: sp.parts[i]
                })).status,
                201
            );
        }
        const drive = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_15', type: 'file', parentId: 'root', name: 'multi.bin',
                mime: 'application/octet-stream', size: sp.size, blobId: sp.cipher.blobId,
                fileKey: sp.cipher.fileKey, noncePrefix: sp.cipher.noncePrefix,
                chunkSize: 100, totalChunks: 15
            }]
        }, rootKey);
        assert.equal(
            (await fetch(`${s2.base}/api/secret`, {
                method: 'POST',
                headers: auth(derived.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
                body: packFramedManifest(drive.blobIds, drive.container)
            })).status,
            201
        );
        assert.equal((await fetch(`${s2.base}/api/secret`, { method: 'DELETE', headers: auth(derived.authKeyB64) })).status, 200);
        assert.ok(peakDeletes >= 1 && peakDeletes <= 3);
        assert.equal(mem2.objects.size, 0);
        assert.equal(s2.vault.getStats().pendingS3Deletes, 0);
    } finally {
        await s2.close();
    }

    // 3) Ghi đè lại cùng objectKey đang chờ xoá -> huỷ lệnh xoá cũ để không xoá nhầm dữ liệu mới
    let failReupDeletes = true;
    const mem3 = createMemoryS3();
    const reupS3 = {
        ...mem3,
        async deleteObject(key) {
            if (failReupDeletes) throw new Error('Temp fail');
            return mem3.deleteObject(key);
        }
    };
    const s3Server = await startServer({ s3: reupS3, s3DeleteRetryBaseMs: 10 });
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const sp = await zk.splitAndEncryptBytes(Buffer.from('reupload-test'), { chunkSize: 1024 });
        const chunkKey = `${derived.id}/${sp.cipher.blobId}/0.part`;

        // Tải khối -> tạo kho -> xoá kho khi S3 đang lỗi deleteObject -> chunkKey nằm trong hàng đợi xoá
        assert.equal((await fetch(`${s3Server.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(derived.authKeyB64), body: sp.parts[0]
        })).status, 201);
        const drive = await zk.encryptDriveManifest({
            nodes: [{
                id: 'n_r', type: 'file', parentId: 'root', name: 'r.txt',
                mime: 'text/plain', size: sp.size, blobId: sp.cipher.blobId,
                fileKey: sp.cipher.fileKey, noncePrefix: sp.cipher.noncePrefix,
                chunkSize: 1024, totalChunks: 1
            }]
        }, rootKey);
        assert.equal((await fetch(`${s3Server.base}/api/secret`, {
            method: 'POST', headers: auth(derived.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
            body: packFramedManifest(drive.blobIds, drive.container)
        })).status, 201);
        assert.equal((await fetch(`${s3Server.base}/api/secret`, { method: 'DELETE', headers: auth(derived.authKeyB64) })).status, 200);
        assert.equal(s3Server.vault.getStats().pendingS3Deletes, 2);

        // Ghi đè lại đúng chunkKey đó rồi S3 phục hồi và flush -> chunkKey mới vẫn phải còn nguyên trên S3!
        assert.equal((await fetch(`${s3Server.base}/api/secret/chunk?blobId=${sp.cipher.blobId}&index=0`, {
            method: 'PUT', headers: auth(derived.authKeyB64), body: sp.parts[0]
        })).status, 201);
        failReupDeletes = false;
        await new Promise((r) => setTimeout(r, 25));
        await s3Server.vault.flushPendingS3Deletes();
        assert.equal(mem3.objects.has(chunkKey), true);
        assert.equal(mem3.objects.has(`${derived.id}.zkv`), false);
        assert.equal(s3Server.vault.getStats().pendingS3Deletes, 0);
    } finally {
        await s3Server.close();
    }

    // 4) Khởi động lại server trên cùng dataDir có kho hết hạn & hàng đợi xoá -> tự dọn sạch ngay khi boot
    const sharedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkv-boot-sweep-'));
    const memBoot = createMemoryS3();
    let failBootDel = true;
    const bootS3 = {
        ...memBoot,
        async deleteObject(key) {
            if (failBootDel) throw new Error('Offline before restart');
            return memBoot.deleteObject(key);
        }
    };
    let bootClock = 1_700_000_000_000;
    try {
        const v1 = createServer({ dataDir: sharedDir, s3: bootS3, now: () => bootClock });
        await new Promise((r) => v1.server.listen(0, '127.0.0.1', r));
        const base1 = 'http://127.0.0.1:' + v1.server.address().port;

        const rootKey = zk.randomKey();
        const sealed = await zk.encryptDriveManifest({ nodes: [] }, rootKey);
        assert.equal((await fetch(`${base1}/api/secret`, {
            method: 'POST',
            headers: auth(sealed.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-TTL': '60'
            }),
            body: packFramedManifest([], sealed.container)
        })).status, 201);
        await new Promise((r) => v1.server.close(r));

        // Bật lại server ở thời điểm đã quá hạn 60s -> startup sweep tự dọn và flush xoá trên S3
        failBootDel = false;
        bootClock += 120_000;
        const v2 = createServer({ dataDir: sharedDir, s3: bootS3, now: () => bootClock });
        await new Promise((r) => v2.server.listen(0, '127.0.0.1', r));
        await new Promise((r) => setTimeout(r, 40));
        assert.equal(memBoot.objects.has(`${sealed.id}.zkv`), false);
        assert.equal(v2.getStats().pendingS3Deletes, 0);
        await new Promise((r) => v2.server.close(r));
    } finally {
        fs.rmSync(sharedDir, { recursive: true, force: true });
    }
});

test('P1.1 cấu hình HTTP timeouts chuẩn, đóng idempotent & attachShutdownHandlers xử lý SIGTERM/timeout', async () => {
    const s = await startServer({
        keepAliveTimeoutMs: 12_000,
        headersTimeoutMs: 10_000, // thấp hơn keepAlive -> server phải tự nâng > keepAliveTimeout
        requestTimeoutMs: 45_000
    });
    try {
        assert.equal(s.vault.server.keepAliveTimeout, 12_000);
        assert.ok(s.vault.server.headersTimeout > s.vault.server.keepAliveTimeout);
        assert.equal(s.vault.server.requestTimeout, 45_000);

        // Kiểm tra idempotent server.close khi gọi 2 lần song song
        let c1 = 0;
        let c2 = 0;
        await Promise.all([
            new Promise((resolve) => s.vault.server.close(() => { c1++; resolve(); })),
            new Promise((resolve) => s.vault.server.close(() => { c2++; resolve(); }))
        ]);
        assert.equal(c1, 1);
        assert.equal(c2, 1);
    } finally {
        await s.close();
    }

    // Kiểm tra attachShutdownHandlers nhận SIGTERM -> đóng sạch và exit(0)
    const s2 = await startServer();
    try {
        const fakeProc = new EventEmitter();
        const logs = [];
        let exitCode = null;
        let resolveExit;
        const exited = new Promise((r) => { resolveExit = r; });

        const detach = attachShutdownHandlers(s2.vault.server, {
            proc: fakeProc,
            timeoutMs: 2000,
            log: (level, entry) => logs.push({ level, entry }),
            exit: (code) => { exitCode = code; resolveExit(); }
        });

        fakeProc.emit('SIGTERM');
        fakeProc.emit('SIGTERM'); // lần 2 phải bị bỏ qua
        await exited;
        detach();

        assert.equal(exitCode, 0);
        assert.equal(logs.filter((l) => l.entry.event === 'shutdown_start').length, 1);
        assert.equal(logs.filter((l) => l.entry.event === 'shutdown_complete').length, 1);
    } finally {
        await s2.close();
    }

    // Kiểm tra timeout cưỡng bức khi server.close treo -> exit(1)
    const fakeProc2 = new EventEmitter();
    const timeoutLogs = [];
    let forcedExit = null;
    let closeAllCalled = false;
    let resolveTimeoutExit;
    const timeoutExited = new Promise((r) => { resolveTimeoutExit = r; });

    const hungServer = {
        close() { /* cố tình treo không gọi callback */ },
        closeAllConnections() { closeAllCalled = true; }
    };
    const detach2 = attachShutdownHandlers(hungServer, {
        proc: fakeProc2,
        timeoutMs: 100,
        log: (level, entry) => timeoutLogs.push({ level, entry }),
        exit: (code) => { forcedExit = code; resolveTimeoutExit(); }
    });
    fakeProc2.emit('SIGINT');
    await timeoutExited;
    detach2();

    assert.equal(forcedExit, 1);
    assert.equal(closeAllCalled, true);
    assert.ok(timeoutLogs.some((l) => l.entry.event === 'shutdown_timeout'));
});

test('P1.2 che chi tiết lỗi 500 mặc định, gắn X-Request-Id & log JSON có cấu trúc không lộ secret', async () => {
    const logs = [];
    const mem = createMemoryS3();
    const errS3 = {
        ...mem,
        async getObject(key) {
            if (key.endsWith('.zkv')) {
                throw new Error('SECRET_INTERNAL_SQL_PATH_/var/lib/zkv/secret.db');
            }
            return mem.getObject(key);
        }
    };
    const s = await startServer({
        s3: errS3,
        accessLog: true,
        logWriter: (level, entry) => logs.push({ level, entry })
    });
    try {
        const rootKey = zk.randomKey();
        const sealed = await zk.encryptDriveManifest({ nodes: [] }, rootKey);
        const postRes = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(sealed.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-Request-Id': 'req-test-123'
            }),
            body: packFramedManifest([], sealed.container)
        });
        assert.equal(postRes.status, 201);
        assert.equal(postRes.headers.get('x-request-id'), 'req-test-123');

        const getRes = await fetch(`${s.base}/api/secret`, {
            headers: auth(sealed.authKeyB64)
        });
        assert.equal(getRes.status, 500);
        const reqId = getRes.headers.get('x-request-id');
        assert.ok(reqId && reqId.length >= 8);
        const errBody = await getRes.json();
        assert.equal(errBody.error, 'INTERNAL');
        assert.equal(errBody.message, 'Lỗi máy chủ nội bộ.');
        assert.equal(errBody.message.includes('SECRET_INTERNAL'), false);

        // Log có structured JSON cho cả http_error và http_request, tuyệt đối không chứa token/authKey
        const errLog = logs.find((l) => l.level === 'error' && l.entry.event === 'http_error');
        assert.ok(errLog);
        assert.equal(errLog.entry.requestId, reqId);
        assert.ok(errLog.entry.error.includes('SECRET_INTERNAL'));

        const reqLogs = logs.filter((l) => l.level === 'info' && l.entry.event === 'http_request');
        assert.ok(reqLogs.length >= 2);
        const dumped = JSON.stringify(logs);
        assert.equal(dumped.includes(sealed.authKeyB64), false);
    } finally {
        await s.close();
    }
});

test('P1.3 chặn credential S3 mặc định ở production & bật HSTS có kiểm soát', async () => {
    // Non-production cho phép mặc định
    assert.equal(validateProductionS3Config({ accessKey: 'minioadmin', secretKey: 'minioadmin' }, { NODE_ENV: 'development' }), true);
    assert.equal(validateProductionConfig({}, { accessKey: 'minioadmin', secretKey: 'minioadmin' }, { NODE_ENV: 'test' }), true);

    // Production từ chối minioadmin hoặc secret ngắn
    assert.throws(
        () => validateProductionS3Config({ accessKey: 'minioadmin', secretKey: 'minioadmin' }, { NODE_ENV: 'production' }),
        /minioadmin/
    );
    assert.throws(
        () => validateProductionS3Config({ accessKey: 'prod-key', secretKey: 'short' }, { NODE_ENV: 'production' }),
        /8 ký tự/
    );
    assert.equal(
        validateProductionConfig({}, { accessKey: 'prod-access-key', secretKey: 'super-strong-s3-secret' }, { NODE_ENV: 'production' }),
        true
    );

    // HSTS tắt mặc định ở môi trường test, bật khi enableHsts = true
    const sDev = await startServer({ enableHsts: false });
    try {
        const resDev = await fetch(`${sDev.base}/api/health`);
        await resDev.arrayBuffer();
        assert.equal(resDev.headers.get('strict-transport-security'), null);
    } finally {
        await sDev.close();
    }

    const sHsts = await startServer({ enableHsts: true, hstsMaxAgeSeconds: 86400 });
    try {
        const resHsts = await fetch(`${sHsts.base}/api/health`);
        await resHsts.arrayBuffer();
        assert.equal(resHsts.headers.get('strict-transport-security'), 'max-age=86400; includeSubDomains');
        const staticHsts = await fetch(`${sHsts.base}/`);
        await staticHsts.arrayBuffer();
        assert.equal(staticHsts.headers.get('strict-transport-security'), 'max-age=86400; includeSubDomains');
    } finally {
        await sHsts.close();
    }
});

test('P1.4 GET /api/ready kiểm tra thật SQLite + S3 (headBucket) và trả 503 khi mất kết nối', async () => {
    let bucketHealthy = true;
    let headBucketCalls = 0;
    let clock = 1_700_000_000_000;
    const mem = createMemoryS3();
    const probingS3 = {
        ...mem,
        async headBucket() {
            headBucketCalls++;
            if (!bucketHealthy) throw new Error('S3 upstream down');
            return true;
        }
    };

    const s = await startServer({ s3: probingS3, logWriter: () => {}, now: () => clock, readyCacheMs: 2000 });
    try {
        assert.ok(s.vault.db.prepare('PRAGMA busy_timeout').get().timeout >= 5000);

        const okRes = await fetch(`${s.base}/api/ready`);
        assert.equal(okRes.status, 200);
        const okBody = await okRes.json();
        assert.equal(okBody.ok, true);
        assert.deepEqual(okBody.checks, { db: true, s3: true });
        assert.equal(okBody.pendingS3Deletes, 0);
        assert.equal(headBucketCalls, 1);

        // Gọi lại liên tiếp trong cửa sổ readyCacheMs -> dùng cache, không spam S3
        const okResCached = await fetch(`${s.base}/api/ready`);
        assert.equal(okResCached.status, 200);
        await okResCached.arrayBuffer();
        assert.equal(headBucketCalls, 1);

        // Sai HTTP method -> 405
        const methodRes = await fetch(`${s.base}/api/ready`, { method: 'POST' });
        assert.equal(methodRes.status, 405);

        // Hết cửa sổ cache & S3 lỗi -> gọi lại headBucket() và trả 503 nhưng không rò rỉ lỗi nội bộ S3 ra JSON
        clock += 2500;
        bucketHealthy = false;
        const failRes = await fetch(`${s.base}/api/ready`);
        assert.equal(failRes.status, 503);
        assert.equal(headBucketCalls, 2);
        const failBody = await failRes.json();
        assert.equal(failBody.ok, false);
        assert.deepEqual(failBody.checks, { db: true, s3: false });
        assert.equal(JSON.stringify(failBody).includes('upstream down'), false);
    } finally {
        await s.close();
    }

    // Kiểm tra phương thức createS3Client().headBucket() trên mock HTTP server
    let mockStatus = 200;
    const mockHttp = http.createServer((req, res) => {
        res.statusCode = req.method === 'HEAD' ? mockStatus : 405;
        res.end();
    });
    await new Promise((r) => mockHttp.listen(0, '127.0.0.1', r));
    try {
        const port = mockHttp.address().port;
        const s3 = createS3Client({
            endpoint: `http://127.0.0.1:${port}`,
            bucket: 'zk-test',
            accessKey: 'acc',
            secretKey: 'sec-123456'
        });
        assert.equal(await s3.headBucket(), true);
        mockStatus = 503;
        await assert.rejects(() => s3.headBucket(), /HTTP 503/);
    } finally {
        mockHttp.closeAllConnections?.();
        await new Promise((r) => mockHttp.close(r));
    }
});

test('POST /api/share hỗ trợ mode rw cho thư mục và chặn mode rw cho tệp lẻ (400 BAD_SHARE_MODE)', async () => {
    const s = await startServer();
    try {
        const rootKey = zk.randomKey();
        const derived = await zk.deriveKeys(rootKey);
        const fileSplit = await zk.splitAndEncryptBytes(new TextEncoder().encode('file-content'));

        const putChunk = await fetch(`${s.base}/api/secret/chunk?blobId=${fileSplit.cipher.blobId}&index=0`, {
            method: 'PUT',
            headers: auth(derived.authKeyB64),
            body: fileSplit.parts[0]
        });
        assert.equal(putChunk.status, 201);

        const sealedDrive = await zk.encryptDriveManifest({
            nodes: [
                { id: 'f_rw', type: 'folder', parentId: 'root', name: 'Thư mục RW' },
                {
                    id: 'n_rw',
                    type: 'file',
                    parentId: 'f_rw',
                    name: 'data.txt',
                    mime: 'text/plain',
                    size: 12,
                    blobId: fileSplit.cipher.blobId,
                    fileKey: fileSplit.cipher.fileKey,
                    noncePrefix: fileSplit.cipher.noncePrefix,
                    chunkSize: fileSplit.cipher.chunkSize,
                    totalChunks: fileSplit.totalChunks
                }
            ]
        }, rootKey);

        const postVault = await fetch(`${s.base}/api/secret`, {
            method: 'POST',
            headers: auth(derived.authKeyB64, { 'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE }),
            body: packFramedManifest(sealedDrive.blobIds, sealedDrive.container)
        });
        assert.equal(postVault.status, 201);

        // Chặn mode rw trên chia sẻ tệp lẻ
        const fileShareKey = zk.randomKey();
        const fileDerived = await zk.deriveShareKeys(fileShareKey);
        const badFileRw = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(derived.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-Share-Id': fileDerived.shareId,
                'X-ZKV-Share-Kind': 'file',
                'X-ZKV-Share-Mode': 'rw'
            }),
            body: packFramedManifest([fileSplit.cipher.blobId], new Uint8Array(40).fill(zk.VERSION_SHARE))
        });
        assert.equal(badFileRw.status, 400);
        const badBody = await badFileRw.json();
        assert.equal(badBody.error, 'BAD_SHARE_MODE');

        // Cho phép mode rw trên chia sẻ thư mục
        const folderShareKey = zk.randomKey();
        const sealedFolder = await zk.encryptShareManifest({
            kind: 'folder',
            mode: 'rw',
            rootFolderId: 'f_rw',
            name: 'Thư mục RW',
            nodes: [],
            updatedAt: Date.now()
        }, folderShareKey);

        const postFolderRw = await fetch(`${s.base}/api/share`, {
            method: 'POST',
            headers: auth(derived.authKeyB64, {
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-Share-Id': sealedFolder.shareId,
                'X-ZKV-Share-Kind': 'folder',
                'X-ZKV-Share-Mode': 'rw'
            }),
            body: packFramedManifest([], sealedFolder.container)
        });
        assert.equal(postFolderRw.status, 201);

        const getFolderRw = await fetch(`${s.base}/api/share`, {
            headers: auth(sealedFolder.authKeyB64)
        });
        assert.equal(getFolderRw.status, 200);
        assert.equal(getFolderRw.headers.get('x-zkv-share-mode'), 'rw');

        const listShares = await fetch(`${s.base}/api/shares?kind=folder`, {
            headers: auth(derived.authKeyB64)
        });
        assert.equal(listShares.status, 200);
        const listJson = await listShares.json();
        assert.equal(listJson.shares.some((x) => x.shareId === sealedFolder.shareId && x.mode === 'rw'), true);
    } finally {
        await s.close();
    }
});
