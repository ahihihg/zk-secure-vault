/**
 * Test cho crypto.js — dẫn xuất khoá và mã hoá/giải mã văn bản.
 * Chạy: node --test test/crypto.test.js
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const nodeCrypto = require('node:crypto');

const zk = require('../src/crypto.js');

/** Server tính id đúng như thế này từ authKey nhận được. */
function serverId(authKeyB64) {
    const auth = Buffer.from(authKeyB64, 'base64url');
    return nodeCrypto.createHash('sha256')
        .update('zkv1/id')
        .update(auth)
        .digest()
        .subarray(0, 16)
        .toString('hex');
}

/* ---------------- dẫn xuất khoá ---------------- */

test('client và server tính ra cùng một id', async () => {
    for (let i = 0; i < 20; i++) {
        const d = await zk.deriveKeys(zk.randomKey());
        assert.equal(serverId(d.authKeyB64), d.id);
    }
});

test('dẫn xuất khoá là tất định', async () => {
    const rootKey = zk.randomKey();
    const a = await zk.deriveKeys(rootKey);
    const b = await zk.deriveKeys(rootKey);

    assert.equal(a.id, b.id);
    assert.equal(a.authKeyB64, b.authKeyB64);
    assert.deepEqual(Array.from(a.authKey), Array.from(b.authKey));
});

test('key khác nhau cho ra authKey và id khác nhau', async () => {
    const a = await zk.deriveKeys(zk.randomKey());
    const b = await zk.deriveKeys(zk.randomKey());

    assert.notEqual(a.authKeyB64, b.authKeyB64);
    assert.notEqual(a.id, b.id);
});

test('id chỉ dài 16 byte, không chứa đủ thông tin để dựng lại authKey', async () => {
    const d = await zk.deriveKeys(zk.randomKey());
    assert.equal(d.id.length, 32);        // 16 byte -> 32 ký tự hex
    assert.equal(d.authKey.length, 32);   // authKey 256 bit
});

test('key sai kích thước bị từ chối', async () => {
    await assert.rejects(() => zk.deriveKeys(new Uint8Array(16)), (e) => e.code === 'BAD_KEY');
});

/* ---------------- mã hoá / giải mã ---------------- */

test('roundtrip văn bản ngắn', async () => {
    const rootKey = zk.randomKey();
    const text = 'Mã két sắt: 4821. Hạn đổi: 30/11.';

    const { container } = await zk.encryptText(text, rootKey);
    assert.equal(await zk.decryptText(container, rootKey), text);
});

test('roundtrip tiếng Việt có dấu và emoji', async () => {
    const rootKey = zk.randomKey();
    const text = 'Xin chào! Đây là bí mật 🔐 — 日本語 — Ω';

    const { container } = await zk.encryptText(text, rootKey);
    assert.equal(await zk.decryptText(container, rootKey), text);
});

test('roundtrip văn bản ~2 KB (200 từ)', async () => {
    const rootKey = zk.randomKey();
    const text = Array.from({ length: 200 }, (_, i) => 'từ' + i).join(' ');

    const { container } = await zk.encryptText(text, rootKey);
    assert.equal(await zk.decryptText(container, rootKey), text);
});

test('văn bản xuống dòng và khoảng trắng được giữ nguyên', async () => {
    const rootKey = zk.randomKey();
    const text = 'dòng 1\n\ndòng 3   có   nhiều khoảng trắng\n';

    const { container } = await zk.encryptText(text, rootKey);
    assert.equal(await zk.decryptText(container, rootKey), text);
});

/* ---------------- cấu trúc gói tin ---------------- */

test('gói tin đúng định dạng [1B version][12B IV][bản mã][16B tag]', async () => {
    const rootKey = zk.randomKey();
    const text = 'kiểm tra cấu trúc';
    const { container } = await zk.encryptText(text, rootKey);

    const plainBytes = new TextEncoder().encode(text).length;
    assert.equal(container[0], zk.VERSION);
    assert.equal(container.length, 1 + 12 + plainBytes + 16);
});

test('mỗi lần mã hoá cho IV và bản mã khác nhau', async () => {
    const rootKey = zk.randomKey();
    const a = await zk.encryptText('cùng một văn bản', rootKey);
    const b = await zk.encryptText('cùng một văn bản', rootKey);

    assert.notDeepEqual(Array.from(a.container.slice(1, 13)), Array.from(b.container.slice(1, 13)));
    assert.notDeepEqual(Array.from(a.container), Array.from(b.container));
});

test('gói tin không chứa văn bản gốc', async () => {
    const { container } = await zk.encryptText('hop-dong-mat: 42 trieu', zk.randomKey());
    const asLatin = Buffer.from(container).toString('latin1');
    assert.equal(asLatin.includes('hop-dong'), false);
    assert.equal(asLatin.includes('42 trieu'), false);
});

/* ---------------- chống can thiệp ---------------- */

test('sai key -> lỗi xác thực', async () => {
    const { container } = await zk.encryptText('bí mật', zk.randomKey());
    await assert.rejects(
        () => zk.decryptText(container, zk.randomKey()),
        (e) => e.code === 'AUTH_FAILED'
    );
});

test('sửa 1 bit trong bản mã -> phát hiện', async () => {
    const rootKey = zk.randomKey();
    const { container } = await zk.encryptText('bí mật', rootKey);
    const tampered = new Uint8Array(container);
    tampered[15] ^= 0x01;

    await assert.rejects(() => zk.decryptText(tampered, rootKey), (e) => e.code === 'AUTH_FAILED');
});

test('sửa IV -> phát hiện', async () => {
    const rootKey = zk.randomKey();
    const { container } = await zk.encryptText('bí mật', rootKey);
    const tampered = new Uint8Array(container);
    tampered[3] ^= 0x01;

    await assert.rejects(() => zk.decryptText(tampered, rootKey), (e) => e.code === 'AUTH_FAILED');
});

test('sửa thẻ tag -> phát hiện', async () => {
    const rootKey = zk.randomKey();
    const { container } = await zk.encryptText('bí mật', rootKey);
    const tampered = new Uint8Array(container);
    tampered[tampered.length - 1] ^= 0x01;

    await assert.rejects(() => zk.decryptText(tampered, rootKey), (e) => e.code === 'AUTH_FAILED');
});

test('đổi byte version -> bị chặn', async () => {
    const rootKey = zk.randomKey();
    const { container } = await zk.encryptText('bí mật', rootKey);
    const tampered = new Uint8Array(container);
    tampered[0] = 0x09;

    await assert.rejects(() => zk.decryptText(tampered, rootKey), (e) => e.code === 'BAD_VERSION');
});

test('cắt bớt gói tin -> báo lỗi', async () => {
    const rootKey = zk.randomKey();
    const { container } = await zk.encryptText('một đoạn văn bản đủ dài để cắt bớt', rootKey);

    await assert.rejects(() => zk.decryptText(container.slice(0, container.length - 5), rootKey));
    await assert.rejects(() => zk.decryptText(container.slice(0, 10), rootKey), (e) => e.code === 'BAD_CONTAINER');
});

test('dữ liệu rác không phải gói tin -> báo lỗi rõ ràng', async () => {
    await assert.rejects(
        () => zk.decryptText(new Uint8Array(100), zk.randomKey()),
        (e) => e.code === 'BAD_VERSION'
    );
});

/* ---------------- Gói tin v2: Văn bản + File đính kèm ---------------- */

test('encryptPayload / decryptPayload roundtrip cho cả văn bản và tệp đính kèm', async () => {
    const rootKey = zk.randomKey();
    const fileData = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37, 0x0a, 0x99, 0xaa]);

    const sealed = await zk.encryptPayload(
        {
            text: 'Đính kèm hợp đồng PDF',
            file: { name: 'hop-dong-mat-2026.pdf', type: 'application/pdf', data: fileData }
        },
        rootKey
    );

    assert.equal(sealed.container[0], zk.VERSION_PAYLOAD);

    // Không rò rỉ tên file hay nội dung trong bản mã
    const rawStr = Buffer.from(sealed.container).toString('latin1');
    assert.equal(rawStr.includes('hop-dong-mat-2026.pdf'), false);
    assert.equal(rawStr.includes('application/pdf'), false);

    const out = await zk.decryptPayload(sealed.container, rootKey);
    assert.equal(out.text, 'Đính kèm hợp đồng PDF');
    assert.ok(out.file);
    assert.equal(out.file.name, 'hop-dong-mat-2026.pdf');
    assert.equal(out.file.type, 'application/pdf');
    assert.equal(out.file.size, fileData.length);
    assert.deepEqual(out.file.data, fileData);
});

test('decryptPayload đọc tương thích ngược gói tin v1 (chỉ văn bản)', async () => {
    const rootKey = zk.randomKey();
    const v1 = await zk.encryptText('văn bản kiểu v1', rootKey);

    const out = await zk.decryptPayload(v1.container, rootKey);
    assert.equal(out.text, 'văn bản kiểu v1');
    assert.equal(out.file, null);
});

/* ---------------- Gói tin v3 & v4: Tệp lớn chia khối (STREAM AEAD) ---------------- */

test('chia khối & giải mã trọn vòng cho tệp nhiều khối lẻ', async () => {
    const rootKey = zk.randomKey();
    const original = new Uint8Array(10_500);
    for (let i = 0; i < original.length; i++) original[i] = (i * 31 + 7) & 0xff;

    const { cipher, totalChunks, parts } = await zk.splitAndEncryptBytes(original, { chunkSize: 2048 });
    assert.equal(totalChunks, 6); // 5 khối 2048B + 1 khối cuối 260B
    assert.equal(parts.length, 6);
    assert.equal(parts[0][0], zk.VERSION_CHUNK_PART);
    assert.equal(parts[0].length, 1 + 2048 + 16);
    assert.equal(parts[5].length, 1 + 260 + 16);

    const manifest = await zk.encryptManifest(
        {
            text: 'Bản sao lưu video nhiều khối',
            file: {
                name: 'bai-giang-2026.mp4',
                type: 'video/mp4',
                size: original.length,
                blobId: cipher.blobId,
                fileKey: cipher.fileKey,
                noncePrefix: cipher.noncePrefix,
                chunkSize: cipher.chunkSize,
                totalChunks
            }
        },
        rootKey
    );
    assert.equal(manifest.container[0], zk.VERSION_CHUNKED);

    // Manifest mã hoá không rò rỉ tên tệp hay MIME type
    const rawManifestStr = Buffer.from(manifest.container).toString('latin1');
    assert.equal(rawManifestStr.includes('bai-giang-2026.mp4'), false);
    assert.equal(rawManifestStr.includes('video/mp4'), false);

    const opened = await zk.decryptPayload(manifest.container, rootKey);
    assert.equal(opened.text, 'Bản sao lưu video nhiều khối');
    assert.equal(opened.file.chunked, true);
    assert.equal(opened.file.name, 'bai-giang-2026.mp4');
    assert.equal(opened.file.totalChunks, 6);

    const rebuilt = await zk.decryptAndJoinChunks(parts, opened.file);
    assert.deepEqual(rebuilt, original);
});

test('tệp rỗng (0 byte) và tệp chia hết chẵn cho chunkSize đều xử lý chính xác', async () => {
    // 1. Tệp 0 byte -> vẫn có 1 khối xác thực dài đúng 17 byte
    const emptySplit = await zk.splitAndEncryptBytes(new Uint8Array(0), { chunkSize: 1024 });
    assert.equal(emptySplit.totalChunks, 1);
    assert.equal(emptySplit.parts[0].length, zk.MIN_CHUNK_PART_BYTES);
    const emptyOut = await zk.decryptAndJoinChunks(emptySplit.parts, {
        size: 0,
        blobId: emptySplit.cipher.blobId,
        fileKey: emptySplit.cipher.fileKey,
        noncePrefix: emptySplit.cipher.noncePrefix,
        chunkSize: 1024,
        totalChunks: 1
    });
    assert.equal(emptyOut.length, 0);

    // 2. Tệp 4096 byte chia chẵn cho 2048 -> đúng 2 khối, không dư khối thứ 3
    const exactBytes = nodeCrypto.randomBytes(4096);
    const exactSplit = await zk.splitAndEncryptBytes(exactBytes, { chunkSize: 2048 });
    assert.equal(exactSplit.totalChunks, 2);
    const exactOut = await zk.decryptAndJoinChunks(exactSplit.parts, {
        size: 4096,
        blobId: exactSplit.cipher.blobId,
        fileKey: exactSplit.cipher.fileKey,
        noncePrefix: exactSplit.cipher.noncePrefix,
        chunkSize: 2048,
        totalChunks: 2
    });
    assert.deepEqual(Buffer.from(exactOut), exactBytes);
});

test('chống tráo thứ tự khối, cắt cụt khối cuối và tráo khối giữa hai tệp', async () => {
    const dataA = nodeCrypto.randomBytes(5000);
    const splitA = await zk.splitAndEncryptBytes(dataA, { chunkSize: 2000 });
    assert.equal(splitA.totalChunks, 3);

    const metaA = {
        size: dataA.length,
        blobId: splitA.cipher.blobId,
        fileKey: splitA.cipher.fileKey,
        noncePrefix: splitA.cipher.noncePrefix,
        chunkSize: 2000,
        totalChunks: 3
    };

    // 1. Đảo chỗ khối 0 và khối 1 -> lệch index trong IV & AAD -> AUTH_FAILED
    const swapped = [splitA.parts[1], splitA.parts[0], splitA.parts[2]];
    await assert.rejects(() => zk.decryptAndJoinChunks(swapped, metaA), (e) => e.code === 'AUTH_FAILED');

    // 2. Cắt mất khối cuối và cố lừa rằng khối 1 là khối cuối (isLast = true) -> lệch cờ isLast trong AAD -> AUTH_FAILED
    await assert.rejects(
        () => zk.decryptChunk(splitA.parts[1], splitA.cipher, 1, true),
        (e) => e.code === 'AUTH_FAILED'
    );
    await assert.rejects(
        () => zk.decryptAndJoinChunks(splitA.parts.slice(0, 2), metaA),
        (e) => e.code === 'TRUNCATED_STREAM'
    );

    // 3. Sửa 1 bit ở khối giữa -> AUTH_FAILED
    const corruptedMid = new Uint8Array(splitA.parts[1]);
    corruptedMid[10] ^= 0x80;
    await assert.rejects(
        () => zk.decryptAndJoinChunks([splitA.parts[0], corruptedMid, splitA.parts[2]], metaA),
        (e) => e.code === 'AUTH_FAILED'
    );

    // 4. Lấy khối 0 của tệp B ghép sang tệp A (dù dùng chung fileKey vẫn khác blobId trong AAD) -> AUTH_FAILED
    const splitB = await zk.splitAndEncryptBytes(nodeCrypto.randomBytes(5000), {
        chunkSize: 2000,
        fileKey: splitA.cipher.fileKey,
        noncePrefix: splitA.cipher.noncePrefix
    });
    await assert.rejects(
        () => zk.decryptAndJoinChunks([splitB.parts[0], splitA.parts[1], splitA.parts[2]], metaA),
        (e) => e.code === 'AUTH_FAILED'
    );
});

/* ---------------- Gói tin v5: Kho lưu trữ đa tệp & cây thư mục (Drive) ---------------- */

test('encryptDriveManifest / decryptPayload (v5): cây thư mục lồng nhau nhiều tầng & nhiều tệp', async () => {
    const rootKey = zk.randomKey();
    const split1 = await zk.splitAndEncryptBytes(new TextEncoder().encode('Tài liệu hợp đồng A'), { chunkSize: 1024 });
    const split2 = await zk.splitAndEncryptBytes(new TextEncoder().encode('Bảng tính ngân sách B'), { chunkSize: 1024 });

    const nodes = [
        { id: 'f_work', type: 'folder', parentId: 'root', name: 'Công việc' },
        { id: 'f_2026', type: 'folder', parentId: 'f_work', name: 'Dự án 2026' },
        {
            id: 'n_doc1',
            type: 'file',
            parentId: 'f_2026',
            name: 'hop-dong-A.pdf',
            mime: 'application/pdf',
            size: split1.size,
            blobId: split1.cipher.blobId,
            fileKey: split1.cipher.fileKey,
            noncePrefix: split1.cipher.noncePrefix,
            chunkSize: 1024,
            totalChunks: split1.totalChunks
        },
        {
            id: 'n_doc2',
            type: 'file',
            parentId: 'root',
            name: 'ngan-sach-B.xlsx',
            mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            size: split2.size,
            blobId: split2.cipher.blobId,
            fileKey: split2.cipher.fileKey,
            noncePrefix: split2.cipher.noncePrefix,
            chunkSize: 1024,
            totalChunks: split2.totalChunks
        }
    ];

    const sealed = await zk.encryptDriveManifest({ text: 'Kho chung phòng R&D', nodes }, rootKey);
    assert.equal(sealed.container[0], zk.VERSION_DRIVE);
    assert.equal(sealed.blobIds.length, 2);

    // Không rò rỉ tên thư mục hay tên tệp trong bản mã
    const rawStr = Buffer.from(sealed.container).toString('latin1');
    assert.equal(rawStr.includes('Dự án 2026'), false);
    assert.equal(rawStr.includes('hop-dong-A.pdf'), false);
    assert.equal(rawStr.includes('ngan-sach-B.xlsx'), false);

    const out = await zk.decryptPayload(sealed.container, rootKey);
    assert.equal(out.isDrive, true);
    assert.equal(out.text, 'Kho chung phòng R&D');
    assert.equal(out.nodes.length, 4);
    assert.equal(out.file, null); // Vì có > 1 tệp nên không rút gọn thành single file

    // Kiểm tra gom cây con đệ quy của thư mục f_work (phải gồm f_work, f_2026, n_doc1)
    const sub = zk.collectSubtreeIds(out.nodes, 'f_work');
    assert.deepEqual(Array.from(sub).sort(), ['f_2026', 'f_work', 'n_doc1']);
});

test('validateDriveNodes chặn chu trình thư mục (cycle), parent mồ côi và tên không hợp lệ', async () => {
    // 1. Chu trình A -> B -> A
    await assert.rejects(
        () => zk.validateDriveNodes([
            { id: 'f_a', type: 'folder', parentId: 'f_b', name: 'A' },
            { id: 'f_b', type: 'folder', parentId: 'f_a', name: 'B' }
        ]),
        (e) => e.code === 'CYCLE_DETECTED'
    );

    // 2. Thư mục trỏ tới parent không tồn tại
    await assert.rejects(
        () => zk.validateDriveNodes([
            { id: 'f_orphan', type: 'folder', parentId: 'khong_co', name: 'Mồ côi' }
        ]),
        (e) => e.code === 'BAD_PARENT'
    );

    // 3. Tên chứa dấu gạch chéo đường dẫn bị từ chối
    await assert.rejects(
        () => zk.validateDriveNodes([
            { id: 'f_bad', type: 'folder', parentId: 'root', name: '../thoat-ra-ngoai' }
        ]),
        (e) => e.code === 'BAD_NODE_NAME'
    );
});
