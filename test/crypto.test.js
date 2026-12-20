/**
 * Test cho crypto.js — Dẫn xuất khoá HKDF, chia khối STREAM AEAD (0x04)
 * và Bản đồ Kho cây thư mục lồng nhau Drive Manifest (0x05).
 *
 * Chạy: node --test test/crypto.test.js
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const nodeCrypto = require('node:crypto');

const zk = require('../src/crypto.js');

function serverId(authKeyB64) {
    const auth = Buffer.from(authKeyB64, 'base64url');
    return nodeCrypto.createHash('sha256')
        .update('zkv1/id')
        .update(auth)
        .digest()
        .subarray(0, 16)
        .toString('hex');
}

/* ---------------- 1. Dẫn xuất khoá (HKDF-SHA256) ---------------- */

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
    assert.equal(d.id.length, 32);
    assert.equal(d.authKey.length, 32);
});

test('key sai kích thước bị từ chối', async () => {
    await assert.rejects(() => zk.deriveKeys(new Uint8Array(16)), (e) => e.code === 'BAD_KEY');
});

/* ---------------- 2. Chia khối tệp lớn STREAM AEAD (0x04) ---------------- */

test('chia khối & giải mã trọn vòng cho tệp nhiều khối lẻ', async () => {
    const original = new Uint8Array(10_500);
    for (let i = 0; i < original.length; i++) original[i] = (i * 31 + 7) & 0xff;

    const { cipher, totalChunks, parts } = await zk.splitAndEncryptBytes(original, { chunkSize: 2048 });
    assert.equal(totalChunks, 6); // 5 khối 2048B + 1 khối cuối 260B
    assert.equal(parts.length, 6);
    assert.equal(parts[0][0], zk.VERSION_CHUNK_PART);
    assert.equal(parts[0].length, 1 + 2048 + 16);
    assert.equal(parts[5].length, 1 + 260 + 16);

    const rebuilt = await zk.decryptAndJoinChunks(parts, {
        size: original.length,
        blobId: cipher.blobId,
        fileKey: cipher.fileKey,
        noncePrefix: cipher.noncePrefix,
        chunkSize: 2048,
        totalChunks
    });
    assert.deepEqual(rebuilt, original);
});

test('tệp rỗng (0 byte) và tệp chia hết chẵn cho chunkSize đều xử lý chính xác', async () => {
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

test('chống tráo thứ tự khối, cắt cụt khối cuối, sửa bit và tráo khối giữa hai tệp', async () => {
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

    // 1. Đảo chỗ khối 0 và khối 1 -> AUTH_FAILED
    const swapped = [splitA.parts[1], splitA.parts[0], splitA.parts[2]];
    await assert.rejects(() => zk.decryptAndJoinChunks(swapped, metaA), (e) => e.code === 'AUTH_FAILED');

    // 2. Cắt mất khối cuối và cố lừa khối 1 là khối cuối (isLast = true) -> AUTH_FAILED & TRUNCATED_STREAM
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

    // 4. Lấy khối 0 của tệp B ghép sang tệp A -> khác blobId trong AAD -> AUTH_FAILED
    const splitB = await zk.splitAndEncryptBytes(nodeCrypto.randomBytes(5000), {
        chunkSize: 2000,
        fileKey: splitA.cipher.fileKey,
        noncePrefix: splitA.cipher.noncePrefix
    });
    await assert.rejects(
        () => zk.decryptAndJoinChunks([splitB.parts[0], splitA.parts[1], splitA.parts[2]], metaA),
        (e) => e.code === 'AUTH_FAILED'
    );

    // 5. Đổi byte version của khối -> BAD_VERSION
    const badVerPart = new Uint8Array(splitA.parts[0]);
    badVerPart[0] = 0x99;
    await assert.rejects(
        () => zk.decryptChunk(badVerPart, splitA.cipher, 0, false),
        (e) => e.code === 'BAD_VERSION'
    );
});

/* ---------------- 3. Bản đồ Kho & Cây thư mục (Drive Manifest 0x05) ---------------- */

test('roundtrip Kho trống (nodes rỗng) và mỗi lần mã hoá sinh IV khác nhau', async () => {
    const rootKey = zk.randomKey();
    const a = await zk.encryptDriveManifest({ nodes: [] }, rootKey);
    const b = await zk.encryptDriveManifest({ nodes: [] }, rootKey);

    assert.equal(a.container[0], zk.VERSION_DRIVE);
    assert.deepEqual(a.blobIds, []);
    assert.notDeepEqual(Array.from(a.container.slice(1, 13)), Array.from(b.container.slice(1, 13)));

    const out = await zk.decryptDriveManifest(a.container, rootKey);
    assert.deepEqual(out.nodes, []);
    assert.deepEqual(out.blobIds, []);
});

test('cây thư mục lồng nhau nhiều tầng (tiếng Việt + emoji) & nhiều tệp không rò rỉ metadata', async () => {
    const rootKey = zk.randomKey();
    const split1 = await zk.splitAndEncryptBytes(new TextEncoder().encode('Tài liệu hợp đồng 🔐'), { chunkSize: 1024 });
    const split2 = await zk.splitAndEncryptBytes(new TextEncoder().encode('Bảng tính ngân sách 2026'), { chunkSize: 1024 });

    const nodes = [
        { id: 'f_work', type: 'folder', parentId: 'root', name: 'Công việc 🔐' },
        { id: 'f_2026', type: 'folder', parentId: 'f_work', name: 'Dự án 2026' },
        {
            id: 'n_doc1',
            type: 'file',
            parentId: 'f_2026',
            name: 'hop-dong-mat.pdf',
            mime: 'application/pdf',
            size: split1.size,
            blobId: split1.cipher.blobId,
            fileKey: split1.cipher.fileKey,
            noncePrefix: split1.cipher.noncePrefix,
            chunkSize: 1024,
            totalChunks: split1.totalChunks
        },
        {
            id: 'n_note',
            type: 'file',
            parentId: 'root',
            name: 'ghi-chu-nhanh.txt',
            mime: 'text/plain; charset=utf-8',
            size: split2.size,
            blobId: split2.cipher.blobId,
            fileKey: split2.cipher.fileKey,
            noncePrefix: split2.cipher.noncePrefix,
            chunkSize: 1024,
            totalChunks: split2.totalChunks
        }
    ];

    const sealed = await zk.encryptDriveManifest({ nodes }, rootKey);
    assert.equal(sealed.container[0], zk.VERSION_DRIVE);
    assert.equal(sealed.blobIds.length, 2);

    // Bản mã hoàn toàn không chứa tên thư mục, tên tệp hay MIME type
    const rawStr = Buffer.from(sealed.container).toString('latin1');
    assert.equal(rawStr.includes('Dự án 2026'), false);
    assert.equal(rawStr.includes('hop-dong-mat.pdf'), false);
    assert.equal(rawStr.includes('application/pdf'), false);

    const out = await zk.decryptDriveManifest(sealed.container, rootKey);
    assert.equal(out.nodes.length, 4);
    assert.equal(out.nodes[0].name, 'Công việc 🔐');

    const sub = zk.collectSubtreeIds(out.nodes, 'f_work');
    assert.deepEqual(Array.from(sub).sort(), ['f_2026', 'f_work', 'n_doc1']);
});

test('chống can thiệp trên gói Drive Manifest (sai key, sửa bit, sửa IV, sửa tag, đổi version, cắt cụt)', async () => {
    const rootKey = zk.randomKey();
    const { container } = await zk.encryptDriveManifest(
        { nodes: [{ id: 'f_1', type: 'folder', parentId: 'root', name: 'Thư mục mật' }] },
        rootKey
    );

    // Sai key
    await assert.rejects(
        () => zk.decryptDriveManifest(container, zk.randomKey()),
        (e) => e.code === 'AUTH_FAILED'
    );

    // Sửa 1 bit trong bản mã
    const badBody = new Uint8Array(container);
    badBody[16] ^= 0x01;
    await assert.rejects(() => zk.decryptDriveManifest(badBody, rootKey), (e) => e.code === 'AUTH_FAILED');

    // Sửa IV
    const badIv = new Uint8Array(container);
    badIv[3] ^= 0x01;
    await assert.rejects(() => zk.decryptDriveManifest(badIv, rootKey), (e) => e.code === 'AUTH_FAILED');

    // Sửa tag
    const badTag = new Uint8Array(container);
    badTag[badTag.length - 1] ^= 0x01;
    await assert.rejects(() => zk.decryptDriveManifest(badTag, rootKey), (e) => e.code === 'AUTH_FAILED');

    // Đổi byte version
    const badVer = new Uint8Array(container);
    badVer[0] = 0x01;
    await assert.rejects(() => zk.decryptDriveManifest(badVer, rootKey), (e) => e.code === 'BAD_VERSION');

    // Cắt ngắn gói tin
    await assert.rejects(
        () => zk.decryptDriveManifest(container.slice(0, 10), rootKey),
        (e) => e.code === 'BAD_CONTAINER'
    );
});

test('validateDriveNodes chặn chu trình thư mục (cycle), parent sai và tên không hợp lệ', async () => {
    await assert.rejects(
        () => zk.validateDriveNodes([
            { id: 'f_a', type: 'folder', parentId: 'f_b', name: 'A' },
            { id: 'f_b', type: 'folder', parentId: 'f_a', name: 'B' }
        ]),
        (e) => e.code === 'CYCLE_DETECTED'
    );

    await assert.rejects(
        () => zk.validateDriveNodes([
            { id: 'f_orphan', type: 'folder', parentId: 'khong_co', name: 'Mồ côi' }
        ]),
        (e) => e.code === 'BAD_PARENT'
    );

    await assert.rejects(
        () => zk.validateDriveNodes([
            { id: 'f_dup', type: 'folder', parentId: 'root', name: 'A' },
            { id: 'f_dup', type: 'folder', parentId: 'root', name: 'B' }
        ]),
        (e) => e.code === 'DUPLICATE_NODE_ID'
    );

    await assert.rejects(
        () => zk.validateDriveNodes([
            { id: 'f_bad', type: 'folder', parentId: 'root', name: '../thoat-ra-ngoai' }
        ]),
        (e) => e.code === 'BAD_NODE_NAME'
    );
});

/* ---------------- 4. Chia sẻ tệp riêng lẻ (Share Manifest 0x06) ---------------- */

test('deriveShareKeys tách miền hoàn toàn với deriveKeys của kho gốc', async () => {
    const rawKey = zk.randomKey();
    const vaultDerived = await zk.deriveKeys(rawKey);
    const shareDerived = await zk.deriveShareKeys(rawKey);

    assert.notEqual(shareDerived.shareId, vaultDerived.id);
    assert.notEqual(shareDerived.authKeyB64, vaultDerived.authKeyB64);
    assert.match(shareDerived.shareId, /^[0-9a-f]{32}$/);
    assert.equal(shareDerived.shareKeyB64.length, 43);

    const fromB64 = await zk.deriveShareKeys(shareDerived.shareKeyB64);
    assert.equal(fromB64.shareId, shareDerived.shareId);
    assert.equal(fromB64.authKeyB64, shareDerived.authKeyB64);
});

test('encryptShareManifest / decryptShareManifest trọn vòng (0x06), không lộ metadata & chống sửa bit', async () => {
    const shareKey = zk.randomKey();
    const split = await zk.splitAndEncryptBytes(new TextEncoder().encode('Báo cáo tài chính Q4'), { chunkSize: 1024 });

    const sealed = await zk.encryptShareManifest({
        mode: 'ro',
        nodeId: 'n_fin',
        name: 'bao-cao-tai-chinh.pdf',
        mime: 'application/pdf',
        size: split.size,
        blobId: split.cipher.blobId,
        fileKey: split.cipher.fileKey,
        noncePrefix: split.cipher.noncePrefix,
        chunkSize: 1024,
        totalChunks: split.totalChunks
    }, shareKey);

    assert.equal(sealed.container[0], zk.VERSION_SHARE);
    const rawStr = Buffer.from(sealed.container).toString('latin1');
    assert.equal(rawStr.includes('bao-cao-tai-chinh.pdf'), false);
    assert.equal(rawStr.includes(split.cipher.fileKey), false);

    const out = await zk.decryptShareManifest(sealed.container, sealed.shareKeyB64);
    assert.equal(out.mode, 'ro');
    assert.equal(out.name, 'bao-cao-tai-chinh.pdf');
    assert.equal(out.blobId, split.cipher.blobId);
    assert.equal(out.fileKey, split.cipher.fileKey);

    await assert.rejects(
        () => zk.decryptShareManifest(sealed.container, zk.randomKey()),
        (e) => e.code === 'AUTH_FAILED'
    );

    const tampered = new Uint8Array(sealed.container);
    tampered[20] ^= 0x01;
    await assert.rejects(
        () => zk.decryptShareManifest(tampered, shareKey),
        (e) => e.code === 'AUTH_FAILED'
    );
});

test('encryptDriveManifest / decryptDriveManifest lưu folderShares kín & tự lọc binding mồ côi', async () => {
    const rootKey = zk.randomKey();
    const shareKey1 = zk.randomKey();
    const shareKey2 = zk.randomKey();
    const d1 = await zk.deriveShareKeys(shareKey1);
    const d2 = await zk.deriveShareKeys(shareKey2);

    const nodes = [
        { id: 'f_live', type: 'folder', parentId: 'root', name: 'Thư mục chia sẻ' }
    ];
    const folderShares = [
        { shareId: d1.shareId, folderId: 'f_live', shareKey: d1.shareKeyB64, createdAt: 1000 },
        { shareId: d2.shareId, folderId: 'f_da_xoa', shareKey: d2.shareKeyB64, createdAt: 2000 }
    ];

    const sealed = await zk.encryptDriveManifest({ nodes, folderShares }, rootKey);
    assert.equal(sealed.folderShares.length, 1);
    assert.equal(sealed.folderShares[0].folderId, 'f_live');

    const rawStr = Buffer.from(sealed.container).toString('latin1');
    assert.equal(rawStr.includes(d1.shareKeyB64), false);

    const dec = await zk.decryptDriveManifest(sealed.container, rootKey);
    assert.equal(dec.folderShares.length, 1);
    assert.equal(dec.folderShares[0].shareId, d1.shareId);
    assert.equal(dec.folderShares[0].shareKey, d1.shareKeyB64);
});

test('buildFolderShareSubtree & encryptShareManifest / decryptShareManifest cho thư mục lồng nhiều cấp (0x06)', async () => {
    const splitA = await zk.splitAndEncryptBytes(new TextEncoder().encode('Tệp trong nhánh'), { chunkSize: 1024 });
    const splitPrivate = await zk.splitAndEncryptBytes(new TextEncoder().encode('Tệp ngoài nhánh'), { chunkSize: 1024 });

    const allNodes = [
        { id: 'f_root_share', type: 'folder', parentId: 'root', name: 'Tài liệu dự án' },
        { id: 'f_sub', type: 'folder', parentId: 'f_root_share', name: 'Báo cáo' },
        {
            id: 'n_in', type: 'file', parentId: 'f_sub', name: 'tom-tat.txt',
            mime: 'text/plain', size: splitA.size, blobId: splitA.cipher.blobId,
            fileKey: splitA.cipher.fileKey, noncePrefix: splitA.cipher.noncePrefix,
            chunkSize: 1024, totalChunks: 1
        },
        {
            id: 'n_out', type: 'file', parentId: 'root', name: 'rieng-tu.txt',
            mime: 'text/plain', size: splitPrivate.size, blobId: splitPrivate.cipher.blobId,
            fileKey: splitPrivate.cipher.fileKey, noncePrefix: splitPrivate.cipher.noncePrefix,
            chunkSize: 1024, totalChunks: 1
        },
        { id: 'f_empty', type: 'folder', parentId: 'root', name: 'Thư mục trống' }
    ];

    const subtree = zk.buildFolderShareSubtree(allNodes, 'f_root_share');
    assert.equal(subtree.name, 'Tài liệu dự án');
    assert.equal(subtree.nodes.length, 2);
    assert.equal(subtree.nodes.find((n) => n.id === 'f_sub').parentId, 'root');
    assert.deepEqual(subtree.blobIds, [splitA.cipher.blobId]);
    assert.equal(subtree.nodes.some((n) => n.id === 'n_out'), false);

    const shareKey = zk.randomKey();
    const sealed = await zk.encryptShareManifest({
        kind: 'folder',
        mode: 'ro',
        rootFolderId: subtree.rootFolderId,
        name: subtree.name,
        nodes: subtree.nodes
    }, shareKey);

    assert.equal(sealed.container[0], zk.VERSION_SHARE);
    assert.equal(sealed.kind, 'folder');
    assert.deepEqual(sealed.blobIds, [splitA.cipher.blobId]);

    const dec = await zk.decryptShareManifest(sealed.container, sealed.shareKeyB64);
    assert.equal(dec.kind, 'folder');
    assert.equal(dec.name, 'Tài liệu dự án');
    assert.equal(dec.nodes.length, 2);
    assert.deepEqual(dec.blobIds, [splitA.cipher.blobId]);

    // Thư mục trống vẫn đóng gói và giải mã hợp lệ
    const emptySub = zk.buildFolderShareSubtree(allNodes, 'f_empty');
    assert.deepEqual(emptySub.nodes, []);
    const sealedEmpty = await zk.encryptShareManifest({
        kind: 'folder',
        mode: 'ro',
        rootFolderId: emptySub.rootFolderId,
        name: emptySub.name,
        nodes: emptySub.nodes
    }, zk.randomKey());
    const decEmpty = await zk.decryptShareManifest(sealedEmpty.container, sealedEmpty.shareKeyB64);
    assert.equal(decEmpty.kind, 'folder');
    assert.equal(decEmpty.nodes.length, 0);

    const tampered = new Uint8Array(sealed.container);
    tampered[20] ^= 0x01;
    await assert.rejects(
        () => zk.decryptShareManifest(tampered, shareKey),
        (e) => e.code === 'AUTH_FAILED'
    );
});

/* ---------------- 4. Lịch sử phiên bản tệp (File Versioning) ---------------- */

test('pushFileVersionSnapshot, restoreFileVersion & deleteFileVersion quản lý vòng đời và giới hạn 10 phiên bản', async () => {
    const makeFileFields = async (text) => {
        const split = await zk.splitAndEncryptBytes(new TextEncoder().encode(text), { chunkSize: 1024 });
        return {
            mime: 'text/plain; charset=utf-8',
            size: split.size,
            blobId: split.cipher.blobId,
            fileKey: split.cipher.fileKey,
            noncePrefix: split.cipher.noncePrefix,
            chunkSize: 1024,
            totalChunks: split.totalChunks
        };
    };

    const f1 = await makeFileFields('Phiên bản 1');
    let node = {
        id: 'n_ver',
        type: 'file',
        parentId: 'root',
        name: 'ghi-chu.txt',
        ...f1,
        createdAt: 1000,
        updatedAt: 1000
    };

    // Đẩy 12 lần cập nhật -> version lên 13, lịch sử giữ tối đa MAX_FILE_VERSIONS (10) bản gần nhất
    const pushedBlobs = [f1.blobId];
    for (let v = 2; v <= 13; v++) {
        const nextFields = await makeFileFields('Phiên bản ' + v);
        pushedBlobs.push(nextFields.blobId);
        node = zk.pushFileVersionSnapshot(node, { ...nextFields, updatedAt: v * 1000 });
    }

    assert.equal(node.version, 13);
    assert.equal(node.versions.length, zk.MAX_FILE_VERSIONS);
    assert.equal(node.versions[0].version, 12);
    assert.equal(node.versions[0].blobId, pushedBlobs[11]);
    assert.equal(node.versions[9].version, 3);
    assert.equal(node.versions[9].blobId, pushedBlobs[2]);

    // Khôi phục về bản v3 -> tạo v14 dùng lại blobId của v3, v13 được đẩy vào lịch sử và không trùng blobId
    const v3BlobId = pushedBlobs[2];
    const v13BlobId = node.blobId;
    const restored = zk.restoreFileVersion(node, v3BlobId, { now: 99_000 });
    assert.equal(restored.version, 14);
    assert.equal(restored.blobId, v3BlobId);
    assert.equal(restored.versions.length, zk.MAX_FILE_VERSIONS);
    assert.equal(restored.versions[0].version, 13);
    assert.equal(restored.versions[0].blobId, v13BlobId);
    assert.equal(restored.versions.some((v) => v.blobId === v3BlobId), false);

    // Xoá bản v13 khỏi lịch sử
    const deleted = zk.deleteFileVersion(restored, v13BlobId);
    assert.equal(deleted.versions.length, zk.MAX_FILE_VERSIONS - 1);
    assert.equal(deleted.versions.some((v) => v.blobId === v13BlobId), false);

    await assert.rejects(
        () => Promise.resolve().then(() => zk.deleteFileVersion(deleted, '00000000000000000000000000000000')),
        (e) => e.code === 'VERSION_NOT_FOUND'
    );
});

test('encryptDriveManifest / decryptDriveManifest giữ blobIds của mọi phiên bản & Share Folder loại bỏ versions', async () => {
    const rootKey = zk.randomKey();
    const s1 = await zk.splitAndEncryptBytes(new TextEncoder().encode('Bản 1'), { chunkSize: 1024 });
    const s2 = await zk.splitAndEncryptBytes(new TextEncoder().encode('Bản 2 mới'), { chunkSize: 1024 });

    let fileNode = {
        id: 'n_doc',
        type: 'file',
        parentId: 'f_shared',
        name: 'tai-lieu.txt',
        mime: 'text/plain',
        size: s1.size,
        blobId: s1.cipher.blobId,
        fileKey: s1.cipher.fileKey,
        noncePrefix: s1.cipher.noncePrefix,
        chunkSize: 1024,
        totalChunks: 1,
        createdAt: 1000,
        updatedAt: 1000
    };
    fileNode = zk.pushFileVersionSnapshot(fileNode, {
        mime: 'text/plain',
        size: s2.size,
        blobId: s2.cipher.blobId,
        fileKey: s2.cipher.fileKey,
        noncePrefix: s2.cipher.noncePrefix,
        chunkSize: 1024,
        totalChunks: 1,
        updatedAt: 2000
    });

    const nodes = [
        { id: 'f_shared', type: 'folder', parentId: 'root', name: 'Thư mục chia sẻ' },
        fileNode
    ];

    const sealed = await zk.encryptDriveManifest({ nodes }, rootKey);
    assert.equal(sealed.blobIds.length, 2);
    assert.ok(sealed.blobIds.includes(s1.cipher.blobId));
    assert.ok(sealed.blobIds.includes(s2.cipher.blobId));

    const dec = await zk.decryptDriveManifest(sealed.container, rootKey);
    const decFile = dec.nodes.find((n) => n.id === 'n_doc');
    assert.equal(decFile.version, 2);
    assert.equal(decFile.versions.length, 1);
    assert.equal(decFile.versions[0].blobId, s1.cipher.blobId);

    // Chia sẻ thư mục tuyệt đối không để lộ lịch sử phiên bản cũ
    const subtree = zk.buildFolderShareSubtree(dec.nodes, 'f_shared');
    assert.deepEqual(subtree.blobIds, [s2.cipher.blobId]);
    const sharedFile = subtree.nodes.find((n) => n.id === 'n_doc');
    assert.equal(sharedFile.versions, undefined);
    assert.equal(sharedFile.version, undefined);
});

test('encryptDriveManifest / decryptDriveManifest lưu recentAccess kín, lọc tệp đã xoá, gộp trùng và giới hạn 20 mục', async () => {
    const rootKey = zk.randomKey();
    const s = await zk.splitAndEncryptBytes(new TextEncoder().encode('data'), { chunkSize: 1024 });

    const nodes = [{ id: 'f_dir', type: 'folder', parentId: 'root', name: 'Thư mục' }];
    const rawRecent = [];
    for (let i = 1; i <= 25; i++) {
        const id = 'n_file_' + i;
        nodes.push({
            id, type: 'file', parentId: 'root', name: 'file-' + i + '.txt',
            mime: 'text/plain', size: s.size, blobId: s.cipher.blobId,
            fileKey: s.cipher.fileKey, noncePrefix: s.cipher.noncePrefix,
            chunkSize: 1024, totalChunks: 1
        });
        rawRecent.push({ nodeId: id, lastOpenedAt: 1000 + i * 100, openCount: i });
    }
    // Thêm trùng nodeId, thư mục và tệp không tồn tại
    rawRecent.push({ nodeId: 'n_file_25', lastOpenedAt: 99999, openCount: 42 });
    rawRecent.push({ nodeId: 'f_dir', lastOpenedAt: 88888, openCount: 10 });
    rawRecent.push({ nodeId: 'n_deleted', lastOpenedAt: 77777, openCount: 5 });

    const sealed = await zk.encryptDriveManifest({ nodes, recentAccess: rawRecent }, rootKey);
    assert.equal(sealed.recentAccess.length, zk.MAX_RECENT_ACCESS);
    assert.equal(sealed.recentAccess[0].nodeId, 'n_file_25');
    assert.equal(sealed.recentAccess[0].lastOpenedAt, 99999);
    assert.equal(sealed.recentAccess[0].openCount, 42);
    assert.equal(sealed.recentAccess.some((r) => r.nodeId === 'f_dir' || r.nodeId === 'n_deleted'), false);

    const rawStr = Buffer.from(sealed.container).toString('latin1');
    assert.equal(rawStr.includes('n_file_25'), false);

    const dec = await zk.decryptDriveManifest(sealed.container, rootKey);
    assert.equal(dec.recentAccess.length, zk.MAX_RECENT_ACCESS);
    assert.equal(dec.recentAccess[0].nodeId, 'n_file_25');
    assert.equal(dec.recentAccess[0].openCount, 42);
});

test('deriveDropKeys tách miền và encryptDropInfo / decryptDropInfo (0x08)', async () => {
    const token = zk.randomKey();
    const dVault = await zk.deriveKeys(token);
    const dShare = await zk.deriveShareKeys(token);
    const dDrop = await zk.deriveDropKeys(token);

    assert.notEqual(dDrop.dropId, dVault.id);
    assert.notEqual(dDrop.dropId, dShare.shareId);
    assert.notEqual(dDrop.authKeyB64, dVault.authKeyB64);
    assert.notEqual(dDrop.authKeyB64, dShare.authKeyB64);

    const kp = await zk.generateDropKeyPair();
    assert.equal(kp.pubKeyBytes.length, zk.ECDH_PUB_BYTES);
    assert.equal(kp.pubKeyBytes[0], 0x04);

    const sealed = await zk.encryptDropInfo({
        title: 'Nộp hồ sơ ứng viên 2026',
        description: 'Chỉ chủ kho giải mã được tệp gửi lên.',
        pubKey: kp.pubKeyB64
    }, token);
    assert.equal(sealed.container[0], zk.VERSION_DROP_INFO);
    assert.equal(sealed.dropId, dDrop.dropId);

    const textView = new TextDecoder('latin1').decode(sealed.container);
    assert.equal(textView.includes('Nộp hồ sơ'), false);

    const opened = await zk.decryptDropInfo(sealed.container, sealed.dropTokenB64);
    assert.equal(opened.title, 'Nộp hồ sơ ứng viên 2026');
    assert.equal(opened.description, 'Chỉ chủ kho giải mã được tệp gửi lên.');
    assert.equal(opened.pubKey, kp.pubKeyB64);

    const flipped = new Uint8Array(sealed.container);
    flipped[18] ^= 0x01;
    await assert.rejects(() => zk.decryptDropInfo(flipped, token), (e) => e.code === 'AUTH_FAILED');
    await assert.rejects(() => zk.decryptDropInfo(sealed.container, zk.randomKey()), (e) => e.code === 'AUTH_FAILED');
});

test('encryptDropEnvelope / decryptDropEnvelope ECIES P-256 (0x07) & folderDrops trong Drive Manifest (0x05)', async () => {
    const kp = await zk.generateDropKeyPair();
    const wrongKp = await zk.generateDropKeyPair();

    const fileBytes = new TextEncoder().encode('Hồ sơ bí mật tiếng Việt');
    const split = await zk.splitAndEncryptBytes(fileBytes, { chunkSize: 1024 });

    const envPayload = {
        name: 'ho-so-ứng-viên.txt',
        mime: 'text/plain',
        size: split.size,
        blobId: split.cipher.blobId,
        fileKey: split.cipher.fileKey,
        noncePrefix: split.cipher.noncePrefix,
        chunkSize: 1024,
        totalChunks: 1,
        note: 'Ứng viên Nguyễn Văn A'
    };

    const env1 = await zk.encryptDropEnvelope(envPayload, kp.pubKeyB64);
    const env2 = await zk.encryptDropEnvelope(envPayload, kp.pubKeyB64);
    assert.equal(env1.container[0], zk.VERSION_DROP_ENVELOPE);
    assert.ok(env1.container.length >= zk.MIN_DROP_ENVELOPE_BYTES);
    assert.notDeepEqual(env1.container.slice(1, 66), env2.container.slice(1, 66));

    const dec = await zk.decryptDropEnvelope(env1.container, kp.privKeyB64, kp.pubKeyB64);
    assert.equal(dec.name, 'ho-so-ứng-viên.txt');
    assert.equal(dec.blobId, split.cipher.blobId);
    assert.equal(dec.fileKey, split.cipher.fileKey);
    assert.equal(dec.note, 'Ứng viên Nguyễn Văn A');

    const emptyCipher = await zk.createFileCipher({ chunkSize: 1024 });
    const emptyEnv = await zk.encryptDropEnvelope({
        name: 'rong.bin',
        size: 0,
        blobId: emptyCipher.blobId,
        fileKey: emptyCipher.fileKey,
        noncePrefix: emptyCipher.noncePrefix,
        chunkSize: 1024,
        totalChunks: 1
    }, kp.pubKeyB64);
    const decEmpty = await zk.decryptDropEnvelope(emptyEnv.container, kp.privKeyB64, kp.pubKeyB64);
    assert.equal(decEmpty.size, 0);

    await assert.rejects(
        () => zk.decryptDropEnvelope(env1.container, wrongKp.privKeyB64, kp.pubKeyB64),
        (e) => e.code === 'AUTH_FAILED'
    );
    await assert.rejects(
        () => zk.decryptDropEnvelope(env1.container, kp.privKeyB64, wrongKp.pubKeyB64),
        (e) => e.code === 'AUTH_FAILED'
    );
    const badEph = new Uint8Array(env1.container);
    badEph[5] ^= 0xff;
    await assert.rejects(
        () => zk.decryptDropEnvelope(badEph, kp.privKeyB64, kp.pubKeyB64),
        (e) => e.code === 'AUTH_FAILED'
    );

    const rootKey = zk.randomKey();
    const dropRoot = await zk.deriveDropKeys(zk.randomKey());
    const dropSub = await zk.deriveDropKeys(zk.randomKey());
    const dropGone = await zk.deriveDropKeys(zk.randomKey());

    const sealedDrive = await zk.encryptDriveManifest({
        nodes: [{ id: 'f_inbox', type: 'folder', parentId: 'root', name: 'Nhận bài' }],
        folderDrops: [
            {
                dropId: dropRoot.dropId,
                folderId: 'root',
                dropToken: dropRoot.dropTokenB64,
                pubKey: kp.pubKeyB64,
                privKey: kp.privKeyB64,
                title: 'Hòm gốc',
                description: ''
            },
            {
                dropId: dropSub.dropId,
                folderId: 'f_inbox',
                dropToken: dropSub.dropTokenB64,
                pubKey: kp.pubKeyB64,
                privKey: kp.privKeyB64,
                title: 'Hòm thư mục con',
                description: 'Nộp trước thứ 6'
            },
            {
                dropId: dropGone.dropId,
                folderId: 'f_deleted',
                dropToken: dropGone.dropTokenB64,
                pubKey: kp.pubKeyB64,
                privKey: kp.privKeyB64,
                title: 'Thư mục không tồn tại',
                description: ''
            }
        ]
    }, rootKey);

    assert.equal(sealedDrive.folderDrops.length, 2);
    const decDrive = await zk.decryptDriveManifest(sealedDrive.container, rootKey);
    assert.equal(decDrive.folderDrops.length, 2);
    assert.equal(decDrive.folderDrops.some((d) => d.dropId === dropRoot.dropId && d.folderId === 'root'), true);
    assert.equal(decDrive.folderDrops.some((d) => d.dropId === dropSub.dropId && d.folderId === 'f_inbox'), true);
});

test('encryptDriveManifest / decryptDriveManifest lưu fileShares, trash[] (kèm versions) & purgeExpiredTrashEntries', async () => {
    const rootKey = zk.randomKey();
    const sActive = await zk.splitAndEncryptBytes(new TextEncoder().encode('Đang dùng'), { chunkSize: 1024 });
    const sTrashOld = await zk.splitAndEncryptBytes(new TextEncoder().encode('Trong thùng rác v1'), { chunkSize: 1024 });
    const sTrash = await zk.splitAndEncryptBytes(new TextEncoder().encode('Trong thùng rác v2'), { chunkSize: 1024 });

    let trashedFile = {
        id: 'n_trash', type: 'file', parentId: 'f_old', name: 'rac.txt',
        mime: 'text/plain', size: sTrashOld.size, blobId: sTrashOld.cipher.blobId,
        fileKey: sTrashOld.cipher.fileKey, noncePrefix: sTrashOld.cipher.noncePrefix,
        chunkSize: 1024, totalChunks: 1, createdAt: 1000, updatedAt: 1000
    };
    trashedFile = zk.pushFileVersionSnapshot(trashedFile, {
        mime: 'text/plain', size: sTrash.size, blobId: sTrash.cipher.blobId,
        fileKey: sTrash.cipher.fileKey, noncePrefix: sTrash.cipher.noncePrefix,
        chunkSize: 1024, totalChunks: 1, updatedAt: 2000
    });

    const shareKey1 = zk.randomKey();
    const d1 = await zk.deriveShareKeys(shareKey1);
    const shareKeyRemoved = zk.randomKey();
    const dRemoved = await zk.deriveShareKeys(shareKeyRemoved);
    const fakeRemovedBlob = '0123456789abcdef0123456789abcdef';

    const nowTs = 10_000_000;
    const sealed = await zk.encryptDriveManifest({
        nodes: [{
            id: 'n_active', type: 'file', parentId: 'root', name: 'active.txt',
            mime: 'text/plain', size: sActive.size, blobId: sActive.cipher.blobId,
            fileKey: sActive.cipher.fileKey, noncePrefix: sActive.cipher.noncePrefix,
            chunkSize: 1024, totalChunks: 1
        }],
        fileShares: [
            {
                shareId: d1.shareId,
                blobId: sActive.cipher.blobId,
                nodeId: 'n_active',
                shareKey: zk.bytesToBase64Url(shareKey1),
                createdAt: nowTs
            },
            {
                shareId: dRemoved.shareId,
                blobId: fakeRemovedBlob,
                nodeId: 'n_gone',
                shareKey: zk.bytesToBase64Url(shareKeyRemoved),
                createdAt: nowTs
            }
        ],
        trash: [
            {
                id: 't_keep',
                deletedAt: nowTs - 1000,
                purgeAt: nowTs + 60_000,
                originalParentId: 'root',
                originalPath: 'Kho gốc',
                rootNodeId: 'f_old',
                nodes: [
                    { id: 'f_old', type: 'folder', parentId: 'root', name: 'Thư mục cũ' },
                    trashedFile
                ]
            },
            {
                id: 't_expired',
                deletedAt: nowTs - 100_000,
                purgeAt: nowTs - 1,
                originalParentId: 'root',
                originalPath: 'Kho gốc',
                rootNodeId: 'f_old_2',
                nodes: [{ id: 'f_old_2', type: 'folder', parentId: 'root', name: 'Hết hạn' }]
            }
        ]
    }, rootKey);

    assert.equal(sealed.fileShares.length, 1);
    assert.equal(sealed.fileShares[0].shareId, d1.shareId);
    assert.deepEqual(sealed.activeBlobIds, [sActive.cipher.blobId]);
    assert.equal(sealed.trashBlobIds.includes(sTrash.cipher.blobId), true);
    assert.equal(sealed.trashBlobIds.includes(sTrashOld.cipher.blobId), true);
    // blobIds phải chứa cả tệp đang hoạt động lẫn tệp (cùng lịch sử versions) trong Thùng rác
    assert.equal(sealed.blobIds.includes(sActive.cipher.blobId), true);
    assert.equal(sealed.blobIds.includes(sTrash.cipher.blobId), true);
    assert.equal(sealed.blobIds.includes(sTrashOld.cipher.blobId), true);

    const dec = await zk.decryptDriveManifest(sealed.container, rootKey);
    assert.equal(dec.fileShares.length, 1);
    assert.equal(dec.trash.length, 2);
    assert.equal(dec.trash[0].originalPath, 'Kho gốc');

    const { activeTrash, expiredTrash } = zk.purgeExpiredTrashEntries(dec.trash, nowTs);
    assert.equal(activeTrash.length, 1);
    assert.equal(activeTrash[0].id, 't_keep');
    assert.equal(expiredTrash.length, 1);
    assert.equal(expiredTrash[0].id, 't_expired');
});

test('Local Keyring (0x09) PIN mode: PBKDF2 + AES-256-GCM, chống sai PIN, sửa bit, khử trùng & giới hạn 50 mục', async () => {
    assert.equal(zk.VERSION_LOCAL_KEYRING, 0x09);
    assert.equal(zk.LOCAL_KEYRING_PBKDF2_ITERATIONS, 310000);
    assert.equal(zk.MAX_KEYRING_ENTRIES, 50);

    const k1 = zk.randomKey();
    const k2 = zk.randomKey();
    const key1 = 'ZKV1-' + zk.bytesToBase64Url(k1);
    const key2 = 'ZKV1-' + zk.bytesToBase64Url(k2);

    const env = await zk.encryptLocalKeyringWithPin([
        { id: 'k_a', name: 'Kho cá nhân\u0007', key: key1, savedAt: 1000 },
        { id: 'k_b', name: 'Kho công việc', key: key2, savedAt: 2000 },
        { id: 'k_a2', name: 'Kho cá nhân mới', key: key1, savedAt: 3000 }
    ], '2468', { iterations: 10000 });

    assert.equal(env.v, 0x09);
    assert.equal(env.mode, 'pin');
    assert.equal(env.iterations, 10000);
    assert.equal(JSON.stringify(env).includes('Kho cá nhân'), false);
    assert.equal(JSON.stringify(env).includes(key1), false);

    const dec = await zk.decryptLocalKeyringWithPin(env, '2468');
    assert.equal(dec.length, 2);
    assert.equal(dec[0].key, key2);
    assert.equal(dec[1].key, key1);
    assert.equal(dec[1].name, 'Kho cá nhân mới');

    await assert.rejects(() => zk.decryptLocalKeyringWithPin(env, '9999'), (err) => err.code === 'KEYRING_BAD_PIN');
    await assert.rejects(() => zk.encryptLocalKeyringWithPin(dec, '12', { iterations: 10000 }), (err) => err.code === 'BAD_PIN');
    await assert.rejects(() => zk.encryptLocalKeyringWithPin([{ name: 'Lỗi', key: 'INVALID' }], '1234', { iterations: 10000 }), (err) => err.code === 'KEYRING_BAD_KEY');

    const rawBytes = zk.base64UrlToBytes(env.dataB64u);
    rawBytes[rawBytes.length - 1] ^= 0xff;
    const tampered = { ...env, dataB64u: zk.bytesToBase64Url(rawBytes) };
    await assert.rejects(() => zk.decryptLocalKeyringWithPin(tampered, '2468'), (err) => err.code === 'KEYRING_BAD_PIN');

    const many = Array.from({ length: 55 }, (_, i) => ({
        id: 'm_' + i,
        name: 'Kho ' + i,
        key: 'ZKV1-' + zk.bytesToBase64Url(zk.randomKey()),
        savedAt: 10000 + i
    }));
    const capped = zk.normalizeKeyringEntries(many);
    assert.equal(capped.length, 50);
    assert.equal(capped[0].name, 'Kho 5');
    assert.equal(capped[49].name, 'Kho 54');
});

test('Local Keyring (0x09) WebAuthn PRF mode: HKDF + AES-256-GCM & chặn replay chéo chế độ', async () => {
    const k1 = zk.randomKey();
    const key1 = 'ZKV1-' + zk.bytesToBase64Url(k1);
    const prfOutput = crypto.getRandomValues(new Uint8Array(32));
    const wrongPrf = crypto.getRandomValues(new Uint8Array(32));
    const credIdB64u = zk.bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)));

    const prfEnv = await zk.encryptLocalKeyringWithPrf([
        { id: 'p_1', name: 'Kho Windows Hello', key: key1, savedAt: 5000 }
    ], prfOutput, { credIdB64u });

    assert.equal(prfEnv.v, 0x09);
    assert.equal(prfEnv.mode, 'webauthn-prf');
    assert.equal(prfEnv.credIdB64u, credIdB64u);
    assert.equal(JSON.stringify(prfEnv).includes('Kho Windows Hello'), false);
    assert.equal(JSON.stringify(prfEnv).includes(key1), false);

    const dec = await zk.decryptLocalKeyringWithPrf(prfEnv, prfOutput);
    assert.equal(dec.length, 1);
    assert.equal(dec[0].name, 'Kho Windows Hello');
    assert.equal(dec[0].key, key1);

    await assert.rejects(() => zk.decryptLocalKeyringWithPrf(prfEnv, wrongPrf), (err) => err.code === 'KEYRING_DECRYPT_FAILED');
    await assert.rejects(() => zk.decryptLocalKeyringWithPin({ ...prfEnv, mode: 'pin', iterations: 10000 }, '1234'), (err) => err.code === 'KEYRING_BAD_PIN');
    await assert.rejects(() => zk.decryptLocalKeyringWithPrf({ ...prfEnv, mode: 'pin' }, prfOutput), (err) => err.code === 'KEYRING_DECRYPT_FAILED');
});

test('Folder Share mode rw (0x06): nhúng kênh drop ECIES, giữ mode/dropId trong Drive Manifest & chặn file rw', async () => {
    const rootKey = zk.randomKey();
    const shareKey = zk.randomKey();
    const dropToken = zk.randomKey();
    const dropDerived = await zk.deriveDropKeys(dropToken);
    const kp = await zk.generateDropKeyPair();
    const folderId = zk.randomNodeId('f');

    const sealedShare = await zk.encryptShareManifest({
        kind: 'folder',
        mode: 'rw',
        rootFolderId: folderId,
        name: 'Dự án cộng tác',
        nodes: [],
        drop: {
            dropId: dropDerived.dropId,
            dropToken: dropDerived.dropTokenB64,
            pubKey: kp.pubKeyB64,
            description: 'Gửi tài liệu bổ sung vào đây'
        },
        updatedAt: Date.now()
    }, shareKey);

    assert.equal(sealedShare.kind, 'folder');
    assert.equal(sealedShare.mode, 'rw');

    const decShare = await zk.decryptShareManifest(sealedShare.container, shareKey);
    assert.equal(decShare.mode, 'rw');
    assert.equal(decShare.drop.dropId, dropDerived.dropId);
    assert.equal(decShare.drop.dropToken, dropDerived.dropTokenB64);
    assert.equal(decShare.drop.pubKey, kp.pubKeyB64);
    assert.equal(decShare.drop.description, 'Gửi tài liệu bổ sung vào đây');

    const sealedDrive = await zk.encryptDriveManifest({
        nodes: [{ id: folderId, type: 'folder', parentId: 'root', name: 'Dự án cộng tác' }],
        folderShares: [{
            shareId: sealedShare.shareId,
            folderId,
            shareKey: sealedShare.shareKeyB64,
            mode: 'rw',
            dropId: dropDerived.dropId,
            createdAt: Date.now()
        }]
    }, rootKey);
    const decDrive = await zk.decryptDriveManifest(sealedDrive.container, rootKey);
    assert.equal(decDrive.folderShares.length, 1);
    assert.equal(decDrive.folderShares[0].mode, 'rw');
    assert.equal(decDrive.folderShares[0].dropId, dropDerived.dropId);

    const fileSplit = await zk.splitAndEncryptBytes(new TextEncoder().encode('hello'));
    await assert.rejects(() => zk.encryptShareManifest({
        kind: 'file',
        mode: 'rw',
        nodeId: 'n_1',
        name: 'note.txt',
        mime: 'text/plain',
        size: 5,
        blobId: fileSplit.cipher.blobId,
        fileKey: fileSplit.cipher.fileKey,
        noncePrefix: fileSplit.cipher.noncePrefix,
        chunkSize: fileSplit.cipher.chunkSize,
        totalChunks: fileSplit.totalChunks,
        updatedAt: Date.now()
    }, shareKey), (err) => err.code === 'BAD_SHARE_MODE');
});
