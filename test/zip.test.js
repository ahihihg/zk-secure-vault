'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const zkZip = require('../src/zip.js');

/**
 * Trình đọc kiểm chứng độc lập tệp ZIP được sinh ra (đọc EOCD + Central Directory + Local Headers + CRC-32).
 */
function parseAndVerifyZip(zipBuf) {
    const dv = new DataView(zipBuf.buffer, zipBuf.byteOffset, zipBuf.byteLength);

    // 1. Tìm EOCD (0x06054b50) ở cuối file
    let eocdOffset = -1;
    for (let i = zipBuf.length - 22; i >= Math.max(0, zipBuf.length - 65557); i--) {
        if (dv.getUint32(i, true) === 0x06054b50) {
            eocdOffset = i;
            break;
        }
    }
    assert.ok(eocdOffset >= 0, 'Phải có bản ghi EOCD hợp lệ');

    const totalEntries = dv.getUint16(eocdOffset + 10, true);
    const cdSize = dv.getUint32(eocdOffset + 12, true);
    const cdOffset = dv.getUint32(eocdOffset + 16, true);
    assert.equal(cdOffset + cdSize, eocdOffset, 'Central Directory phải nằm ngay trước EOCD');

    const decoder = new TextDecoder('utf-8', { fatal: true });
    const parsed = [];
    let pos = cdOffset;

    for (let idx = 0; idx < totalEntries; idx++) {
        assert.equal(dv.getUint32(pos, true), 0x02014b50, 'Central Directory header signature');
        const flags = dv.getUint16(pos + 8, true);
        const method = dv.getUint16(pos + 10, true);
        const cdCrc = dv.getUint32(pos + 16, true);
        const cdSizeComp = dv.getUint32(pos + 20, true);
        const cdSizeUncomp = dv.getUint32(pos + 24, true);
        const nameLen = dv.getUint16(pos + 28, true);
        const extraLen = dv.getUint16(pos + 30, true);
        const commentLen = dv.getUint16(pos + 32, true);
        const extAttrs = dv.getUint32(pos + 38, true);
        const localOffset = dv.getUint32(pos + 42, true);

        assert.equal(method, 0, 'Phương thức lưu trữ phải là STORE (0)');
        assert.ok((flags & 0x0800) !== 0, 'Phải bật cờ UTF-8 (bit 11)');

        const name = decoder.decode(zipBuf.subarray(pos + 46, pos + 46 + nameLen));
        pos += 46 + nameLen + extraLen + commentLen;

        // Đọc Local File Header tương ứng
        assert.equal(dv.getUint32(localOffset, true), 0x04034b50, 'Local File Header signature');
        const lNameLen = dv.getUint16(localOffset + 26, true);
        const lExtraLen = dv.getUint16(localOffset + 28, true);
        const dataStart = localOffset + 30 + lNameLen + lExtraLen;
        const dataEnd = dataStart + cdSizeUncomp;
        const data = zipBuf.subarray(dataStart, dataEnd);

        const actualCrc = zkZip.crc32(data);
        assert.equal(actualCrc, cdCrc, `CRC-32 của "${name}" phải khớp`);
        assert.equal(cdSizeComp, cdSizeUncomp);

        const isDir = name.endsWith('/');
        if (!isDir) {
            assert.equal(dv.getUint32(dataEnd, true), 0x08074b50, 'Phải có Data Descriptor sau tệp');
            assert.equal(dv.getUint32(dataEnd + 4, true), cdCrc);
            assert.equal(dv.getUint32(dataEnd + 12, true), cdSizeUncomp);
        } else {
            assert.equal(extAttrs & 0x10, 0x10, 'Thư mục phải có bit thuộc tính directory');
        }

        parsed.push({ name, isDir, data: Buffer.from(data) });
    }

    assert.equal(pos, cdOffset + cdSize);
    return parsed;
}

test('crc32: khớp vector chuẩn IEEE 802.3 và hỗ trợ cập nhật theo từng lát cắt', () => {
    const sample = new TextEncoder().encode('123456789');
    assert.equal(zkZip.crc32(sample), 0xcbf43926);

    let state = zkZip.crc32Init();
    state = zkZip.crc32Update(state, sample.subarray(0, 4));
    state = zkZip.crc32Update(state, sample.subarray(4, 7));
    state = zkZip.crc32Update(state, sample.subarray(7));
    assert.equal(zkZip.crc32Final(state), 0xcbf43926);
    assert.equal(zkZip.crc32(new Uint8Array(0)), 0x00000000);
});

test('createStreamingZipWriter: đóng gói đa luồng nhiều tệp, tên tiếng Việt UTF-8, thư mục rỗng và tệp 0 byte', async () => {
    const outChunks = [];
    const writable = {
        async write(chunk) {
            outChunks.push(Buffer.from(chunk));
        }
    };

    const noteBytes = Buffer.from('Kế hoạch quý 4 — bảo mật Zero-Knowledge.', 'utf8');
    const binPart1 = Buffer.alloc(1024, 0x41);
    const binPart2 = Buffer.alloc(777, 0x5a);
    const binAll = Buffer.concat([binPart1, binPart2]);

    const zip = zkZip.createStreamingZipWriter(writable);
    await zip.addDirectory('Thư mục trống', 1763513000000);

    await zip.beginFile('Công việc/Dự án 2026/kế-hoạch.txt', 1763513010000);
    await zip.writeFileChunk(noteBytes.subarray(0, 12));
    await zip.writeFileChunk(noteBytes.subarray(12));
    await zip.endFile();

    await zip.beginFile('Công việc/tệp-rỗng.bin', 1763513015000);
    await zip.endFile();

    await zip.beginFile('dữ-liệu-lớn.bin', 1763513020000);
    await zip.writeFileChunk(binPart1);
    await zip.writeFileChunk(binPart2);
    await zip.endFile();

    const summary = await zip.finish();
    assert.equal(summary.entryCount, 4);

    const fullZip = Buffer.concat(outChunks);
    assert.equal(fullZip.length, summary.totalBytes);

    const entries = parseAndVerifyZip(fullZip);
    assert.deepEqual(
        entries.map((e) => e.name),
        [
            'Thư mục trống/',
            'Công việc/Dự án 2026/kế-hoạch.txt',
            'Công việc/tệp-rỗng.bin',
            'dữ-liệu-lớn.bin'
        ]
    );
    assert.deepEqual(entries[1].data, noteBytes);
    assert.equal(entries[2].data.length, 0);
    assert.deepEqual(entries[3].data, binAll);
});

test('collectFolderEntries & normalizeZipPath: trích xuất đúng cây con, giữ thư mục con rỗng và chặn path traversal', () => {
    const nodes = [
        { id: 'f_root', type: 'folder', parentId: 'root', name: 'Dự án' },
        { id: 'f_sub', type: 'folder', parentId: 'f_root', name: 'Tài liệu', updatedAt: 1000 },
        { id: 'f_empty', type: 'folder', parentId: 'f_root', name: 'Trống', updatedAt: 2000 },
        { id: 'n_1', type: 'file', parentId: 'f_sub', name: 'bao-cao.txt', size: 10 },
        { id: 'n_root', type: 'file', parentId: 'f_root', name: 'readme.txt', size: 5 },
        { id: 'n_other', type: 'file', parentId: 'root', name: 'ngoai.txt', size: 99 }
    ];

    const collected = zkZip.collectFolderEntries(nodes, 'f_root');
    assert.deepEqual(
        collected.map((e) => ({ type: e.type, path: e.path })),
        [
            { type: 'file', path: 'Tài liệu/bao-cao.txt' },
            { type: 'dir', path: 'Trống/' },
            { type: 'file', path: 'readme.txt' }
        ]
    );

    const emptyCollected = zkZip.collectFolderEntries(nodes, 'f_empty', { emptyRootName: 'Trống' });
    assert.deepEqual(
        emptyCollected.map((e) => ({ type: e.type, path: e.path })),
        [{ type: 'dir', path: 'Trống/' }]
    );

    assert.throws(() => zkZip.normalizeZipPath('../escape.txt', false));
    assert.throws(() => zkZip.normalizeZipPath('a\\b.txt', false));
});

test('collectSelectedEntries: gộp nhiều tệp/thư mục, khử trùng thư mục con và đổi tên trùng cấp gốc', () => {
    const nodes = [
        { id: 'f_work', type: 'folder', parentId: 'root', name: 'Công việc' },
        { id: 'f_sub', type: 'folder', parentId: 'f_work', name: 'Báo cáo' },
        { id: 'f_empty', type: 'folder', parentId: 'root', name: 'Trống' },
        { id: 'n_in', type: 'file', parentId: 'f_sub', name: 'ke-hoach.txt', size: 10 },
        { id: 'n_dup1', type: 'file', parentId: 'f_work', name: 'readme.txt', size: 12 },
        { id: 'n_dup2', type: 'file', parentId: 'root', name: 'readme.txt', size: 15 },
        { id: 'n_other', type: 'file', parentId: 'root', name: 'bo-qua.txt', size: 20 }
    ];

    const entries = zkZip.collectSelectedEntries(nodes, ['f_work', 'f_sub', 'f_empty', 'n_dup1', 'n_dup2']);
    assert.deepEqual(
        entries.map((e) => ({ type: e.type, path: e.path })),
        [
            { type: 'file', path: 'Công việc/Báo cáo/ke-hoach.txt' },
            { type: 'file', path: 'Công việc/readme.txt' },
            { type: 'dir', path: 'Trống/' },
            { type: 'file', path: 'readme.txt' }
        ]
    );

    const dupTop = zkZip.collectSelectedEntries(nodes, ['n_dup1', 'n_dup2']);
    assert.deepEqual(
        dupTop.map((e) => e.path),
        ['readme.txt', 'readme (1).txt']
    );
});
