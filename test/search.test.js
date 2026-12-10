'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const zkSearch = require('../src/search.js');

test('normalizeVietnamese: chuẩn hoá tiếng Việt có dấu và chữ đ/Đ', () => {
    assert.equal(zkSearch.normalizeVietnamese('Dự án Định kỳ 2026.PDF'), 'du an dinh ky 2026.pdf');
    assert.equal(zkSearch.normalizeVietnamese('  Báo   cáo   tuần 4  '), 'bao cao tuan 4');
});

test('damerauLevenshtein: tính đúng khoảng cách chèn, xoá, thay thế và hoán vị', () => {
    assert.equal(zkSearch.damerauLevenshtein('abc', 'abc'), 0);
    assert.equal(zkSearch.damerauLevenshtein('kehoach', 'kehocah'), 1); // hoán vị c-a
    assert.equal(zkSearch.damerauLevenshtein('baocao', 'boacao'), 1);   // hoán vị a-o
    assert.equal(zkSearch.damerauLevenshtein('vault', 'valt'), 1);      // xoá u
    assert.equal(zkSearch.damerauLevenshtein('file', 'files'), 1);      // thêm s
});

test('searchDriveNodes: tìm kiếm không dấu, sửa lỗi gõ sai, đa từ khoá, lọc loại & highlight đúng vị trí', () => {
    const nodes = [
        { id: 'f_proj', type: 'folder', parentId: 'root', name: 'Dự án 2026', updatedAt: 1000 },
        { id: 'n_plan', type: 'file', parentId: 'f_proj', name: 'ke-hoach.txt', mime: 'text/plain', updatedAt: 2000 },
        { id: 'n_rep', type: 'file', parentId: 'f_proj', name: 'Báo cáo tuần 4.pdf', mime: 'application/pdf', updatedAt: 3000 },
        { id: 'n_img', type: 'file', parentId: 'root', name: 'anh-chup-man-hinh.png', mime: 'image/png', updatedAt: 4000 },
        { id: 'n_bin', type: 'file', parentId: 'root', name: 'du-lieu-lon.bin', mime: 'application/octet-stream', updatedAt: 5000 }
    ];
    const getFolderPath = (pid) => (pid === 'f_proj' ? 'Kho gốc / Dự án 2026' : 'Kho gốc');

    // 1. Tìm không dấu tiếng Việt & kiểm tra range highlight ánh xạ đúng về chuỗi gốc có dấu
    const res1 = zkSearch.searchDriveNodes(nodes, 'bao cao', { getFolderPath });
    assert.equal(res1.length, 1);
    assert.equal(res1[0].node.id, 'n_rep');
    assert.deepEqual(
        res1[0].matchRanges.map(([s, e]) => res1[0].node.name.slice(s, e)),
        ['Báo', 'cáo']
    );

    // 2. Chịu lỗi gõ đảo chữ cái (Damerau-Levenshtein)
    const res2 = zkSearch.searchDriveNodes(nodes, 'kehoach', { getFolderPath });
    assert.ok(res2.some((r) => r.node.id === 'n_plan'));

    const resTypo = zkSearch.searchDriveNodes(nodes, 'kehocah', { getFolderPath });
    assert.equal(resTypo.length, 1);
    assert.equal(resTypo[0].node.id, 'n_plan');
    assert.equal(resTypo[0].matchKind, 'typo');

    // 3. Đa từ khoá kết hợp đường dẫn thư mục + loại tệp
    const resMulti = zkSearch.searchDriveNodes(nodes, 'du an pdf', { getFolderPath });
    assert.equal(resMulti.length, 1);
    assert.equal(resMulti[0].node.id, 'n_rep');

    // 4. Lọc theo typeFilter
    const imgs = zkSearch.searchDriveNodes(nodes, '', { typeFilter: 'image', getFolderPath });
    assert.deepEqual(imgs.map((r) => r.node.id), ['n_img']);

    const folders = zkSearch.searchDriveNodes(nodes, '', { typeFilter: 'folder', getFolderPath });
    assert.deepEqual(folders.map((r) => r.node.id), ['f_proj']);
});

test('rankRecentlyOpened: xếp hạng theo Frecency (ưu tiên mở gần đây & nhiều lần), bỏ qua thư mục và giới hạn số lượng', () => {
    const now = 1_700_000_000_000;
    const nodes = [
        { id: 'f_dir', type: 'folder', parentId: 'root', name: 'Thư mục', updatedAt: now },
        { id: 'n_old', type: 'file', parentId: 'root', name: 'cu.txt', updatedAt: now - 10 * 86400 * 1000 },
        { id: 'n_recent_once', type: 'file', parentId: 'root', name: 'vua-mo.txt', updatedAt: now - 3600 * 1000 },
        { id: 'n_freq', type: 'file', parentId: 'root', name: 'hay-mo.txt', updatedAt: now - 5 * 86400 * 1000 },
        { id: 'n_edited', type: 'file', parentId: 'root', name: 'moi-sua.txt', updatedAt: now - 60_000 }
    ];

    const accessMap = new Map([
        ['n_recent_once', { lastOpenedAt: now - 120_000, openCount: 1 }],
        ['n_freq', { lastOpenedAt: now - 300_000, openCount: 8 }],
        ['n_deleted', { lastOpenedAt: now - 10_000, openCount: 5 }]
    ]);

    const ranked = zkSearch.rankRecentlyOpened(nodes, accessMap, { now, limit: 3 });
    assert.equal(ranked.length, 3);
    assert.equal(ranked.some((r) => r.node.id === 'f_dir'), false);
    assert.equal(ranked.some((r) => r.node.id === 'n_deleted'), false);
    // Cả hai tệp được mở đứng đầu trước tệp chỉ mới chỉnh sửa
    assert.equal(ranked[0].node.id, 'n_freq');
    assert.equal(ranked[1].node.id, 'n_recent_once');
    assert.equal(ranked[2].node.id, 'n_edited');
    assert.equal(ranked[2].isOpened, false);
});
