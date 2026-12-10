'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const zkDiff = require('../src/diff.js');

function reconstructFromOps(ops) {
    const oldLines = [];
    const newLines = [];
    for (const op of ops) {
        if (op.type === 'equal') {
            oldLines.push(op.text);
            newLines.push(op.text);
        } else if (op.type === 'del') {
            oldLines.push(op.text);
        } else {
            newLines.push(op.text);
        }
    }
    return {
        oldText: oldLines.join('\n'),
        newText: newLines.join('\n')
    };
}

test('diffLines: xử lý chuỗi rỗng và hai văn bản giống hệt nhau', () => {
    const empty = zkDiff.diffLines('', '');
    assert.equal(empty.ops.length, 0);
    assert.equal(empty.rows.length, 0);
    assert.equal(empty.stats.similarity, 1);
    assert.equal(empty.stats.similarityPercent, 100);

    const same = zkDiff.diffLines('Dòng 1\r\nDòng 2\r\n', 'Dòng 1\nDòng 2\n');
    assert.equal(same.stats.algorithm, 'trivial');
    assert.equal(same.stats.added, 0);
    assert.equal(same.stats.removed, 0);
    assert.equal(same.stats.unchanged, 3);
    assert.equal(same.stats.similarityPercent, 100);
});

test('diffLines: LCS DP tính đúng thêm, xoá, thay thế, side-by-side và tỷ lệ tương đồng', () => {
    const oldText = [
        'Mục tiêu dự án',
        'Bước 1: Khởi tạo kho',
        'Bước 2: Mã hoá tạm thời',
        'Bước 3: Lưu trên server'
    ].join('\n');

    const newText = [
        'Mục tiêu dự án',
        'Bước 1: Khởi tạo kho',
        'Bước 2: Mã hoá đầu-cuối Zero-Knowledge',
        'Bước 3: Lưu trên server',
        'Bước 4: Chia sẻ chỉ đọc'
    ].join('\n');

    const res = zkDiff.diffLines(oldText, newText);
    assert.equal(res.stats.algorithm, 'lcs-dp');
    assert.equal(res.stats.oldTotal, 4);
    assert.equal(res.stats.newTotal, 5);
    assert.equal(res.stats.unchanged, 3);
    assert.equal(res.stats.removed, 1);
    assert.equal(res.stats.added, 2);
    assert.equal(res.stats.similarityPercent, 66.7);

    const rebuilt = reconstructFromOps(res.ops);
    assert.equal(rebuilt.oldText, oldText);
    assert.equal(rebuilt.newText, newText);

    const replaceRow = res.rows.find((r) => r.kind === 'replace');
    assert.ok(replaceRow, 'Phải gom được dòng sửa thành hàng replace');
    assert.equal(replaceRow.left.line, 3);
    assert.equal(replaceRow.right.line, 3);
    assert.ok(replaceRow.left.segments.some((s) => s.type === 'del' && s.text.includes('tạm')));
    assert.ok(replaceRow.right.segments.some((s) => s.type === 'add' && s.text.includes('Zero')));

    const addRow = res.rows.find((r) => r.kind === 'add');
    assert.ok(addRow);
    assert.equal(addRow.left, null);
    assert.equal(addRow.right.line, 5);
    assert.equal(addRow.right.text, 'Bước 4: Chia sẻ chỉ đọc');
});

test('diffLineTokens: tách chính xác từ tiếng Việt có dấu và dấu câu', () => {
    const inline = zkDiff.diffLineTokens(
        'Báo cáo tiến độ tuần 3 — bản nháp',
        'Báo cáo tiến độ tuần 4 — bản chính thức'
    );
    assert.ok(inline.leftSegments.some((s) => s.type === 'equal' && s.text.includes('Báo cáo tiến độ tuần ')));
    assert.ok(inline.leftSegments.some((s) => s.type === 'del' && s.text === '3'));
    assert.ok(inline.rightSegments.some((s) => s.type === 'add' && s.text === '4'));
    assert.ok(inline.rightSegments.some((s) => s.type === 'add' && s.text.includes('chính thức')));
});

test('diffLines: tự động chuyển sang Myers O((N+M)D) khi vượt MAX_DP_CELLS và tái tạo chính xác', () => {
    const total = 1800; // 1800 * 1800 = 3,240,000 > MAX_DP_CELLS (2,500,000)
    const oldLines = [];
    for (let i = 0; i < total; i++) {
        oldLines.push('line-' + i + '-value');
    }
    const newLines = oldLines.slice();
    newLines[0] = 'line-0-modified';
    newLines.splice(900, 1, 'line-900-replaced-a', 'line-900-inserted-b');
    newLines[newLines.length - 1] = 'line-last-modified';

    const oldText = oldLines.join('\n');
    const newText = newLines.join('\n');

    const res = zkDiff.diffLines(oldText, newText);
    assert.equal(res.stats.algorithm, 'myers');
    assert.equal(res.stats.removed, 3);
    assert.equal(res.stats.added, 4);
    assert.equal(res.stats.unchanged, total - 3);

    const rebuilt = reconstructFromOps(res.ops);
    assert.equal(rebuilt.oldText, oldText);
    assert.equal(rebuilt.newText, newText);
});
