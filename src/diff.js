/*!
 * diff.js — Thuật toán so sánh khác biệt văn bản theo dòng & token phía Client.
 *
 * Chạy được cả trong trình duyệt (`window.ZKDiff`) và Node.js (`require('./diff.js')`).
 * Hỗ trợ:
 *   - Cắt tiền tố / hậu tố giống nhau trong O(min(N, M))
 *   - LCS Dynamic Programming chính xác cho phần lõi có kích thước vừa phải
 *   - Myers Shortest Edit Script O((N + M) * D) khi phần lõi lớn
 *   - So sánh token nội dòng (Inline Token Diff) cho từng cặp dòng thay thế
 */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    } else {
        root.ZKDiff = api;
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const MAX_DP_CELLS = 2_500_000;
    const MAX_TOKEN_DP_CELLS = 100_000;
    const MAX_INLINE_LINE_CHARS = 400;
    const MAX_MYERS_D = 2000;

    function splitLines(text) {
        const normalized = String(text == null ? '' : text)
            .replace(/\r\n/g, '\n')
            .replace(/\r/g, '\n');
        if (normalized === '') return [];
        return normalized.split('\n');
    }

    function tokenizeLine(line) {
        return String(line || '').match(/(\s+|[\p{L}\p{N}_]+|[^\s\p{L}\p{N}_])/gu) || [];
    }

    function computeLcsOpsDP(a, b) {
        const m = a.length;
        const n = b.length;
        const stride = n + 1;
        const dp = new Int32Array((m + 1) * stride);

        for (let i = m - 1; i >= 0; i--) {
            const rowOff = i * stride;
            const nextOff = (i + 1) * stride;
            const ai = a[i];
            for (let j = n - 1; j >= 0; j--) {
                if (ai === b[j]) {
                    dp[rowOff + j] = 1 + dp[nextOff + j + 1];
                } else {
                    const down = dp[nextOff + j];
                    const right = dp[rowOff + j + 1];
                    dp[rowOff + j] = down >= right ? down : right;
                }
            }
        }

        const ops = [];
        let i = 0;
        let j = 0;
        while (i < m && j < n) {
            if (a[i] === b[j]) {
                ops.push({ type: 'equal', aIdx: i, bIdx: j });
                i++;
                j++;
            } else if (dp[(i + 1) * stride + j] >= dp[i * stride + j + 1]) {
                ops.push({ type: 'del', aIdx: i, bIdx: null });
                i++;
            } else {
                ops.push({ type: 'add', aIdx: null, bIdx: j });
                j++;
            }
        }
        while (i < m) {
            ops.push({ type: 'del', aIdx: i, bIdx: null });
            i++;
        }
        while (j < n) {
            ops.push({ type: 'add', aIdx: null, bIdx: j });
            j++;
        }
        return ops;
    }

    function computeMyersOps(a, b, maxD = MAX_MYERS_D) {
        const m = a.length;
        const n = b.length;
        if (m === 0 && n === 0) return [];
        if (m === 0) {
            return b.map((_, j) => ({ type: 'add', aIdx: null, bIdx: j }));
        }
        if (n === 0) {
            return a.map((_, i) => ({ type: 'del', aIdx: i, bIdx: null }));
        }

        const limit = Math.min(maxD, m + n);
        const offset = limit;
        const v = new Int32Array(2 * limit + 1);
        v.fill(-1);
        v[offset + 1] = 0;

        const trace = [];
        let foundD = -1;

        for (let d = 0; d <= limit; d++) {
            trace.push(v.slice());
            for (let k = -d; k <= d; k += 2) {
                const idx = offset + k;
                let x;
                if (k === -d || (k !== d && v[idx - 1] < v[idx + 1])) {
                    x = v[idx + 1];
                } else {
                    x = v[idx - 1] + 1;
                }
                let y = x - k;
                while (x < m && y < n && a[x] === b[y]) {
                    x++;
                    y++;
                }
                v[idx] = x;
                if (x >= m && y >= n) {
                    foundD = d;
                    break;
                }
            }
            if (foundD >= 0) break;
        }

        if (foundD < 0) {
            const fallback = [];
            for (let i = 0; i < m; i++) fallback.push({ type: 'del', aIdx: i, bIdx: null });
            for (let j = 0; j < n; j++) fallback.push({ type: 'add', aIdx: null, bIdx: j });
            return fallback;
        }

        const reversed = [];
        let x = m;
        let y = n;

        for (let d = foundD; d >= 0; d--) {
            const prevV = trace[d];
            const k = x - y;
            let prevK;
            if (k === -d || (k !== d && prevV[offset + k - 1] < prevV[offset + k + 1])) {
                prevK = k + 1;
            } else {
                prevK = k - 1;
            }
            const prevX = prevV[offset + prevK];
            const prevY = prevX - prevK;

            while (x > prevX && y > prevY) {
                x--;
                y--;
                reversed.push({ type: 'equal', aIdx: x, bIdx: y });
            }

            if (d > 0) {
                if (x === prevX) {
                    y--;
                    reversed.push({ type: 'add', aIdx: null, bIdx: y });
                } else {
                    x--;
                    reversed.push({ type: 'del', aIdx: x, bIdx: null });
                }
            }
        }

        reversed.reverse();
        return reversed;
    }

    function mergeSegments(segments) {
        const merged = [];
        for (const seg of segments) {
            if (!seg.text) continue;
            const last = merged[merged.length - 1];
            if (last && last.type === seg.type) {
                last.text += seg.text;
            } else {
                merged.push({ type: seg.type, text: seg.text });
            }
        }
        return merged;
    }

    function diffLineTokens(oldLine, newLine) {
        const a = tokenizeLine(oldLine);
        const b = tokenizeLine(newLine);

        let prefix = 0;
        const minLen = Math.min(a.length, b.length);
        while (prefix < minLen && a[prefix] === b[prefix]) prefix++;

        let suffix = 0;
        while (
            suffix < minLen - prefix &&
            a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
        ) {
            suffix++;
        }

        const midA = a.slice(prefix, a.length - suffix);
        const midB = b.slice(prefix, b.length - suffix);

        const leftRaw = [];
        const rightRaw = [];

        for (let i = 0; i < prefix; i++) {
            leftRaw.push({ type: 'equal', text: a[i] });
            rightRaw.push({ type: 'equal', text: b[i] });
        }

        if (midA.length === 0 && midB.length === 0) {
            // không có thay đổi ở giữa
        } else if (midA.length * midB.length <= MAX_TOKEN_DP_CELLS) {
            const ops = computeLcsOpsDP(midA, midB);
            for (const op of ops) {
                if (op.type === 'equal') {
                    leftRaw.push({ type: 'equal', text: midA[op.aIdx] });
                    rightRaw.push({ type: 'equal', text: midB[op.bIdx] });
                } else if (op.type === 'del') {
                    leftRaw.push({ type: 'del', text: midA[op.aIdx] });
                } else {
                    rightRaw.push({ type: 'add', text: midB[op.bIdx] });
                }
            }
        } else {
            if (midA.length > 0) leftRaw.push({ type: 'del', text: midA.join('') });
            if (midB.length > 0) rightRaw.push({ type: 'add', text: midB.join('') });
        }

        for (let i = 0; i < suffix; i++) {
            leftRaw.push({ type: 'equal', text: a[a.length - suffix + i] });
            rightRaw.push({ type: 'equal', text: b[b.length - suffix + i] });
        }

        return {
            leftSegments: mergeSegments(leftRaw),
            rightSegments: mergeSegments(rightRaw)
        };
    }

    function buildSideBySideRows(ops) {
        const rows = [];
        let idx = 0;

        while (idx < ops.length) {
            const op = ops[idx];
            if (op.type === 'equal') {
                rows.push({
                    kind: 'equal',
                    left: { line: op.oldLine, text: op.text },
                    right: { line: op.newLine, text: op.text }
                });
                idx++;
                continue;
            }

            const dels = [];
            const adds = [];
            while (idx < ops.length && ops[idx].type === 'del') {
                dels.push(ops[idx]);
                idx++;
            }
            while (idx < ops.length && ops[idx].type === 'add') {
                adds.push(ops[idx]);
                idx++;
            }

            const pairCount = Math.min(dels.length, adds.length);
            for (let p = 0; p < pairCount; p++) {
                const d = dels[p];
                const a = adds[p];
                const leftCell = { line: d.oldLine, text: d.text };
                const rightCell = { line: a.newLine, text: a.text };
                if (
                    d.text.length <= MAX_INLINE_LINE_CHARS &&
                    a.text.length <= MAX_INLINE_LINE_CHARS
                ) {
                    const inline = diffLineTokens(d.text, a.text);
                    leftCell.segments = inline.leftSegments;
                    rightCell.segments = inline.rightSegments;
                }
                rows.push({
                    kind: 'replace',
                    left: leftCell,
                    right: rightCell
                });
            }

            for (let p = pairCount; p < dels.length; p++) {
                const d = dels[p];
                rows.push({
                    kind: 'del',
                    left: { line: d.oldLine, text: d.text },
                    right: null
                });
            }

            for (let p = pairCount; p < adds.length; p++) {
                const a = adds[p];
                rows.push({
                    kind: 'add',
                    left: null,
                    right: { line: a.newLine, text: a.text }
                });
            }
        }

        return rows;
    }

    function diffLines(oldText, newText) {
        const a = splitLines(oldText);
        const b = splitLines(newText);

        let prefixLen = 0;
        const minLen = Math.min(a.length, b.length);
        while (prefixLen < minLen && a[prefixLen] === b[prefixLen]) prefixLen++;

        let suffixLen = 0;
        while (
            suffixLen < minLen - prefixLen &&
            a[a.length - 1 - suffixLen] === b[b.length - 1 - suffixLen]
        ) {
            suffixLen++;
        }

        const midA = a.slice(prefixLen, a.length - suffixLen);
        const midB = b.slice(prefixLen, b.length - suffixLen);

        let algorithm;
        let midOps;
        if (midA.length === 0 && midB.length === 0) {
            algorithm = 'trivial';
            midOps = [];
        } else if (midA.length === 0) {
            algorithm = 'trivial';
            midOps = midB.map((_, j) => ({ type: 'add', aIdx: null, bIdx: j }));
        } else if (midB.length === 0) {
            algorithm = 'trivial';
            midOps = midA.map((_, i) => ({ type: 'del', aIdx: i, bIdx: null }));
        } else if (midA.length * midB.length <= MAX_DP_CELLS) {
            algorithm = 'lcs-dp';
            midOps = computeLcsOpsDP(midA, midB);
        } else {
            algorithm = 'myers';
            midOps = computeMyersOps(midA, midB);
        }

        const ops = [];
        let unchanged = 0;
        let added = 0;
        let removed = 0;

        for (let i = 0; i < prefixLen; i++) {
            ops.push({ type: 'equal', oldLine: i + 1, newLine: i + 1, text: a[i] });
            unchanged++;
        }

        for (const op of midOps) {
            if (op.type === 'equal') {
                const oa = prefixLen + op.aIdx;
                const ob = prefixLen + op.bIdx;
                ops.push({ type: 'equal', oldLine: oa + 1, newLine: ob + 1, text: a[oa] });
                unchanged++;
            } else if (op.type === 'del') {
                const oa = prefixLen + op.aIdx;
                ops.push({ type: 'del', oldLine: oa + 1, newLine: null, text: a[oa] });
                removed++;
            } else {
                const ob = prefixLen + op.bIdx;
                ops.push({ type: 'add', oldLine: null, newLine: ob + 1, text: b[ob] });
                added++;
            }
        }

        for (let i = 0; i < suffixLen; i++) {
            const oa = a.length - suffixLen + i;
            const ob = b.length - suffixLen + i;
            ops.push({ type: 'equal', oldLine: oa + 1, newLine: ob + 1, text: a[oa] });
            unchanged++;
        }

        const rows = buildSideBySideRows(ops);
        const oldTotal = a.length;
        const newTotal = b.length;
        const similarity = (oldTotal + newTotal === 0) ? 1 : (2 * unchanged) / (oldTotal + newTotal);

        return {
            ops,
            rows,
            stats: {
                oldTotal,
                newTotal,
                unchanged,
                added,
                removed,
                similarity,
                similarityPercent: Math.round(similarity * 1000) / 10,
                algorithm
            }
        };
    }

    return {
        MAX_DP_CELLS,
        MAX_TOKEN_DP_CELLS,
        MAX_INLINE_LINE_CHARS,
        MAX_MYERS_D,
        splitLines,
        tokenizeLine,
        diffLineTokens,
        diffLines
    };
});
