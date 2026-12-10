/*!
 * search.js — Thuật toán Tìm kiếm mờ (Vietnamese-normalized Fuzzy + Damerau-Levenshtein)
 *             và Đề xuất mở gần đây (Exponential Time-Decay Frecency Ranking) phía Client.
 *
 * Chạy được cả trong trình duyệt (`window.ZKSearch`) và Node.js (`require('./search.js')`).
 */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    } else {
        root.ZKSearch = api;
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const DEFAULT_OPEN_HALF_LIFE_MS = 6 * 3600 * 1000;
    const DEFAULT_EDIT_HALF_LIFE_MS = 7 * 86400 * 1000;
    const MAX_DL_LENGTH = 64;
    const TEXT_EXT_RE = /^(txt|md|json|csv|log|yml|yaml|xml|ini)$/;
    const IMAGE_EXT_RE = /^(png|jpe?g|webp|gif|avif|bmp|ico|svg)$/;

    function stripVietnameseChar(ch) {
        if (ch === 'đ' || ch === 'Đ') return 'd';
        return ch.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
    }

    function normalizeVietnamese(text) {
        return String(text == null ? '' : text)
            .replace(/[đĐ]/g, 'd')
            .normalize('NFD')
            .replace(/[\u0300-\u036f]/g, '')
            .toLowerCase()
            .replace(/\s+/g, ' ')
            .trim();
    }

    function buildNormalizedIndexMap(rawText) {
        const src = String(rawText == null ? '' : rawText);
        let norm = '';
        const starts = [];
        const ends = [];

        let i = 0;
        while (i < src.length) {
            const cp = src.codePointAt(i);
            const charLen = cp > 0xffff ? 2 : 1;
            const ch = src.slice(i, i + charLen);
            const stripped = stripVietnameseChar(ch);
            for (let k = 0; k < stripped.length; k++) {
                norm += stripped[k];
                starts.push(i);
                ends.push(i + charLen);
            }
            i += charLen;
        }
        return { norm, starts, ends };
    }

    function damerauLevenshtein(a, b) {
        const s1 = String(a || '');
        const s2 = String(b || '');
        const m = s1.length;
        const n = s2.length;
        if (m === 0) return n;
        if (n === 0) return m;
        if (m > MAX_DL_LENGTH || n > MAX_DL_LENGTH) {
            return Math.max(m, n);
        }

        const stride = n + 1;
        const dp = new Int32Array((m + 1) * stride);
        for (let i = 0; i <= m; i++) dp[i * stride] = i;
        for (let j = 0; j <= n; j++) dp[j] = j;

        for (let i = 1; i <= m; i++) {
            const row = i * stride;
            const prevRow = (i - 1) * stride;
            const prev2Row = (i - 2) * stride;
            for (let j = 1; j <= n; j++) {
                const cost = s1[i - 1] === s2[j - 1] ? 0 : 1;
                let best = dp[prevRow + j] + 1;
                const ins = dp[row + j - 1] + 1;
                const sub = dp[prevRow + j - 1] + cost;
                if (ins < best) best = ins;
                if (sub < best) best = sub;
                if (i > 1 && j > 1 && s1[i - 1] === s2[j - 2] && s1[i - 2] === s2[j - 1]) {
                    const trans = dp[prev2Row + j - 2] + 1;
                    if (trans < best) best = trans;
                }
                dp[row + j] = best;
            }
        }
        return dp[m * stride + n];
    }

    function isWordBoundary(str, idx) {
        if (idx === 0) return true;
        const prev = str[idx - 1];
        return prev === ' ' || prev === '/' || prev === '-' || prev === '_' || prev === '.';
    }

    function matchSubsequence(queryNorm, targetNorm) {
        const q = String(queryNorm || '');
        const t = String(targetNorm || '');
        if (!q || !t || q.length > t.length) {
            return { matched: false, score: 0, indices: [] };
        }

        const indices = [];
        let qi = 0;
        let score = 40;
        let streak = 0;

        for (let ti = 0; ti < t.length && qi < q.length; ti++) {
            if (t[ti] === q[qi]) {
                indices.push(ti);
                if (ti === 0) score += 10;
                else if (isWordBoundary(t, ti)) score += 8;
                if (streak > 0) score += 6;
                streak++;
                qi++;
            } else {
                streak = 0;
            }
        }

        if (qi < q.length) {
            return { matched: false, score: 0, indices: [] };
        }
        const span = indices[indices.length - 1] - indices[0] + 1;
        const compactness = Math.max(0, 12 - Math.floor((span - q.length) / 2));
        return {
            matched: true,
            score: Math.min(68, score + compactness),
            indices
        };
    }

    function getFileExtension(name) {
        const s = String(name || '');
        const dot = s.lastIndexOf('.');
        return dot > 0 ? s.slice(dot + 1).toLowerCase() : '';
    }

    function getFileCategory(node) {
        if (!node) return 'other';
        if (node.type === 'folder') return 'folder';
        const mime = String(node.mime || '').toLowerCase().split(';')[0].trim();
        const ext = getFileExtension(node.name);
        if (mime === 'application/pdf' || ext === 'pdf') return 'pdf';
        if (mime.startsWith('image/') || IMAGE_EXT_RE.test(ext)) return 'image';
        if (mime.startsWith('text/') || TEXT_EXT_RE.test(ext)) return 'text';
        return 'other';
    }

    function mergeRanges(ranges) {
        if (!Array.isArray(ranges) || ranges.length === 0) return [];
        const sorted = ranges
            .filter((r) => Array.isArray(r) && r.length === 2 && r[1] > r[0])
            .sort((a, b) => a[0] - b[0] || a[1] - b[1]);
        if (sorted.length === 0) return [];

        const merged = [[sorted[0][0], sorted[0][1]]];
        for (let i = 1; i < sorted.length; i++) {
            const cur = sorted[i];
            const last = merged[merged.length - 1];
            if (cur[0] <= last[1]) {
                if (cur[1] > last[1]) last[1] = cur[1];
            } else {
                merged.push([cur[0], cur[1]]);
            }
        }
        return merged;
    }

    function mapNormRangeToRaw(indexMap, normStart, normEnd) {
        if (normEnd <= normStart || normStart < 0 || normEnd > indexMap.starts.length) return null;
        return [indexMap.starts[normStart], indexMap.ends[normEnd - 1]];
    }

    function splitWordPartsWithOffsets(normStr) {
        const parts = [];
        const re = /[^\s/\\._-]+/g;
        let m;
        while ((m = re.exec(normStr)) !== null) {
            parts.push({ word: m[0], start: m.index, end: m.index + m[0].length });
        }
        return parts;
    }

    function scoreSingleToken(token, nameMap, pathNorm, mimeNorm) {
        const nameNorm = nameMap.norm;
        if (!token) return { score: 0, kind: 'none', ranges: [] };

        if (nameNorm === token) {
            return {
                score: 100,
                kind: 'exact',
                ranges: [[0, nameMap.ends[nameMap.ends.length - 1] || 0]]
            };
        }

        if (nameNorm.startsWith(token)) {
            const r = mapNormRangeToRaw(nameMap, 0, token.length);
            return {
                score: 88,
                kind: 'prefix',
                ranges: r ? [r] : []
            };
        }

        const subIdx = nameNorm.indexOf(token);
        if (subIdx >= 0) {
            const r = mapNormRangeToRaw(nameMap, subIdx, subIdx + token.length);
            const bonus = isWordBoundary(nameNorm, subIdx) ? 6 : 0;
            return {
                score: 74 + bonus,
                kind: 'substring',
                ranges: r ? [r] : []
            };
        }

        // So khớp mờ Damerau–Levenshtein theo từng từ trong tên hoặc tên không đuôi
        const maxDist = token.length <= 3 ? 0 : (token.length <= 6 ? 1 : 2);
        if (maxDist > 0) {
            const dotIdx = nameNorm.lastIndexOf('.');
            const stem = dotIdx > 0 ? nameNorm.slice(0, dotIdx) : nameNorm;
            const stemClean = stem.replace(/[-_\s]+/g, '');
            const candidates = splitWordPartsWithOffsets(nameNorm);
            if (stemClean && stemClean !== nameNorm) {
                candidates.push({ word: stemClean, start: 0, end: dotIdx > 0 ? dotIdx : nameNorm.length });
            }

            let bestDist = Infinity;
            let bestCand = null;
            for (const c of candidates) {
                if (Math.abs(c.word.length - token.length) > maxDist) continue;
                const d = damerauLevenshtein(token, c.word);
                if (d <= maxDist && d < bestDist) {
                    bestDist = d;
                    bestCand = c;
                }
            }
            if (bestCand) {
                const r = mapNormRangeToRaw(nameMap, bestCand.start, bestCand.end);
                return {
                    score: Math.max(40, Math.round(58 - bestDist * 14)),
                    kind: 'typo',
                    ranges: r ? [r] : []
                };
            }
        }

        if (token.length >= 2) {
            const seq = matchSubsequence(token, nameNorm);
            if (seq.matched) {
                const ranges = [];
                for (const idx of seq.indices) {
                    const r = mapNormRangeToRaw(nameMap, idx, idx + 1);
                    if (r) ranges.push(r);
                }
                return {
                    score: seq.score,
                    kind: 'fuzzy',
                    ranges: mergeRanges(ranges)
                };
            }
        }

        if (pathNorm && pathNorm.includes(token)) {
            return { score: 46, kind: 'path', ranges: [] };
        }
        if (mimeNorm && mimeNorm.includes(token)) {
            return { score: 36, kind: 'path', ranges: [] };
        }

        return { score: 0, kind: 'none', ranges: [] };
    }

    function computeAccessFrecency(node, accessMap, now, openHalfLifeMs, editHalfLifeMs) {
        const rec = accessMap && typeof accessMap.get === 'function' ? accessMap.get(node.id) : null;
        let openScore = 0;
        let isOpened = false;
        let lastOpenedAt = 0;
        let openCount = 0;

        if (rec && rec.openCount > 0 && rec.lastOpenedAt > 0) {
            isOpened = true;
            lastOpenedAt = rec.lastOpenedAt;
            openCount = rec.openCount;
            const age = Math.max(0, now - lastOpenedAt);
            const decay = Math.exp((-Math.LN2 * age) / openHalfLifeMs);
            openScore = (70 + 25 * Math.log2(1 + openCount)) * decay;
        }

        const activityAt = Number(node.updatedAt || node.createdAt || 0);
        let editScore = 0;
        if (activityAt > 0) {
            const editAge = Math.max(0, now - activityAt);
            editScore = 30 * Math.exp((-Math.LN2 * editAge) / editHalfLifeMs);
        }

        return {
            score: openScore + editScore,
            isOpened,
            lastOpenedAt,
            openCount,
            activityAt
        };
    }

    function defaultCompareNodes(a, b) {
        if (a.type !== b.type) return a.type === 'folder' ? -1 : 1;
        return String(a.name || '').localeCompare(String(b.name || ''), 'vi', { sensitivity: 'base' });
    }

    function searchDriveNodes(nodes, rawQuery, options = {}) {
        const list = Array.isArray(nodes) ? nodes : [];
        const typeFilter = options.typeFilter || 'all';
        const now = Number.isFinite(Number(options.now)) ? Number(options.now) : Date.now();
        const accessMap = options.accessMap || null;
        const getFolderPath = typeof options.getFolderPath === 'function' ? options.getFolderPath : null;
        const openHalfLifeMs = options.openHalfLifeMs || DEFAULT_OPEN_HALF_LIFE_MS;
        const editHalfLifeMs = options.editHalfLifeMs || DEFAULT_EDIT_HALF_LIFE_MS;

        const filtered = list.filter((n) => {
            if (!n) return false;
            if (typeFilter === 'all') return true;
            return getFileCategory(n) === typeFilter;
        });

        const queryNorm = normalizeVietnamese(rawQuery);
        if (!queryNorm) {
            return filtered.slice().sort(defaultCompareNodes).map((node) => ({
                node,
                score: 0,
                matchKind: 'all',
                matchRanges: [],
                folderPath: getFolderPath ? getFolderPath(node.parentId || 'root') : ''
            }));
        }

        const tokens = queryNorm.split(' ').filter(Boolean);
        const kindPriority = { exact: 6, prefix: 5, substring: 4, typo: 3, fuzzy: 2, path: 1, none: 0 };
        const results = [];

        for (const node of filtered) {
            const nameMap = buildNormalizedIndexMap(node.name || '');
            const folderPath = getFolderPath ? getFolderPath(node.parentId || 'root') : '';
            const pathNorm = normalizeVietnamese(folderPath);
            const mimeNorm = normalizeVietnamese((node.mime || '') + ' ' + getFileCategory(node));

            let sumScore = 0;
            let matchedAll = true;
            let bestKind = 'none';
            const allRanges = [];

            for (const tok of tokens) {
                const hit = scoreSingleToken(tok, nameMap, pathNorm, mimeNorm);
                if (hit.score <= 0) {
                    matchedAll = false;
                    break;
                }
                sumScore += hit.score;
                if (kindPriority[hit.kind] > kindPriority[bestKind]) {
                    bestKind = hit.kind;
                }
                for (const r of hit.ranges) allRanges.push(r);
            }

            if (!matchedAll) continue;

            const frec = computeAccessFrecency(node, accessMap, now, openHalfLifeMs, editHalfLifeMs);
            const frecBonus = Math.min(8, frec.score * 0.06);
            const finalScore = (sumScore / tokens.length) + frecBonus;

            results.push({
                node,
                score: Math.round(finalScore * 100) / 100,
                matchKind: bestKind,
                matchRanges: mergeRanges(allRanges),
                folderPath
            });
        }

        results.sort((a, b) => {
            if (Math.abs(b.score - a.score) > 0.001) return b.score - a.score;
            return defaultCompareNodes(a.node, b.node);
        });

        return results;
    }

    function rankRecentlyOpened(nodes, accessMap, options = {}) {
        const list = Array.isArray(nodes) ? nodes : [];
        const limit = Number.isInteger(options.limit) && options.limit > 0 ? options.limit : 6;
        const now = Number.isFinite(Number(options.now)) ? Number(options.now) : Date.now();
        const openHalfLifeMs = options.openHalfLifeMs || DEFAULT_OPEN_HALF_LIFE_MS;
        const editHalfLifeMs = options.editHalfLifeMs || DEFAULT_EDIT_HALF_LIFE_MS;

        const ranked = [];
        for (const node of list) {
            if (!node || node.type !== 'file') continue;
            const frec = computeAccessFrecency(node, accessMap, now, openHalfLifeMs, editHalfLifeMs);
            if (frec.score <= 0) continue;
            ranked.push({
                node,
                score: Math.round(frec.score * 100) / 100,
                isOpened: frec.isOpened,
                lastOpenedAt: frec.lastOpenedAt,
                openCount: frec.openCount,
                activityAt: frec.activityAt
            });
        }

        ranked.sort((a, b) => {
            if (a.isOpened !== b.isOpened) return a.isOpened ? -1 : 1;
            if (Math.abs(b.score - a.score) > 0.001) return b.score - a.score;
            return b.activityAt - a.activityAt;
        });

        return ranked.slice(0, limit);
    }

    return {
        DEFAULT_OPEN_HALF_LIFE_MS,
        DEFAULT_EDIT_HALF_LIFE_MS,
        normalizeVietnamese,
        damerauLevenshtein,
        matchSubsequence,
        getFileCategory,
        searchDriveNodes,
        rankRecentlyOpened
    };
});
