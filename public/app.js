/*
 * app.js — Giao diện ZK-Vault Drive thuần khiết (1 Key = 1 Ổ đĩa đám mây mã hoá).
 *
 * Toàn bộ khoá chỉ tồn tại trên RAM của tab trình duyệt:
 * không localStorage, không cookie, không gửi Master Key hay fileKey lên server.
 *
 * Cơ chế:
 *   - Bản đồ kho (<id>.zkv, byte đầu 0x05): lưu danh sách thư mục và tệp tin liên kết qua parentId.
 *   - Từng tệp lớn nhỏ (kể cả tệp văn bản .txt tạo trực tiếp): cắt lát ≤ 4 MB bằng file.slice()
 *     và mã hoá độc lập bằng (fileKey, blobId, noncePrefix) theo chuẩn STREAM AEAD (0x04).
 *   - Đồng bộ đa thiết bị an toàn bằng Optimistic Locking (X-ZKV-Version / X-ZKV-If-Version).
 */
(function () {
    'use strict';

    const ROOT_ID = ZKCrypto.DRIVE_ROOT_ID || 'root';
    let maxFileBytes = 2 * 1024 * 1024 * 1024;  // 2 GB / tệp
    let maxVaultBytes = 5 * 1024 * 1024 * 1024; // 5 GB / kho
    let minTtlSeconds = 60;                     // tối thiểu 1 phút khi hẹn giờ tự huỷ
    let maxTtlSeconds = 3650 * 86400;           // tối đa 10 năm khi hẹn giờ tự huỷ
    const MAX_EDITABLE_TEXT_BYTES = 2 * 1024 * 1024; // Cho phép mở xem/sửa trực tiếp tệp text ≤ 2 MB
    const MAX_PREVIEW_IMAGE_BYTES = 25 * 1024 * 1024; // Xem trước ảnh ≤ 25 MB trong RAM
    const MAX_PREVIEW_PDF_BYTES = 50 * 1024 * 1024;   // Xem trước PDF ≤ 50 MB trong RAM
    const PREVIEW_IMAGE_MIMES = new Set([
        'image/png',
        'image/jpeg',
        'image/webp',
        'image/gif',
        'image/avif',
        'image/bmp',
        'image/x-icon',
        'image/vnd.microsoft.icon',
        'image/svg+xml'
    ]);
    const PREVIEW_IMAGE_EXT_RE = /^(png|jpe?g|webp|gif|avif|bmp|ico|svg)$/;
    const PREVIEW_ZOOM_MODES = ['50', '75', 'fit', '100', '150', '200'];
    const PREVIEW_DEFAULT_ZOOM_INDEX = 2; // 'fit'
    const PREVIEW_ZOOM_LABELS = {
        fit: 'Vừa khung',
        '50': '50%',
        '75': '75%',
        '100': '100%',
        '150': '150%',
        '200': '200%'
    };
    const UPLOAD_CONCURRENCY = 3;
    const DOWNLOAD_CONCURRENCY = 4;
    const MAX_CHUNK_RETRIES = 3;

    const $ = (id) => document.getElementById(id);

    /* ------------------------------------------------------------------ */
    /* Tiện ích chung                                                      */
    /* ------------------------------------------------------------------ */

    function formatBytes(bytes) {
        if (bytes < 1024) return bytes + ' byte';
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
        if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
        const gb = bytes / (1024 * 1024 * 1024);
        return (Number.isInteger(gb) ? gb : gb.toFixed(2)) + ' GB';
    }

    function setMsg(kind, html) {
        const el = $('statusMsg');
        if (!kind) {
            el.hidden = true;
            el.innerHTML = '';
            return;
        }
        el.hidden = false;
        el.className = 'msg ' + kind;
        el.innerHTML = html;
    }

    function setProgress(percentOrNull) {
        const el = $('mainProgress');
        if (!el) return;
        if (percentOrNull == null) {
            el.hidden = true;
            el.value = 0;
            return;
        }
        el.hidden = false;
        el.value = Math.max(0, Math.min(100, Math.round(percentOrNull)));
    }

    const esc = (s) => String(s).replace(/[&<>"]/g, (c) =>
        ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

    function readTtlPickerSeconds(selectEl, valueEl, unitEl) {
        if (!selectEl) return { ok: true, ttlSeconds: 0 };
        if (selectEl.value !== 'custom') {
            const preset = Number(selectEl.value);
            if (!Number.isSafeInteger(preset) || preset < 0) {
                return { ok: false, message: 'Thời gian tự huỷ không hợp lệ.' };
            }
            return { ok: true, ttlSeconds: preset };
        }

        const rawVal = String(valueEl ? valueEl.value : '').trim();
        if (!/^\d+$/.test(rawVal)) {
            return { ok: false, message: 'Vui lòng nhập số nguyên dương cho thời gian tự huỷ.' };
        }
        const amount = Number(rawVal);
        const unit = Number(unitEl ? unitEl.value : '3600');
        if (!Number.isSafeInteger(amount) || amount <= 0 || !Number.isSafeInteger(unit) || unit <= 0) {
            return { ok: false, message: 'Thời gian tự huỷ phải lớn hơn 0.' };
        }
        const ttlSeconds = amount * unit;
        if (ttlSeconds < minTtlSeconds) {
            return { ok: false, message: 'Thời gian tự huỷ tối thiểu là ' + Math.ceil(minTtlSeconds / 60) + ' phút.' };
        }
        if (ttlSeconds > maxTtlSeconds) {
            return { ok: false, message: 'Thời gian tự huỷ tối đa là ' + Math.round(maxTtlSeconds / 86400) + ' ngày.' };
        }
        return { ok: true, ttlSeconds };
    }

    function formatTtlDuration(ttlSeconds) {
        if (!ttlSeconds || ttlSeconds <= 0) return 'Không tự huỷ';
        if (ttlSeconds % 86400 === 0) return 'tự huỷ sau ' + (ttlSeconds / 86400) + ' ngày';
        if (ttlSeconds % 3600 === 0) return 'tự huỷ sau ' + (ttlSeconds / 3600) + ' giờ';
        return 'tự huỷ sau ' + Math.max(1, Math.round(ttlSeconds / 60)) + ' phút';
    }

    function formatExpiryDisplay(expiresAt) {
        if (!expiresAt || expiresAt <= 0) {
            return {
                text: 'Không tự huỷ',
                title: 'Kho lưu trữ lâu dài — không tự huỷ theo thời gian',
                timed: false
            };
        }
        const remainMs = Math.max(0, expiresAt - Date.now());
        let text;
        if (remainMs < 60_000) {
            text = 'Tự huỷ sau < 1 phút';
        } else if (remainMs < 3_600_000) {
            text = 'Tự huỷ sau ~' + Math.ceil(remainMs / 60_000) + ' phút';
        } else if (remainMs < 48 * 3_600_000) {
            text = 'Tự huỷ sau ~' + Math.ceil(remainMs / 3_600_000) + ' giờ';
        } else {
            text = 'Tự huỷ sau ~' + Math.ceil(remainMs / 86_400_000) + ' ngày';
        }
        return {
            text,
            title: 'Tự huỷ vào lúc ' + new Date(expiresAt).toLocaleString('vi-VN'),
            timed: true
        };
    }

    function syncCustomTtlVisibility(selectEl, customEl) {
        if (!selectEl || !customEl) return;
        customEl.hidden = selectEl.value !== 'custom';
    }

    function getFileExtension(name) {
        const s = String(name || '');
        const dot = s.lastIndexOf('.');
        return dot > 0 ? s.slice(dot + 1).toLowerCase() : '';
    }

    function isEditableTextFile(item) {
        if (!item || item.type !== 'file' || item.size > MAX_EDITABLE_TEXT_BYTES) return false;
        const m = String(item.mime || '').toLowerCase();
        const ext = getFileExtension(item.name);
        return m.startsWith('text/') || /^(txt|md|json|csv|log|yml|yaml|xml|ini)$/.test(ext);
    }

    function isPdfFileMeta(item) {
        if (!item || item.type !== 'file') return false;
        const m = String(item.mime || '').toLowerCase().split(';')[0].trim();
        const ext = getFileExtension(item.name);
        return m === 'application/pdf' || ext === 'pdf';
    }

    function isImageFileMeta(item) {
        if (!item || item.type !== 'file') return false;
        const m = String(item.mime || '').toLowerCase().split(';')[0].trim();
        const ext = getFileExtension(item.name);
        return PREVIEW_IMAGE_MIMES.has(m) || PREVIEW_IMAGE_EXT_RE.test(ext);
    }

    function getPreviewKind(item) {
        if (!item || item.type !== 'file') return null;
        if (isPdfFileMeta(item)) {
            return item.size <= MAX_PREVIEW_PDF_BYTES ? 'pdf' : null;
        }
        if (isImageFileMeta(item)) {
            return item.size <= MAX_PREVIEW_IMAGE_BYTES ? 'image' : null;
        }
        return null;
    }

    function matchBytesAt(buf, offset, sig) {
        if (buf.length < offset + sig.length) return false;
        for (let i = 0; i < sig.length; i++) {
            if (buf[offset + i] !== sig[i]) return false;
        }
        return true;
    }

    function verifyDecryptedPreviewMime(headerBytes, expectedKind, declaredMime, fileName) {
        if (!(headerBytes instanceof Uint8Array) || headerBytes.length === 0) return null;

        if (expectedKind === 'pdf') {
            // Chuẩn PDF cho phép tiền tố ngắn trước "%PDF-" trong 1024 byte đầu
            const pdfSig = [0x25, 0x50, 0x44, 0x46, 0x2d]; // %PDF-
            const maxStart = Math.min(headerBytes.length - pdfSig.length, 1020);
            for (let i = 0; i <= maxStart; i++) {
                if (matchBytesAt(headerBytes, i, pdfSig)) return 'application/pdf';
            }
            return null;
        }

        if (expectedKind === 'image') {
            if (matchBytesAt(headerBytes, 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'image/png';
            if (matchBytesAt(headerBytes, 0, [0xff, 0xd8, 0xff])) return 'image/jpeg';
            if (matchBytesAt(headerBytes, 0, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) ||
                matchBytesAt(headerBytes, 0, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])) return 'image/gif';
            if (matchBytesAt(headerBytes, 0, [0x52, 0x49, 0x46, 0x46]) &&
                matchBytesAt(headerBytes, 8, [0x57, 0x45, 0x42, 0x50])) return 'image/webp';
            if (matchBytesAt(headerBytes, 0, [0x42, 0x4d])) return 'image/bmp';
            if (matchBytesAt(headerBytes, 0, [0x00, 0x00, 0x01, 0x00])) return 'image/x-icon';
            if (matchBytesAt(headerBytes, 4, [0x66, 0x74, 0x79, 0x70])) {
                const brand = String.fromCharCode(
                    headerBytes[8] || 0, headerBytes[9] || 0, headerBytes[10] || 0, headerBytes[11] || 0
                );
                if (brand === 'avif' || brand === 'avis' || brand === 'mif1') return 'image/avif';
            }

            // SVG chỉ được phép render trong <img> (trình duyệt chặn script/network), kiểm tra thẻ <svg
            const m = String(declaredMime || '').toLowerCase().split(';')[0].trim();
            if (m === 'image/svg+xml' || getFileExtension(fileName) === 'svg') {
                const textHead = new TextDecoder('utf-8', { fatal: false })
                    .decode(headerBytes)
                    .replace(/^\uFEFF/, '')
                    .trimStart();
                if (/^(?:<\?xml[\s\S]*?)?(?:<!--[\s\S]*?-->\s*)*<svg[\s>]/i.test(textHead)) {
                    return 'image/svg+xml';
                }
            }
            return null;
        }

        return null;
    }

    function createSvgIcon(kind, size) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        const px = String(size || 17);
        svg.setAttribute('width', px);
        svg.setAttribute('height', px);
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '1.9');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');

        const add = (tag, attrs) => {
            const el = document.createElementNS(ns, tag);
            for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
            svg.appendChild(el);
        };

        if (kind === 'home') {
            add('path', { d: 'm3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z' });
            add('polyline', { points: '9 22 9 12 15 12 15 22' });
        } else if (kind === 'folder') {
            add('path', { d: 'M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z' });
        } else if (kind === 'note') {
            add('path', { d: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z' });
            add('polyline', { points: '14 2 14 8 20 8' });
            add('line', { x1: '8', y1: '13', x2: '16', y2: '13' });
            add('line', { x1: '8', y1: '17', x2: '13', y2: '17' });
        } else if (kind === 'pdf') {
            add('path', { d: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z' });
            add('polyline', { points: '14 2 14 8 20 8' });
            add('path', { d: 'M9 17v-5h2a2 2 0 0 1 0 4H9' });
            add('path', { d: 'M15 12v5' });
        } else if (kind === 'image') {
            add('rect', { x: '3', y: '3', width: '18', height: '18', rx: '2' });
            add('circle', { cx: '8.5', cy: '8.5', r: '1.5' });
            add('polyline', { points: '21 15 16 10 5 21' });
        } else {
            add('path', { d: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z' });
            add('polyline', { points: '14 2 14 8 20 8' });
        }
        return svg;
    }

    function fileVisualKind(item) {
        if (item.type === 'folder') return { icon: 'folder', badge: 'is-folder' };
        if (isEditableTextFile(item)) return { icon: 'note', badge: 'is-note' };
        if (isPdfFileMeta(item)) return { icon: 'pdf', badge: 'is-pdf' };
        if (isImageFileMeta(item)) return { icon: 'image', badge: 'is-image' };
        return { icon: 'file', badge: 'is-file' };
    }

    async function openDiskSaveHandle(filename) {
        if (typeof window.showSaveFilePicker !== 'function') {
            throw new Error(
                'Trình duyệt hiện tại không hỗ trợ lưu trực tiếp ra đĩa (showSaveFilePicker). ' +
                'Vui lòng dùng Chrome hoặc Edge trên HTTPS/localhost.'
            );
        }
        return window.showSaveFilePicker({
            suggestedName: filename || 'file.bin'
        });
    }

    async function saveBlobToDisk(blob, filename) {
        const handle = await openDiskSaveHandle(filename);
        const writable = await handle.createWritable();
        try {
            await writable.write(blob);
            await writable.close();
        } catch (err) {
            await writable.abort().catch(() => {});
            throw err;
        }
    }

    /* ------------------------------------------------------------------ */
    /* Tiện ích cây thư mục                                                */
    /* ------------------------------------------------------------------ */

    function buildNodeMap(nodes) {
        const map = new Map();
        for (const n of nodes) map.set(n.id, n);
        return map;
    }

    function getBreadcrumbChain(nodes, folderId, rootLabel) {
        const byId = buildNodeMap(nodes);
        const chain = [];
        let cur = folderId;
        const seen = new Set();

        while (cur && cur !== ROOT_ID && !seen.has(cur)) {
            seen.add(cur);
            const node = byId.get(cur);
            if (!node || node.type !== 'folder') break;
            chain.unshift({ id: node.id, name: node.name });
            cur = node.parentId || ROOT_ID;
        }
        chain.unshift({ id: ROOT_ID, name: rootLabel || 'Kho gốc' });
        return chain;
    }

    function getFolderPathString(nodes, folderId, rootLabel) {
        return getBreadcrumbChain(nodes, folderId, rootLabel).map((c) => c.name).join(' / ');
    }

    function sortDriveItems(items) {
        return items.slice().sort((a, b) => {
            if (a.type !== b.type) return a.type === 'folder' ? -1 : 1;
            return a.name.localeCompare(b.name, 'vi', { sensitivity: 'base' });
        });
    }

    function hasSiblingWithSameName(nodes, parentId, type, candidateName, ignoreId) {
        const targetLower = candidateName.trim().toLowerCase();
        return nodes.some((n) =>
            n.id !== ignoreId &&
            (n.parentId || ROOT_ID) === parentId &&
            n.type === type &&
            n.name.trim().toLowerCase() === targetLower
        );
    }

    function deduplicateSiblingName(nodes, parentId, type, rawName) {
        const clean = ZKCrypto.sanitizeNodeName(rawName);
        if (!hasSiblingWithSameName(nodes, parentId, type, clean, null)) return clean;

        const dot = type === 'file' ? clean.lastIndexOf('.') : -1;
        const base = dot > 0 ? clean.slice(0, dot) : clean;
        const ext = dot > 0 ? clean.slice(dot) : '';

        let idx = 1;
        while (idx < 5000) {
            const candidate = base + ' (' + idx + ')' + ext;
            if (!hasSiblingWithSameName(nodes, parentId, type, candidate, null)) return candidate;
            idx++;
        }
        return clean + '-' + Date.now();
    }

    function ensureRelativeFolderPath(nodes, baseParentId, folderSegments) {
        let currentParent = baseParentId;
        for (const rawSeg of folderSegments) {
            const segName = ZKCrypto.sanitizeNodeName(rawSeg);
            let existing = nodes.find((n) =>
                n.type === 'folder' &&
                (n.parentId || ROOT_ID) === currentParent &&
                n.name.toLowerCase() === segName.toLowerCase()
            );
            if (!existing) {
                const now = Date.now();
                existing = {
                    id: ZKCrypto.randomNodeId('f'),
                    type: 'folder',
                    parentId: currentParent,
                    name: segName,
                    createdAt: now,
                    updatedAt: now
                };
                nodes.push(existing);
            }
            currentParent = existing.id;
        }
        return currentParent;
    }

    function renderBreadcrumbDOM(navEl, nodes, activeFolderId, onNavigate, rootLabel) {
        navEl.textContent = '';
        const chain = getBreadcrumbChain(nodes, activeFolderId, rootLabel);

        chain.forEach((crumb, idx) => {
            if (idx > 0) {
                const sep = document.createElement('span');
                sep.className = 'crumb-sep';
                sep.textContent = '/';
                navEl.appendChild(sep);
            }
            const btn = document.createElement('button');
            btn.type = 'button';
            const isLast = idx === chain.length - 1;
            btn.className = 'crumb-btn' + (isLast ? ' active' : '');
            if (idx === 0) {
                btn.appendChild(createSvgIcon(rootLabel ? 'folder' : 'home', 15));
            }
            const label = document.createElement('span');
            label.textContent = crumb.name;
            btn.appendChild(label);
            if (!isLast) {
                btn.addEventListener('click', () => onNavigate(crumb.id));
            }
            navEl.appendChild(btn);
        });
    }

    function renderSidebarTreeDOM(treeEl, nodes, activeFolderId, onNavigate) {
        if (!treeEl) return;
        treeEl.textContent = '';

        const countDirectChildren = (parentId) =>
            nodes.filter((n) => (n.parentId || ROOT_ID) === parentId).length;

        const appendTreeNode = (id, name, depth, isRoot) => {
            const btn = document.createElement('button');
            btn.type = 'button';
            const depthClass = depth > 0 ? ' tree-item-depth-' + Math.min(depth, 3) : '';
            btn.className = 'tree-item' + depthClass + (activeFolderId === id ? ' active' : '');

            const left = document.createElement('span');
            left.className = 'tree-item-left';
            left.appendChild(createSvgIcon(isRoot ? 'home' : 'folder', 14));

            const nameSpan = document.createElement('span');
            nameSpan.className = 'tree-item-name';
            nameSpan.textContent = name;
            left.appendChild(nameSpan);

            const countSpan = document.createElement('span');
            countSpan.className = 'tree-item-count';
            countSpan.textContent = String(countDirectChildren(id));

            btn.appendChild(left);
            btn.appendChild(countSpan);
            btn.addEventListener('click', () => onNavigate(id));
            treeEl.appendChild(btn);
        };

        appendTreeNode(ROOT_ID, 'Kho gốc', 0, true);

        const walk = (parentId, depth) => {
            const childFolders = nodes
                .filter((n) => n.type === 'folder' && (n.parentId || ROOT_ID) === parentId)
                .sort((a, b) => a.name.localeCompare(b.name, 'vi', { sensitivity: 'base' }));

            for (const f of childFolders) {
                appendTreeNode(f.id, f.name, depth, false);
                walk(f.id, depth + 1);
            }
        };

        walk(ROOT_ID, 1);
    }

    /* ------------------------------------------------------------------ */
    /* Truyền tải khối 4 MB (STREAM AEAD Chunked Upload & Download)        */
    /* ------------------------------------------------------------------ */

    async function putSingleChunkWithRetry(url, authKeyB64, partBytes) {
        let lastErr = null;
        for (let attempt = 1; attempt <= MAX_CHUNK_RETRIES; attempt++) {
            try {
                const res = await fetch(url, {
                    method: 'PUT',
                    headers: {
                        'Authorization': 'Bearer ' + authKeyB64,
                        'Content-Type': 'application/octet-stream'
                    },
                    body: partBytes
                });
                if (res.ok) return await res.json();

                const info = await res.json().catch(() => ({}));
                const err = new Error(info.message || ('Tải khối thất bại (HTTP ' + res.status + ').'));
                if (res.status >= 400 && res.status < 500 && res.status !== 429) {
                    err.noRetry = true;
                    throw err;
                }
                lastErr = err;
            } catch (err) {
                if (err.noRetry) throw err;
                lastErr = err;
            }
            if (attempt < MAX_CHUNK_RETRIES) {
                await sleep(250 * attempt);
            }
        }
        throw lastErr || new Error('Không thể tải khối dữ liệu lên server.');
    }

    async function uploadBlobBytesInChunks(sourceFileOrBytes, authKeyB64, onChunkDone) {
        const chunkSize = ZKCrypto.DEFAULT_CHUNK_BYTES;
        const cipher = await ZKCrypto.createFileCipher({ chunkSize });
        const isRawBytes = sourceFileOrBytes instanceof Uint8Array;
        const totalSize = isRawBytes ? sourceFileOrBytes.byteLength : sourceFileOrBytes.size;
        const totalChunks = ZKCrypto.countChunksForSize(totalSize, chunkSize);

        let nextIndex = 0;
        let abortError = null;

        async function worker() {
            while (!abortError) {
                const index = nextIndex++;
                if (index >= totalChunks) return;

                const start = index * chunkSize;
                const end = Math.min(start + chunkSize, totalSize);
                const plainSlice = isRawBytes
                    ? sourceFileOrBytes.subarray(start, end)
                    : new Uint8Array(await sourceFileOrBytes.slice(start, end).arrayBuffer());
                const isLast = index === totalChunks - 1;

                const encryptedPart = await ZKCrypto.encryptChunk(plainSlice, cipher, index, isLast);
                const url = '/api/secret/chunk?blobId=' + encodeURIComponent(cipher.blobId) + '&index=' + index;

                try {
                    await putSingleChunkWithRetry(url, authKeyB64, encryptedPart);
                } catch (err) {
                    abortError = abortError || err;
                    return;
                }

                if (onChunkDone) onChunkDone(plainSlice.byteLength);
            }
        }

        const workerCount = Math.min(UPLOAD_CONCURRENCY, totalChunks);
        await Promise.all(Array.from({ length: workerCount }, () => worker()));

        if (abortError) throw abortError;

        return {
            blobId: cipher.blobId,
            fileKey: cipher.fileKey,
            noncePrefix: cipher.noncePrefix,
            chunkSize,
            totalChunks
        };
    }

    async function downloadChunkedFileToBlob(fileMeta, authKeyB64, onProgress, chunkUrlBuilder) {
        const cipher = await ZKCrypto.createFileCipher(fileMeta);
        const totalChunks = fileMeta.totalChunks;
        const partBlobs = new Array(totalChunks);
        let decodedTotalBytes = 0;
        let completed = 0;

        for (let batchStart = 0; batchStart < totalChunks; batchStart += DOWNLOAD_CONCURRENCY) {
            const batchEnd = Math.min(batchStart + DOWNLOAD_CONCURRENCY, totalChunks);
            const tasks = [];

            for (let idx = batchStart; idx < batchEnd; idx++) {
                tasks.push((async (index) => {
                    const url = chunkUrlBuilder
                        ? chunkUrlBuilder(index)
                        : '/api/secret/chunk?blobId=' + encodeURIComponent(fileMeta.blobId) + '&index=' + index;
                    const res = await fetch(url, {
                        headers: { 'Authorization': 'Bearer ' + authKeyB64 }
                    });
                    if (!res.ok) {
                        const info = await res.json().catch(() => ({}));
                        throw new Error(info.message || ('Không tải được khối #' + index + ' (HTTP ' + res.status + ').'));
                    }

                    const rawPart = new Uint8Array(await res.arrayBuffer());
                    const isLast = index === totalChunks - 1;
                    const plainChunk = await ZKCrypto.decryptChunk(rawPart, cipher, index, isLast);

                    decodedTotalBytes += plainChunk.byteLength;
                    partBlobs[index] = new Blob([plainChunk]);
                    completed++;
                    if (onProgress) {
                        onProgress(completed, totalChunks, decodedTotalBytes, fileMeta.size);
                    }
                })(idx));
            }

            await Promise.all(tasks);
        }

        if (decodedTotalBytes !== fileMeta.size) {
            throw new Error('Kích thước tệp sau giải mã không khớp với Manifest.');
        }

        return new Blob(partBlobs, { type: fileMeta.mime || 'application/octet-stream' });
    }

    async function downloadChunkedFileToWritable(fileMeta, authKeyB64, writable, onProgress, chunkUrlBuilder) {
        const cipher = await ZKCrypto.createFileCipher(fileMeta);
        const totalChunks = fileMeta.totalChunks;
        let decodedTotalBytes = 0;
        let completed = 0;

        for (let batchStart = 0; batchStart < totalChunks; batchStart += DOWNLOAD_CONCURRENCY) {
            const batchEnd = Math.min(batchStart + DOWNLOAD_CONCURRENCY, totalChunks);
            const batchPlain = new Array(batchEnd - batchStart);
            const tasks = [];

            for (let idx = batchStart; idx < batchEnd; idx++) {
                tasks.push((async (index) => {
                    const url = chunkUrlBuilder
                        ? chunkUrlBuilder(index)
                        : '/api/secret/chunk?blobId=' + encodeURIComponent(fileMeta.blobId) + '&index=' + index;
                    const res = await fetch(url, {
                        headers: { 'Authorization': 'Bearer ' + authKeyB64 }
                    });
                    if (!res.ok) {
                        const info = await res.json().catch(() => ({}));
                        throw new Error(info.message || ('Không tải được khối #' + index + ' (HTTP ' + res.status + ').'));
                    }

                    const rawPart = new Uint8Array(await res.arrayBuffer());
                    const isLast = index === totalChunks - 1;
                    batchPlain[index - batchStart] = await ZKCrypto.decryptChunk(rawPart, cipher, index, isLast);
                })(idx));
            }

            await Promise.all(tasks);

            for (let k = 0; k < batchPlain.length; k++) {
                const plainChunk = batchPlain[k];
                batchPlain[k] = null;
                await writable.write(plainChunk);
                decodedTotalBytes += plainChunk.byteLength;
                completed++;
                if (onProgress) {
                    onProgress(completed, totalChunks, decodedTotalBytes, fileMeta.size);
                }
            }
        }

        if (decodedTotalBytes !== fileMeta.size) {
            throw new Error('Kích thước tệp sau giải mã không khớp với Manifest.');
        }
    }

    /* ------------------------------------------------------------------ */
    /* Trạng thái Kho đang mở (Drive Session State)                        */
    /* ------------------------------------------------------------------ */

    let debounce = null;
    let busy = false;
    let lastKey = '';

    let activeKeyString = '';
    let activeRootKey = null;
    let activeAuthKeyB64 = '';
    let activeManifestVersion = 1;
    let activeExpiresAt = 0;

    let driveNodes = [];
    let driveFolderShares = []; // [{ shareId, folderId, shareKey, createdAt }] — lưu kín trong <id>.zkv để tự động đồng bộ
    let driveFolderId = ROOT_ID;
    let driveSearchQuery = '';
    let visiblePreviewableItems = []; // danh sách ảnh/PDF trong view hiện tại để chuyển tiếp ←/→
    let pendingAction = null;     // { mode: 'mkdir'|'rename'|'move', targetId?: string }
    let editingNoteNodeId = null; // null khi tạo tệp .txt mới, hoặc id của node tệp đang sửa

    let previewRequestSeq = 0;
    let activePreviewUrl = null;
    let activePreviewBlob = null;
    let activePreviewItem = null;
    let activePreviewKind = null;
    let previewZoomIndex = 0;
    let previewRotation = 0;

    let shareModalItem = null;
    let lastCreatedShareId = '';
    let shareViewSeq = 0;
    let shareViewKeyB64 = '';
    let shareViewAuthKeyB64 = '';
    let shareViewKind = 'file';
    let shareViewMeta = null;
    let shareViewBlob = null;
    let shareViewBlobUrl = null;
    let shareViewTextContent = '';
    let shareViewImgZoomIndex = PREVIEW_DEFAULT_ZOOM_INDEX;
    let shareViewImgRotation = 0;
    let shareFolderRootName = '';
    let shareFolderNodes = [];
    let shareFolderCurrentId = ROOT_ID;
    let shareFolderSearchQuery = '';
    let shareFolderActiveFile = null;

    function revokePreviewResources() {
        const img = $('previewImg');
        if (img) {
            img.onload = null;
            img.onerror = null;
            img.removeAttribute('src');
        }
        const frame = $('previewPdfFrame');
        if (frame && frame.getAttribute('src')) {
            frame.src = 'about:blank';
            frame.removeAttribute('src');
        }
        if (activePreviewUrl) {
            URL.revokeObjectURL(activePreviewUrl);
            activePreviewUrl = null;
        }
        activePreviewBlob = null;
    }

    function closeFilePreview() {
        previewRequestSeq++;
        revokePreviewResources();
        activePreviewItem = null;
        activePreviewKind = null;
        previewZoomIndex = PREVIEW_DEFAULT_ZOOM_INDEX;
        previewRotation = 0;
        const modal = $('previewModal');
        if (modal) modal.hidden = true;
        document.body.classList.remove('modal-open');
    }

    function closeInlineDriveAction() {
        pendingAction = null;
        $('driveActionPanel').hidden = true;
        $('driveActionInput').hidden = true;
        $('driveMoveSelect').hidden = true;
    }

    function closeNoteEditor() {
        editingNoteNodeId = null;
        $('noteEditorPanel').hidden = true;
        $('noteNameInput').value = '';
        $('noteContentInput').value = '';
    }

    function closeExpiryPanel() {
        if ($('expiryConfigPanel')) $('expiryConfigPanel').hidden = true;
    }

    function closeShareModal() {
        shareModalItem = null;
        lastCreatedShareId = '';
        if ($('shareModal')) $('shareModal').hidden = true;
        if ($('shareResultBox')) $('shareResultBox').hidden = true;
        if ($('shareModalMsg')) $('shareModalMsg').hidden = true;
        if ($('previewModal') && $('previewModal').hidden) {
            document.body.classList.remove('modal-open');
        }
    }

    function clearActiveVaultUI() {
        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();
        closeShareModal();
        closeFilePreview();
        $('driveWorkspace').hidden = true;
        $('accessPanel').hidden = false;
        $('keyBox').hidden = true;
        $('keyBox').classList.remove('is-expanded');
        if ($('toggleKeyBtn')) $('toggleKeyBtn').textContent = 'Xem';
        $('keyOut').textContent = '';
        if ($('accessFeedbackMount') && $('feedbackBar')) {
            $('accessFeedbackMount').appendChild($('feedbackBar'));
        }
        activeKeyString = '';
        activeRootKey = null;
        activeAuthKeyB64 = '';
        activeManifestVersion = 1;
        activeExpiresAt = 0;
        driveNodes = [];
        driveFolderShares = [];
        visiblePreviewableItems = [];
        driveFolderId = ROOT_ID;
        driveSearchQuery = '';
        lastKey = '';
    }

    function activateVaultSession(rootKey, authKeyB64, version, expiresAt, nodes, folderShares) {
        activeRootKey = rootKey;
        activeAuthKeyB64 = authKeyB64;
        activeKeyString = ZKKeycode.encode(rootKey);
        activeManifestVersion = version || 1;
        activeExpiresAt = expiresAt || 0;
        driveNodes = nodes || [];
        driveFolderShares = Array.isArray(folderShares) ? folderShares : [];
        driveFolderId = ROOT_ID;
        driveSearchQuery = '';
        $('driveSearch').value = '';

        $('keyOut').textContent = activeKeyString;
        $('keyBox').classList.remove('is-expanded');
        if ($('toggleKeyBtn')) $('toggleKeyBtn').textContent = 'Xem';
        $('keyBox').hidden = false;
        $('accessPanel').hidden = true;
        $('driveWorkspace').hidden = false;
        if ($('workspaceFeedbackMount') && $('feedbackBar')) {
            $('workspaceFeedbackMount').appendChild($('feedbackBar'));
        }
        renderDriveWorkspace();
    }

    /* ------------------------------------------------------------------ */
    /* Khởi tạo Kho mới (Trống hoặc kèm danh sách tệp ban đầu)             */
    /* ------------------------------------------------------------------ */

    async function createNewVault(initialFileList) {
        if (busy) return;
        const ttlChoice = readTtlPickerSeconds($('createTtlSelect'), $('createTtlValue'), $('createTtlUnit'));
        if (!ttlChoice.ok) {
            return setMsg('err', esc(ttlChoice.message));
        }

        const files = Array.from(initialFileList || []);

        let totalInitBytes = 0;
        for (const f of files) {
            if (f.size > maxFileBytes) {
                return setMsg('err', 'Tệp "' + esc(f.name) + '" vượt giới hạn ' + formatBytes(maxFileBytes) + '/tệp.');
            }
            totalInitBytes += f.size;
        }
        if (totalInitBytes > maxVaultBytes) {
            return setMsg('err', 'Tổng dung lượng vượt giới hạn ' + formatBytes(maxVaultBytes) + '/kho.');
        }

        busy = true;
        $('createVaultBtn').disabled = true;
        setProgress(files.length > 0 ? 0 : null);
        setMsg('info', '<span class="spinner"></span>Đang khởi tạo kho…');

        try {
            const rootKey = ZKCrypto.randomKey();
            const derived = await ZKCrypto.deriveKeys(rootKey);
            const initNodes = [];
            let uploadedBytes = 0;
            const now = Date.now();

            for (let i = 0; i < files.length; i++) {
                const f = files[i];
                const safeName = deduplicateSiblingName(initNodes, ROOT_ID, 'file', f.name);
                const meta = await uploadBlobBytesInChunks(f, derived.authKeyB64, (chunkBytes) => {
                    uploadedBytes += chunkBytes;
                    const pct = totalInitBytes > 0 ? Math.round((uploadedBytes / totalInitBytes) * 100) : 100;
                    setProgress(pct);
                    setMsg(
                        'info',
                        '<span class="spinner"></span>Đang mã hoá &amp; tải tệp ' +
                        (i + 1) + '/' + files.length + ' (' + pct + '% · ' +
                        formatBytes(uploadedBytes) + ' / ' + formatBytes(totalInitBytes) + ')…'
                    );
                });

                initNodes.push({
                    id: ZKCrypto.randomNodeId('n'),
                    type: 'file',
                    parentId: ROOT_ID,
                    name: safeName,
                    mime: f.type || 'application/octet-stream',
                    size: f.size,
                    blobId: meta.blobId,
                    fileKey: meta.fileKey,
                    noncePrefix: meta.noncePrefix,
                    chunkSize: meta.chunkSize,
                    totalChunks: meta.totalChunks,
                    createdAt: now,
                    updatedAt: now
                });
            }

            const sealed = await ZKCrypto.encryptDriveManifest({ nodes: initNodes }, rootKey);
            const res = await fetch('/api/secret', {
                method: 'POST',
                headers: {
                    'Authorization': 'Bearer ' + sealed.authKeyB64,
                    'Content-Type': 'application/octet-stream',
                    'X-ZKV-Blob-Ids': sealed.blobIds.length > 0 ? sealed.blobIds.join(',') : 'none',
                    'X-ZKV-TTL': String(ttlChoice.ttlSeconds)
                },
                body: sealed.container
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Khởi tạo kho thất bại (HTTP ' + res.status + ').'));
            }

            const info = await res.json();
            $('keyIn').value = '';
            lastKey = '';
            activateVaultSession(rootKey, derived.authKeyB64, info.version || 1, info.expiresAt, initNodes);

            setMsg(
                'ok',
                'Đã khởi tạo kho mới (' + formatTtlDuration(ttlChoice.ttlSeconds) + '). Hãy copy và lưu giữ key ở thanh trên!'
            );
        } catch (err) {
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
            $('createVaultBtn').disabled = false;
            setProgress(null);
        }
    }

    $('createVaultBtn').addEventListener('click', () => createNewVault([]));
    $('createTtlSelect').addEventListener('change', () => {
        syncCustomTtlVisibility($('createTtlSelect'), $('createTtlCustom'));
        if ($('createTtlSelect').value === 'custom') $('createTtlValue').focus();
    });
    $('quickUploadIn').addEventListener('change', () => {
        if ($('quickUploadIn').files && $('quickUploadIn').files.length > 0) {
            createNewVault($('quickUploadIn').files);
            $('quickUploadIn').value = '';
        }
    });

    /* ------------------------------------------------------------------ */
    /* Mở Kho từ Key có sẵn / Copy Key / Đóng Kho                          */
    /* ------------------------------------------------------------------ */

    async function openVaultByKey(rawKey, keepCurrentFolder) {
        if (busy) return;
        busy = true;

        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();
        closeFilePreview();
        setProgress(null);
        setMsg('info', '<span class="spinner"></span>Đang mở kho…');

        try {
            const rootKey = ZKKeycode.decode(rawKey);
            const derived = await ZKCrypto.deriveKeys(rootKey);

            const res = await fetch('/api/secret', {
                headers: { 'Authorization': 'Bearer ' + derived.authKeyB64 }
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || 'Không tìm thấy kho lưu trữ với key này.');
            }

            const verHeader = Number(res.headers.get('X-ZKV-Version') || '1');
            const expHeader = Number(res.headers.get('X-ZKV-Expires') || '0');
            const container = new Uint8Array(await res.arrayBuffer());

            setMsg('info', '<span class="spinner"></span>Đang giải mã cây thư mục trên máy bạn…');
            const manifest = await ZKCrypto.decryptDriveManifest(container, rootKey);

            const prevFolder = keepCurrentFolder ? driveFolderId : ROOT_ID;
            activateVaultSession(rootKey, derived.authKeyB64, verHeader, expHeader, manifest.nodes, manifest.folderShares);
            if (keepCurrentFolder) {
                driveFolderId = prevFolder;
                renderDriveWorkspace();
            }
            setMsg(null);
        } catch (err) {
            clearActiveVaultUI();
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
        }
    }

    $('keyIn').addEventListener('input', () => {
        clearTimeout(debounce);
        const value = $('keyIn').value;

        if (!ZKKeycode.isValid(value)) {
            if (value.trim() === '') {
                setMsg(null);
            } else {
                clearActiveVaultUI();
                try {
                    ZKKeycode.decode(value);
                } catch (err) {
                    setMsg('err', esc(err.message));
                }
            }
            return;
        }

        if (value === lastKey) return;
        lastKey = value;
        debounce = setTimeout(() => openVaultByKey(value, false), 250);
    });

    $('copyBtn').addEventListener('click', async () => {
        const key = $('keyOut').textContent;
        if (!key) return;
        try {
            await navigator.clipboard.writeText(key);
        } catch {
            const ta = document.createElement('textarea');
            ta.value = key;
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            ta.remove();
        }
        $('copyBtn').textContent = 'Đã copy';
        setTimeout(() => { $('copyBtn').textContent = 'Copy key'; }, 1600);
    });

    if ($('toggleKeyBtn')) {
        $('toggleKeyBtn').addEventListener('click', () => {
            const expanded = $('keyBox').classList.toggle('is-expanded');
            $('toggleKeyBtn').textContent = expanded ? 'Thu gọn' : 'Xem';
        });
    }

    function applyTheme(dark) {
        if (dark) {
            document.documentElement.setAttribute('data-theme', 'dark');
        } else {
            document.documentElement.removeAttribute('data-theme');
        }
        document.querySelectorAll('.theme-toggle-btn').forEach((btn) => {
            btn.setAttribute('aria-pressed', dark ? 'true' : 'false');
        });
    }

    document.querySelectorAll('.theme-toggle-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
            const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
            applyTheme(!isDark);
        });
    });

    $('lockVaultBtn').addEventListener('click', () => {
        if (busy) return;
        $('keyIn').value = '';
        clearActiveVaultUI();
        setMsg('info', 'Đã đóng kho.');
    });

    /* ------------------------------------------------------------------ */
    /* Hiển thị & Thao tác trên Drive Workspace                            */
    /* ------------------------------------------------------------------ */

    function renderDriveWorkspace() {
        const folders = driveNodes.filter((n) => n.type === 'folder');
        const files = driveNodes.filter((n) => n.type === 'file');
        const totalSize = files.reduce((acc, f) => acc + f.size, 0);

        $('driveStats').textContent =
            folders.length + ' thư mục · ' + files.length + ' tệp · ' +
            formatBytes(totalSize) + ' · v' + activeManifestVersion;

        const expiryInfo = formatExpiryDisplay(activeExpiresAt);
        const expiryEl = $('driveExpiry');
        expiryEl.textContent = expiryInfo.text;
        expiryEl.title = expiryInfo.title;
        expiryEl.classList.toggle('is-timed', expiryInfo.timed);

        if (driveFolderId !== ROOT_ID && !driveNodes.some((n) => n.id === driveFolderId && n.type === 'folder')) {
            driveFolderId = ROOT_ID;
        }

        const navigateToFolder = (id) => {
            driveFolderId = id;
            $('driveSearch').value = '';
            driveSearchQuery = '';
            closeInlineDriveAction();
            closeNoteEditor();
            closeExpiryPanel();
            closeFilePreview();
            renderDriveWorkspace();
        };

        renderBreadcrumbDOM($('driveBreadcrumb'), driveNodes, driveFolderId, navigateToFolder);
        renderSidebarTreeDOM($('driveFolderTree'), driveNodes, driveFolderId, navigateToFolder);

        const listEl = $('driveList');
        listEl.textContent = '';

        const q = driveSearchQuery.trim().toLowerCase();
        const visibleItems = q
            ? sortDriveItems(driveNodes.filter((n) => n.name.toLowerCase().includes(q)))
            : sortDriveItems(driveNodes.filter((n) => (n.parentId || ROOT_ID) === driveFolderId));
        visiblePreviewableItems = visibleItems.filter((n) => getPreviewKind(n) !== null);

        if (visibleItems.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'drive-empty';
            empty.textContent = q
                ? 'Không tìm thấy tệp hay thư mục nào khớp từ khoá "' + driveSearchQuery.trim() + '".'
                : 'Thư mục này đang trống — tạo thư mục mới, tạo tệp .txt hoặc tải tệp từ thanh bên trái.';
            listEl.appendChild(empty);
            return;
        }

        for (const item of visibleItems) {
            const row = document.createElement('div');
            row.className = 'drive-row';
            row.dataset.nodeId = item.id;

            const main = document.createElement('div');
            main.className = 'drive-main';

            const visual = fileVisualKind(item);
            const previewKind = item.type === 'file' ? getPreviewKind(item) : null;
            const icon = document.createElement('span');
            icon.className = 'drive-icon ' + visual.badge;
            icon.appendChild(createSvgIcon(visual.icon, 17));

            const titleGroup = document.createElement('div');
            titleGroup.className = 'drive-title-group';

            const nameBtn = document.createElement('button');
            nameBtn.type = 'button';
            nameBtn.className = 'drive-name-btn' + (item.type === 'folder' ? ' is-folder' : '');
            nameBtn.textContent = item.name;
            if (item.type === 'folder') {
                nameBtn.addEventListener('click', () => navigateToFolder(item.id));
            } else if (isEditableTextFile(item)) {
                nameBtn.addEventListener('click', () => openTextFileInEditor(item));
            } else if (previewKind) {
                nameBtn.addEventListener('click', () => openFilePreview(item));
            } else {
                nameBtn.addEventListener('click', () => downloadFileItem(item));
            }

            const sub = document.createElement('span');
            sub.className = 'drive-sub';
            const locPath = q ? getFolderPathString(driveNodes, item.parentId || ROOT_ID) : '';

            const metaCol = document.createElement('div');
            metaCol.className = 'drive-meta-col';

            if (item.type === 'folder') {
                const subIds = ZKCrypto.collectSubtreeIds(driveNodes, item.id);
                const isSharedFolder = driveFolderShares.some((b) => b.folderId === item.id);
                sub.textContent = (locPath || 'Thư mục') + (isSharedFolder ? ' · Đang chia sẻ' : '');
                metaCol.textContent = (subIds.size - 1) + ' mục bên trong';
            } else {
                const chunksLabel = item.totalChunks > 1 ? ' · ' + item.totalChunks + ' khối' : '';
                sub.textContent = locPath ? (locPath + ' · ' + item.mime) : item.mime;
                metaCol.textContent = formatBytes(item.size) + chunksLabel;
            }

            titleGroup.appendChild(nameBtn);
            titleGroup.appendChild(sub);
            main.appendChild(icon);
            main.appendChild(titleGroup);

            const actions = document.createElement('div');
            actions.className = 'drive-actions';

            if (item.type === 'folder') {
                const openBtn = document.createElement('button');
                openBtn.type = 'button';
                openBtn.className = 'ghost btn-xs';
                openBtn.textContent = 'Mở';
                openBtn.addEventListener('click', () => navigateToFolder(item.id));
                actions.appendChild(openBtn);

                const dlDirBtn = document.createElement('button');
                dlDirBtn.type = 'button';
                dlDirBtn.className = 'primary btn-xs download-folder-btn';
                dlDirBtn.textContent = 'Tải';
                dlDirBtn.title = 'Giải mã và tải cả thư mục dưới dạng tệp .zip';
                dlDirBtn.addEventListener('click', () => downloadFolderAsZip(item.id, item.name));
                actions.appendChild(dlDirBtn);

                const shareBtn = document.createElement('button');
                shareBtn.type = 'button';
                shareBtn.className = 'row-text-btn share-item-btn';
                shareBtn.textContent = 'Chia sẻ';
                shareBtn.addEventListener('click', () => openShareModal(item));
                actions.appendChild(shareBtn);
            } else {
                if (isEditableTextFile(item)) {
                    const viewBtn = document.createElement('button');
                    viewBtn.type = 'button';
                    viewBtn.className = 'ghost btn-xs';
                    viewBtn.textContent = 'Xem / Sửa';
                    viewBtn.addEventListener('click', () => openTextFileInEditor(item));
                    actions.appendChild(viewBtn);
                } else if (previewKind) {
                    const previewBtn = document.createElement('button');
                    previewBtn.type = 'button';
                    previewBtn.className = 'ghost btn-xs preview-item-btn';
                    previewBtn.textContent = 'Xem';
                    previewBtn.addEventListener('click', () => openFilePreview(item));
                    actions.appendChild(previewBtn);
                }

                const dlBtn = document.createElement('button');
                dlBtn.type = 'button';
                dlBtn.className = 'primary btn-xs download-item-btn';
                dlBtn.textContent = 'Tải';
                dlBtn.addEventListener('click', () => downloadFileItem(item));
                actions.appendChild(dlBtn);

                const shareBtn = document.createElement('button');
                shareBtn.type = 'button';
                shareBtn.className = 'row-text-btn share-item-btn';
                shareBtn.textContent = 'Chia sẻ';
                shareBtn.addEventListener('click', () => openShareModal(item));
                actions.appendChild(shareBtn);
            }

            const renBtn = document.createElement('button');
            renBtn.type = 'button';
            renBtn.className = 'row-text-btn';
            renBtn.textContent = 'Đổi tên';
            renBtn.addEventListener('click', () => openRenameAction(item));
            actions.appendChild(renBtn);

            const mvBtn = document.createElement('button');
            mvBtn.type = 'button';
            mvBtn.className = 'row-text-btn';
            mvBtn.textContent = 'Chuyển';
            mvBtn.addEventListener('click', () => openMoveAction(item));
            actions.appendChild(mvBtn);

            const rmBtn = document.createElement('button');
            rmBtn.type = 'button';
            rmBtn.className = 'row-text-btn danger';
            rmBtn.textContent = 'Xoá';
            rmBtn.addEventListener('click', () => deleteDriveNode(item));
            actions.appendChild(rmBtn);

            row.appendChild(main);
            row.appendChild(metaCol);
            row.appendChild(actions);
            listEl.appendChild(row);
        }
    }

    function computeFolderSubtreeSignature(nodes, folderId) {
        const rootNode = nodes.find((n) => n.id === folderId && n.type === 'folder');
        if (!rootNode) return 'missing';
        const subtreeIds = ZKCrypto.collectSubtreeIds(nodes, folderId);
        const rows = [];
        for (const n of nodes) {
            if (n.id === folderId || !subtreeIds.has(n.id)) continue;
            rows.push([
                n.id,
                n.type,
                n.parentId || ROOT_ID,
                n.name,
                n.mime || '',
                n.size || 0,
                n.blobId || '',
                n.updatedAt || 0
            ].join('|'));
        }
        rows.sort();
        return rootNode.id + '|' + rootNode.name + '\n' + rows.join('\n');
    }

    async function syncAffectedFolderShares(prevNodes, nextNodes, bindings) {
        if (!activeAuthKeyB64 || !Array.isArray(bindings) || bindings.length === 0) return;

        for (const b of bindings) {
            const beforeSig = computeFolderSubtreeSignature(prevNodes, b.folderId);
            const afterSig = computeFolderSubtreeSignature(nextNodes, b.folderId);
            if (beforeSig === afterSig) continue;

            try {
                const subtree = ZKCrypto.buildFolderShareSubtree(nextNodes, b.folderId);
                const sealed = await ZKCrypto.encryptShareManifest({
                    kind: 'folder',
                    mode: 'ro',
                    rootFolderId: subtree.rootFolderId,
                    name: subtree.name,
                    nodes: subtree.nodes,
                    updatedAt: Date.now()
                }, b.shareKey);

                const res = await fetch('/api/share', {
                    method: 'PUT',
                    headers: {
                        'Authorization': 'Bearer ' + activeAuthKeyB64,
                        'Content-Type': 'application/octet-stream',
                        'X-ZKV-Share-Id': b.shareId,
                        'X-ZKV-Share-Kind': 'folder',
                        'X-ZKV-Blob-Ids': sealed.blobIds.length > 0 ? sealed.blobIds.join(',') : 'none'
                    },
                    body: sealed.container
                });
                if (!res.ok && res.status !== 404) {
                    const info = await res.json().catch(() => ({}));
                    throw new Error(info.message || ('Đồng bộ liên kết chia sẻ thư mục thất bại (HTTP ' + res.status + ').'));
                }
            } catch (err) {
                if (console && console.warn) console.warn('Folder share sync warning:', err);
            }
        }
    }

    async function commitDriveNodes(nextNodes, okMessage, options) {
        if (busy || !activeRootKey) return false;
        const opts = options || {};
        busy = true;
        if (!opts.silent) {
            setMsg('info', '<span class="spinner"></span>Đang lưu thay đổi…');
        }

        try {
            const prevNodes = driveNodes;
            const prevBindings = driveFolderShares;
            const validFolderIds = new Set(nextNodes.filter((n) => n.type === 'folder').map((n) => n.id));
            const rawNextBindings = Array.isArray(opts.folderShares) ? opts.folderShares : driveFolderShares;
            const nextBindings = rawNextBindings.filter((b) => validFolderIds.has(b.folderId));
            const removedBindings = prevBindings.filter((b) => !nextBindings.some((nb) => nb.shareId === b.shareId));

            const sealed = await ZKCrypto.encryptDriveManifest({
                nodes: nextNodes,
                folderShares: nextBindings
            }, activeRootKey);
            const res = await fetch('/api/secret', {
                method: 'PUT',
                headers: {
                    'Authorization': 'Bearer ' + sealed.authKeyB64,
                    'Content-Type': 'application/octet-stream',
                    'X-ZKV-Blob-Ids': sealed.blobIds.length > 0 ? sealed.blobIds.join(',') : 'none',
                    'X-ZKV-If-Version': String(activeManifestVersion)
                },
                body: sealed.container
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Cập nhật kho thất bại (HTTP ' + res.status + ').'));
            }

            const info = await res.json();
            activeManifestVersion = info.version || (activeManifestVersion + 1);
            activeExpiresAt = typeof info.expiresAt === 'number' ? info.expiresAt : activeExpiresAt;
            driveNodes = nextNodes;
            driveFolderShares = nextBindings;

            if (removedBindings.length > 0) {
                await Promise.allSettled(
                    removedBindings.map((b) => fetch('/api/share?shareId=' + encodeURIComponent(b.shareId), {
                        method: 'DELETE',
                        headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                    }))
                );
            }

            if (!opts.skipFolderShareSync && nextBindings.length > 0) {
                await syncAffectedFolderShares(prevNodes, nextNodes, nextBindings);
            }

            renderDriveWorkspace();
            if (!opts.silent) {
                setMsg('ok', okMessage || 'Đã cập nhật kho lưu trữ (key giữ nguyên).');
            }
            return true;
        } catch (err) {
            if (!opts.silent) {
                setMsg('err', esc(err.message));
            }
            return false;
        } finally {
            busy = false;
        }
    }

    async function downloadFileItem(item) {
        if (busy || !activeAuthKeyB64) return;
        let handle;
        try {
            handle = await openDiskSaveHandle(item.name);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            setMsg('err', esc(err.message));
            return;
        }
        if (busy || !activeAuthKeyB64) return;

        busy = true;
        setProgress(0);
        setMsg('info', '<span class="spinner"></span>Đang tải, giải mã &amp; ghi ra đĩa "' + esc(item.name) + '"…');

        let writable = null;
        try {
            writable = await handle.createWritable();
            await downloadChunkedFileToWritable(
                item,
                activeAuthKeyB64,
                writable,
                (done, total, bytesDone, bytesTotal) => {
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    setProgress(pct);
                    setMsg(
                        'info',
                        '<span class="spinner"></span>Đang giải mã &amp; ghi ra đĩa "' + esc(item.name) + '" — khối ' +
                        done + '/' + total + ' (' + pct + '% · ' +
                        formatBytes(bytesDone) + ' / ' + formatBytes(bytesTotal) + ')…'
                    );
                }
            );
            await writable.close();
            writable = null;
            setMsg('ok', 'Đã giải mã, xác thực toàn vẹn và ghi trực tiếp ra đĩa "' + esc(item.name) + '" (' + item.totalChunks + ' khối).');
        } catch (err) {
            if (writable) {
                await writable.abort().catch(() => {});
            }
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
            setProgress(null);
        }
    }

    async function streamFolderToZipWritable(
        nodes,
        rootFolderId,
        emptyRootName,
        authKeyB64,
        writable,
        onProgress,
        chunkUrlBuilderForFile
    ) {
        if (!window.ZKZip) {
            throw new Error('Không tải được mô-đun đóng gói ZIP.');
        }

        const entries = ZKZip.collectFolderEntries(nodes, rootFolderId, { emptyRootName });
        const fileEntries = entries.filter((e) => e.type === 'file');
        const totalFiles = fileEntries.length;
        const totalBytes = fileEntries.reduce((sum, e) => sum + e.node.size, 0);

        const zip = ZKZip.createStreamingZipWriter(writable);
        const zipWritableSink = {
            write(chunk) {
                return zip.writeFileChunk(chunk);
            }
        };

        let filesDone = 0;
        let bytesDoneBefore = 0;

        for (const entry of entries) {
            if (entry.type === 'dir') {
                await zip.addDirectory(entry.path, entry.updatedAt);
                continue;
            }

            const fileNode = entry.node;
            await zip.beginFile(entry.path, fileNode.updatedAt);
            await downloadChunkedFileToWritable(
                fileNode,
                authKeyB64,
                zipWritableSink,
                (done, total, fileBytesDone) => {
                    if (onProgress) {
                        onProgress(filesDone, totalFiles, bytesDoneBefore + fileBytesDone, totalBytes, fileNode.name);
                    }
                },
                (index) => chunkUrlBuilderForFile(fileNode, index)
            );
            await zip.endFile();

            filesDone++;
            bytesDoneBefore += fileNode.size;
            if (onProgress) {
                onProgress(filesDone, totalFiles, bytesDoneBefore, totalBytes, fileNode.name);
            }
        }

        const summary = await zip.finish();
        return {
            fileCount: totalFiles,
            entryCount: summary.entryCount,
            zipBytes: summary.totalBytes
        };
    }

    async function downloadFolderAsZip(folderId, folderName) {
        if (busy || !activeAuthKeyB64) return;
        const baseName = (folderName || 'ZK-Vault').trim() || 'ZK-Vault';
        const zipName = baseName + '.zip';

        let handle;
        try {
            handle = await openDiskSaveHandle(zipName);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            setMsg('err', esc(err.message));
            return;
        }
        if (busy || !activeAuthKeyB64) return;

        busy = true;
        setProgress(0);
        setMsg('info', '<span class="spinner"></span>Đang giải mã và đóng gói "' + esc(zipName) + '"…');

        let writable = null;
        try {
            writable = await handle.createWritable();
            const res = await streamFolderToZipWritable(
                driveNodes,
                folderId,
                baseName,
                activeAuthKeyB64,
                writable,
                (filesDone, totalFiles, bytesDone, bytesTotal, currentName) => {
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    setProgress(pct);
                    setMsg(
                        'info',
                        '<span class="spinner"></span>Đang đóng gói "' + esc(zipName) + '" — ' +
                        filesDone + '/' + totalFiles + ' tệp (' + esc(currentName) + ' · ' + pct + '%)…'
                    );
                },
                (fileNode, index) => '/api/secret/chunk?blobId=' + encodeURIComponent(fileNode.blobId) + '&index=' + index
            );
            await writable.close();
            writable = null;
            setMsg(
                'ok',
                'Đã giải mã và tải thư mục "' + esc(zipName) + '" (' +
                res.fileCount + ' tệp · ' + formatBytes(res.zipBytes) + ').'
            );
        } catch (err) {
            if (writable) {
                await writable.abort().catch(() => {});
            }
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
            setProgress(null);
        }
    }

    /* ---------------- Trình xem trước an toàn (Ảnh & PDF) ngay trong Drive ---------------- */

    function applyPreviewImageTransform() {
        const img = $('previewImg');
        if (!img) return;
        const mode = PREVIEW_ZOOM_MODES[previewZoomIndex] || 'fit';
        img.className = 'preview-image preview-zoom-' + mode + ' preview-rot-' + previewRotation;
        $('previewZoomResetBtn').textContent = PREVIEW_ZOOM_LABELS[mode] || 'Vừa khung';
        $('previewZoomOutBtn').disabled = previewZoomIndex <= 0;
        $('previewZoomInBtn').disabled = previewZoomIndex >= PREVIEW_ZOOM_MODES.length - 1;
    }

    function updatePreviewPeerControls() {
        const nav = $('previewNavGroup');
        if (!nav || !activePreviewItem) return;
        const idx = visiblePreviewableItems.findIndex((n) => n.id === activePreviewItem.id);
        if (idx === -1 || visiblePreviewableItems.length <= 1) {
            nav.hidden = true;
            return;
        }
        nav.hidden = false;
        $('previewCounter').textContent = (idx + 1) + ' / ' + visiblePreviewableItems.length;
        $('previewPrevBtn').disabled = idx <= 0;
        $('previewNextBtn').disabled = idx >= visiblePreviewableItems.length - 1;
    }

    function navigatePreviewPeer(delta) {
        if (!activePreviewItem) return;
        const idx = visiblePreviewableItems.findIndex((n) => n.id === activePreviewItem.id);
        if (idx === -1) return;
        const nextIdx = idx + delta;
        if (nextIdx < 0 || nextIdx >= visiblePreviewableItems.length) return;
        openFilePreview(visiblePreviewableItems[nextIdx]);
    }

    function showPreviewErrorState(message, allowFallbackDownload) {
        $('previewLoading').hidden = true;
        $('previewImageViewport').hidden = true;
        $('previewPdfFrame').hidden = true;
        $('previewImageControls').hidden = true;
        $('previewErrorText').textContent = message;
        $('previewFallbackDownloadBtn').hidden = !allowFallbackDownload;
        $('previewError').hidden = false;
    }

    async function openFilePreview(item) {
        if (!activeAuthKeyB64 || busy) return;
        const kind = getPreviewKind(item);
        if (!kind) {
            return downloadFileItem(item);
        }

        const reqId = ++previewRequestSeq;
        revokePreviewResources();

        activePreviewItem = item;
        activePreviewKind = kind;
        previewZoomIndex = PREVIEW_DEFAULT_ZOOM_INDEX;
        previewRotation = 0;

        // Cập nhật tiêu đề & biểu tượng trong header modal
        const visual = fileVisualKind(item);
        const badgeEl = $('previewIconBadge');
        badgeEl.className = 'drive-icon ' + visual.badge;
        badgeEl.textContent = '';
        badgeEl.appendChild(createSvgIcon(visual.icon, 17));

        const chunksLabel = item.totalChunks > 1 ? ' · ' + item.totalChunks + ' khối' : '';
        const baseMetaText = (item.mime || 'application/octet-stream') + ' · ' + formatBytes(item.size) + chunksLabel;
        $('previewTitle').textContent = item.name;
        $('previewMeta').textContent = baseMetaText;

        $('previewDownloadBtn').disabled = true;
        $('previewImageControls').hidden = true;
        $('previewImageViewport').hidden = true;
        $('previewPdfFrame').hidden = true;
        $('previewError').hidden = true;
        $('previewFallbackDownloadBtn').hidden = true;

        $('previewLoadingText').textContent = 'Đang tải & giải mã "' + item.name + '" trên trình duyệt…';
        $('previewProgress').hidden = item.totalChunks <= 1;
        $('previewProgress').value = 0;
        $('previewLoading').hidden = false;

        $('previewShortcuts').textContent = kind === 'image'
            ? 'Esc đóng · ← → chuyển tệp · + - phóng to · R xoay'
            : 'Esc đóng · ← → chuyển tệp';

        updatePreviewPeerControls();

        $('previewModal').hidden = false;
        document.body.classList.add('modal-open');
        $('previewCloseBtn').focus();

        try {
            const rawBlob = await downloadChunkedFileToBlob(
                item,
                activeAuthKeyB64,
                (done, total, bytesDone, bytesTotal) => {
                    if (reqId !== previewRequestSeq) return;
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    $('previewProgress').hidden = false;
                    $('previewProgress').value = Math.max(0, Math.min(100, pct));
                    $('previewLoadingText').textContent =
                        'Đang giải mã khối ' + done + '/' + total + ' (' + pct + '% · ' +
                        formatBytes(bytesDone) + ' / ' + formatBytes(bytesTotal) + ')…';
                }
            );

            if (reqId !== previewRequestSeq || !activeAuthKeyB64) return;

            // Kiểm chứng chữ ký nhị phân (Magic Bytes) sau khi giải mã AES-GCM để chống giả mạo MIME/HTML
            const headBytes = new Uint8Array(await rawBlob.slice(0, 1024).arrayBuffer());
            if (reqId !== previewRequestSeq || !activeAuthKeyB64) return;

            const verifiedMime = verifyDecryptedPreviewMime(headBytes, kind, item.mime, item.name);
            activePreviewBlob = rawBlob;
            $('previewDownloadBtn').disabled = false;

            if (!verifiedMime) {
                const kindLabel = kind === 'pdf' ? 'PDF (%PDF-)' : 'ảnh hợp lệ';
                showPreviewErrorState(
                    'Nội dung sau giải mã không khớp chữ ký định dạng ' + kindLabel +
                    '. Đã chặn hiển thị trực tiếp để đảm bảo an toàn — bạn vẫn có thể tải tệp về máy nếu tin tưởng.',
                    true
                );
                return;
            }

            const safeBlob = new Blob([rawBlob], { type: verifiedMime });
            activePreviewBlob = safeBlob;
            const url = URL.createObjectURL(safeBlob);
            activePreviewUrl = url;

            if (kind === 'image') {
                const img = $('previewImg');
                applyPreviewImageTransform();
                img.alt = item.name;
                img.onload = () => {
                    if (reqId !== previewRequestSeq) return;
                    $('previewLoading').hidden = true;
                    $('previewImageViewport').hidden = false;
                    $('previewImageControls').hidden = false;
                    if (img.naturalWidth > 0 && img.naturalHeight > 0) {
                        $('previewMeta').textContent =
                            verifiedMime + ' · ' + img.naturalWidth + ' × ' + img.naturalHeight + ' px · ' +
                            formatBytes(item.size) + chunksLabel;
                    }
                };
                img.onerror = () => {
                    if (reqId !== previewRequestSeq) return;
                    showPreviewErrorState(
                        'Trình duyệt không thể dựng hình cho tệp ảnh này — bạn vẫn có thể tải tệp về máy.',
                        true
                    );
                };
                img.src = url;
                return;
            }

            // PDF: nạp vào iframe bằng Blob URL đã ép kiểu application/pdf
            $('previewMeta').textContent = verifiedMime + ' · ' + formatBytes(item.size) + chunksLabel;
            $('previewLoading').hidden = true;
            const frame = $('previewPdfFrame');
            frame.hidden = false;
            frame.src = url;
        } catch (err) {
            if (reqId !== previewRequestSeq) return;
            showPreviewErrorState(err.message || 'Không thể tải hoặc giải mã tệp để xem trước.', false);
        }
    }

    $('previewCloseBtn').addEventListener('click', closeFilePreview);
    $('previewBackdrop').addEventListener('click', closeFilePreview);
    $('previewPrevBtn').addEventListener('click', () => navigatePreviewPeer(-1));
    $('previewNextBtn').addEventListener('click', () => navigatePreviewPeer(1));

    $('previewZoomOutBtn').addEventListener('click', () => {
        if (previewZoomIndex > 0) {
            previewZoomIndex--;
            applyPreviewImageTransform();
        }
    });
    $('previewZoomInBtn').addEventListener('click', () => {
        if (previewZoomIndex < PREVIEW_ZOOM_MODES.length - 1) {
            previewZoomIndex++;
            applyPreviewImageTransform();
        }
    });
    $('previewZoomResetBtn').addEventListener('click', () => {
        previewZoomIndex = PREVIEW_DEFAULT_ZOOM_INDEX;
        previewRotation = 0;
        applyPreviewImageTransform();
    });
    $('previewRotateBtn').addEventListener('click', () => {
        previewRotation = (previewRotation + 90) % 360;
        applyPreviewImageTransform();
    });

    async function downloadActivePreviewBlob() {
        if (!activePreviewBlob || !activePreviewItem) return;
        const reqId = previewRequestSeq;
        const shortcutsEl = $('previewShortcuts');
        const prevFooter = shortcutsEl ? shortcutsEl.textContent : '';
        try {
            await saveBlobToDisk(activePreviewBlob, activePreviewItem.name);
            setMsg('ok', 'Đã lưu tệp đã giải mã "' + esc(activePreviewItem.name) + '" ra đĩa.');
            if (shortcutsEl) {
                shortcutsEl.textContent = 'Đã lưu "' + activePreviewItem.name + '" ra đĩa.';
                setTimeout(() => {
                    if (previewRequestSeq === reqId && shortcutsEl) {
                        shortcutsEl.textContent = prevFooter;
                    }
                }, 2500);
            }
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            setMsg('err', esc(err.message));
            if (shortcutsEl) {
                shortcutsEl.textContent = 'Không thể lưu tệp: ' + err.message;
                setTimeout(() => {
                    if (previewRequestSeq === reqId && shortcutsEl) {
                        shortcutsEl.textContent = prevFooter;
                    }
                }, 4000);
            }
        }
    }

    $('previewDownloadBtn').addEventListener('click', downloadActivePreviewBlob);
    $('previewFallbackDownloadBtn').addEventListener('click', downloadActivePreviewBlob);

    document.addEventListener('keydown', (e) => {
        const modal = $('previewModal');
        if (!modal || modal.hidden) return;
        if (e.key === 'Escape') {
            e.preventDefault();
            closeFilePreview();
        } else if (e.key === 'ArrowLeft') {
            e.preventDefault();
            navigatePreviewPeer(-1);
        } else if (e.key === 'ArrowRight') {
            e.preventDefault();
            navigatePreviewPeer(1);
        } else if (activePreviewKind === 'image' && !$('previewImageViewport').hidden) {
            if (e.key === '+' || e.key === '=') {
                e.preventDefault();
                if (previewZoomIndex < PREVIEW_ZOOM_MODES.length - 1) {
                    previewZoomIndex++;
                    applyPreviewImageTransform();
                }
            } else if (e.key === '-' || e.key === '_') {
                e.preventDefault();
                if (previewZoomIndex > 0) {
                    previewZoomIndex--;
                    applyPreviewImageTransform();
                }
            } else if (e.key === '0') {
                e.preventDefault();
                previewZoomIndex = PREVIEW_DEFAULT_ZOOM_INDEX;
                previewRotation = 0;
                applyPreviewImageTransform();
            } else if (e.key === 'r' || e.key === 'R') {
                e.preventDefault();
                previewRotation = (previewRotation + 90) % 360;
                applyPreviewImageTransform();
            }
        }
    });

    window.addEventListener('pagehide', revokePreviewResources);

    /* ---------------- Tạo / Xem / Sửa tệp văn bản (.txt) ngay trong Drive ---------------- */

    $('driveNewNoteBtn').addEventListener('click', () => {
        if (!activeRootKey || busy) return;
        closeInlineDriveAction();
        closeExpiryPanel();
        editingNoteNodeId = null;
        $('noteEditorTitle').textContent = 'Tạo tệp văn bản mới trong "' +
            getBreadcrumbChain(driveNodes, driveFolderId).slice(-1)[0].name + '"';
        $('noteNameInput').value = 'ghi-chu.txt';
        $('noteContentInput').value = '';
        $('noteEditorPanel').hidden = false;
        $('noteContentInput').focus();
    });

    async function openTextFileInEditor(item) {
        if (!activeRootKey || busy) return;
        closeInlineDriveAction();
        closeExpiryPanel();
        busy = true;
        setMsg('info', '<span class="spinner"></span>Đang giải mã tệp văn bản "' + esc(item.name) + '"…');

        try {
            const blob = await downloadChunkedFileToBlob(item, activeAuthKeyB64, null);
            const text = await blob.text();
            editingNoteNodeId = item.id;
            $('noteEditorTitle').textContent = 'Xem / Sửa tệp văn bản';
            $('noteNameInput').value = item.name;
            $('noteContentInput').value = text;
            $('noteEditorPanel').hidden = false;
            setMsg(null);
            $('noteContentInput').focus();
        } catch (err) {
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
        }
    }

    $('noteCancelBtn').addEventListener('click', closeNoteEditor);

    $('noteSaveBtn').addEventListener('click', async () => {
        if (!activeRootKey || busy) return;

        let rawName = $('noteNameInput').value.trim();
        if (!rawName) rawName = 'ghi-chu.txt';
        if (!rawName.includes('.')) rawName += '.txt';

        let cleanName;
        try {
            cleanName = ZKCrypto.sanitizeNodeName(rawName);
        } catch (err) {
            return setMsg('err', esc(err.message));
        }

        const targetNode = editingNoteNodeId
            ? driveNodes.find((n) => n.id === editingNoteNodeId)
            : null;
        const parentId = targetNode ? (targetNode.parentId || ROOT_ID) : driveFolderId;

        if (hasSiblingWithSameName(driveNodes, parentId, 'file', cleanName, targetNode ? targetNode.id : null)) {
            return setMsg('err', 'Đã có tệp cùng tên "' + esc(cleanName) + '" trong thư mục này.');
        }

        const contentBytes = new TextEncoder().encode($('noteContentInput').value);
        busy = true;
        $('noteSaveBtn').disabled = true;
        setMsg('info', '<span class="spinner"></span>Đang mã hoá tệp "' + esc(cleanName) + '"…');

        try {
            const meta = await uploadBlobBytesInChunks(contentBytes, activeAuthKeyB64, null);
            const now = Date.now();
            let nextNodes;

            if (targetNode) {
                nextNodes = driveNodes.map((n) =>
                    n.id === targetNode.id
                        ? {
                            ...n,
                            name: cleanName,
                            mime: 'text/plain; charset=utf-8',
                            size: contentBytes.byteLength,
                            blobId: meta.blobId,
                            fileKey: meta.fileKey,
                            noncePrefix: meta.noncePrefix,
                            chunkSize: meta.chunkSize,
                            totalChunks: meta.totalChunks,
                            updatedAt: now
                        }
                        : n
                );
            } else {
                nextNodes = driveNodes.concat([{
                    id: ZKCrypto.randomNodeId('n'),
                    type: 'file',
                    parentId,
                    name: cleanName,
                    mime: 'text/plain; charset=utf-8',
                    size: contentBytes.byteLength,
                    blobId: meta.blobId,
                    fileKey: meta.fileKey,
                    noncePrefix: meta.noncePrefix,
                    chunkSize: meta.chunkSize,
                    totalChunks: meta.totalChunks,
                    createdAt: now,
                    updatedAt: now
                }]);
            }

            busy = false;
            const ok = await commitDriveNodes(
                nextNodes,
                (targetNode ? 'Đã cập nhật tệp "' : 'Đã tạo tệp "') + esc(cleanName) + '".'
            );
            if (ok) closeNoteEditor();
        } catch (err) {
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
            $('noteSaveBtn').disabled = false;
        }
    });

    /* ---------------- Tạo thư mục / Đổi tên / Di chuyển / Xoá / Tải lên ---------------- */

    $('driveSearch').addEventListener('input', () => {
        driveSearchQuery = $('driveSearch').value;
        renderDriveWorkspace();
    });

    $('driveReloadBtn').addEventListener('click', () => {
        if (activeKeyString && !busy) openVaultByKey(activeKeyString, true);
    });

    if ($('driveDownloadCurrentBtn')) {
        $('driveDownloadCurrentBtn').addEventListener('click', () => {
            if (!activeAuthKeyB64 || busy) return;
            const curFolder = driveFolderId === ROOT_ID
                ? null
                : driveNodes.find((n) => n.id === driveFolderId && n.type === 'folder');
            const name = curFolder ? curFolder.name : 'ZK-Vault';
            downloadFolderAsZip(driveFolderId, name);
        });
    }

    $('driveNewFolderBtn').addEventListener('click', () => {
        if (!activeRootKey || busy) return;
        closeNoteEditor();
        closeExpiryPanel();
        pendingAction = { mode: 'mkdir' };
        $('driveActionLabel').textContent = 'Thư mục mới:';
        $('driveActionInput').value = '';
        $('driveActionInput').placeholder = 'Nhập tên thư mục con…';
        $('driveActionInput').hidden = false;
        $('driveMoveSelect').hidden = true;
        $('driveActionConfirm').textContent = 'Tạo thư mục';
        $('driveActionPanel').hidden = false;
        $('driveActionInput').focus();
    });

    function openRenameAction(item) {
        if (!activeRootKey || busy) return;
        closeNoteEditor();
        closeExpiryPanel();
        pendingAction = { mode: 'rename', targetId: item.id };
        $('driveActionLabel').textContent = 'Đổi tên:';
        $('driveActionInput').value = item.name;
        $('driveActionInput').hidden = false;
        $('driveMoveSelect').hidden = true;
        $('driveActionConfirm').textContent = 'Lưu tên mới';
        $('driveActionPanel').hidden = false;
        $('driveActionInput').focus();
        $('driveActionInput').select();
    }

    function openMoveAction(item) {
        if (!activeRootKey || busy) return;
        closeNoteEditor();
        closeExpiryPanel();
        pendingAction = { mode: 'move', targetId: item.id };
        $('driveActionLabel').textContent = 'Chuyển "' + item.name + '" tới:';
        $('driveActionInput').hidden = true;

        const sel = $('driveMoveSelect');
        sel.textContent = '';

        const forbidden = item.type === 'folder'
            ? ZKCrypto.collectSubtreeIds(driveNodes, item.id)
            : new Set();

        const candidates = [{ id: ROOT_ID, label: 'Kho gốc' }];
        for (const f of driveNodes) {
            if (f.type === 'folder' && !forbidden.has(f.id)) {
                candidates.push({
                    id: f.id,
                    label: getFolderPathString(driveNodes, f.id)
                });
            }
        }
        candidates.sort((a, b) => (a.id === ROOT_ID ? -1 : b.id === ROOT_ID ? 1 : a.label.localeCompare(b.label, 'vi')));

        for (const c of candidates) {
            const opt = document.createElement('option');
            opt.value = c.id;
            opt.textContent = c.label;
            if (c.id === (item.parentId || ROOT_ID)) opt.selected = true;
            sel.appendChild(opt);
        }

        sel.hidden = false;
        $('driveActionConfirm').textContent = 'Chuyển tới đây';
        $('driveActionPanel').hidden = false;
        sel.focus();
    }

    $('driveActionCancel').addEventListener('click', closeInlineDriveAction);

    async function executeInlineDriveAction() {
        if (!pendingAction || !activeRootKey || busy) return;
        const act = pendingAction;

        try {
            if (act.mode === 'mkdir') {
                const name = ZKCrypto.sanitizeNodeName($('driveActionInput').value);
                if (hasSiblingWithSameName(driveNodes, driveFolderId, 'folder', name, null)) {
                    return setMsg('err', 'Thư mục "' + esc(name) + '" đã tồn tại trong thư mục này.');
                }
                const now = Date.now();
                const nextNodes = driveNodes.concat([{
                    id: ZKCrypto.randomNodeId('f'),
                    type: 'folder',
                    parentId: driveFolderId,
                    name,
                    createdAt: now,
                    updatedAt: now
                }]);
                closeInlineDriveAction();
                await commitDriveNodes(nextNodes, 'Đã tạo thư mục "' + esc(name) + '".');
                return;
            }

            if (act.mode === 'rename') {
                const target = driveNodes.find((n) => n.id === act.targetId);
                if (!target) return closeInlineDriveAction();
                const newName = ZKCrypto.sanitizeNodeName($('driveActionInput').value);
                if (newName === target.name) return closeInlineDriveAction();

                if (hasSiblingWithSameName(driveNodes, target.parentId || ROOT_ID, target.type, newName, target.id)) {
                    return setMsg('err', 'Đã có mục cùng tên "' + esc(newName) + '" ở thư mục này.');
                }
                const nextNodes = driveNodes.map((n) =>
                    n.id === target.id ? { ...n, name: newName, updatedAt: Date.now() } : n
                );
                closeInlineDriveAction();
                await commitDriveNodes(nextNodes, 'Đã đổi tên thành "' + esc(newName) + '".');
                return;
            }

            if (act.mode === 'move') {
                const target = driveNodes.find((n) => n.id === act.targetId);
                if (!target) return closeInlineDriveAction();
                const destFolderId = $('driveMoveSelect').value || ROOT_ID;
                if (destFolderId === (target.parentId || ROOT_ID)) return closeInlineDriveAction();

                if (hasSiblingWithSameName(driveNodes, destFolderId, target.type, target.name, target.id)) {
                    return setMsg('err', 'Thư mục đích đã có mục trùng tên "' + esc(target.name) + '".');
                }
                const nextNodes = driveNodes.map((n) =>
                    n.id === target.id ? { ...n, parentId: destFolderId, updatedAt: Date.now() } : n
                );
                closeInlineDriveAction();
                await commitDriveNodes(nextNodes, 'Đã di chuyển "' + esc(target.name) + '".');
            }
        } catch (err) {
            setMsg('err', esc(err.message));
        }
    }

    $('driveActionConfirm').addEventListener('click', executeInlineDriveAction);
    $('driveActionInput').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') executeInlineDriveAction();
        if (e.key === 'Escape') closeInlineDriveAction();
    });

    async function deleteDriveNode(item) {
        if (!activeRootKey || busy) return;
        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();
        closeFilePreview();
        const removeIds = ZKCrypto.collectSubtreeIds(driveNodes, item.id);
        const nextNodes = driveNodes.filter((n) => !removeIds.has(n.id));
        const label = item.type === 'folder'
            ? 'Đã xoá thư mục "' + esc(item.name) + '" (' + removeIds.size + ' mục).'
            : 'Đã xoá tệp "' + esc(item.name) + '".';
        await commitDriveNodes(nextNodes, label);
    }

    async function uploadFilesIntoWorkspace(fileList, preserveRelativePath) {
        const files = Array.from(fileList || []);
        if (files.length === 0 || !activeRootKey || busy) return;

        const existingBytes = driveNodes
            .filter((n) => n.type === 'file')
            .reduce((acc, f) => acc + f.size, 0);

        let batchBytes = 0;
        for (const f of files) {
            if (f.size > maxFileBytes) {
                return setMsg('err', 'Tệp "' + esc(f.name) + '" vượt giới hạn ' + formatBytes(maxFileBytes) + '.');
            }
            batchBytes += f.size;
        }
        if (existingBytes + batchBytes > maxVaultBytes) {
            return setMsg('err', 'Tổng dung lượng kho vượt giới hạn ' + formatBytes(maxVaultBytes) + '.');
        }

        busy = true;
        setProgress(0);

        try {
            const workingNodes = driveNodes.map((n) => ({ ...n }));
            let uploadedBytes = 0;
            const now = Date.now();

            for (let i = 0; i < files.length; i++) {
                const f = files[i];
                let targetParent = driveFolderId;
                let rawName = f.name;

                if (preserveRelativePath && f.webkitRelativePath) {
                    const segs = f.webkitRelativePath.split('/').filter(Boolean);
                    if (segs.length > 1) {
                        targetParent = ensureRelativeFolderPath(workingNodes, driveFolderId, segs.slice(0, -1));
                        rawName = segs[segs.length - 1];
                    }
                }

                const safeName = deduplicateSiblingName(workingNodes, targetParent, 'file', rawName);
                const meta = await uploadBlobBytesInChunks(f, activeAuthKeyB64, (chunkBytes) => {
                    uploadedBytes += chunkBytes;
                    const pct = batchBytes > 0 ? Math.round((uploadedBytes / batchBytes) * 100) : 100;
                    setProgress(pct);
                    setMsg(
                        'info',
                        '<span class="spinner"></span>Đang mã hoá &amp; tải lên "' + esc(safeName) + '" (' +
                        (i + 1) + '/' + files.length + ' · ' + pct + '% · ' +
                        formatBytes(uploadedBytes) + ' / ' + formatBytes(batchBytes) + ')…'
                    );
                });

                workingNodes.push({
                    id: ZKCrypto.randomNodeId('n'),
                    type: 'file',
                    parentId: targetParent,
                    name: safeName,
                    mime: f.type || 'application/octet-stream',
                    size: f.size,
                    blobId: meta.blobId,
                    fileKey: meta.fileKey,
                    noncePrefix: meta.noncePrefix,
                    chunkSize: meta.chunkSize,
                    totalChunks: meta.totalChunks,
                    createdAt: now,
                    updatedAt: now
                });
            }

            busy = false;
            await commitDriveNodes(workingNodes, 'Đã tải lên ' + files.length + ' tệp.');
        } catch (err) {
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
            setProgress(null);
        }
    }

    $('driveUploadIn').addEventListener('change', () => {
        uploadFilesIntoWorkspace($('driveUploadIn').files, false);
        $('driveUploadIn').value = '';
    });

    $('driveUploadFolderIn').addEventListener('change', () => {
        uploadFilesIntoWorkspace($('driveUploadFolderIn').files, true);
        $('driveUploadFolderIn').value = '';
    });

    $('driveList').addEventListener('dragover', (e) => {
        e.preventDefault();
        $('driveList').classList.add('drag-over');
    });
    $('driveList').addEventListener('dragleave', () => {
        $('driveList').classList.remove('drag-over');
    });
    $('driveList').addEventListener('drop', (e) => {
        e.preventDefault();
        $('driveList').classList.remove('drag-over');
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            uploadFilesIntoWorkspace(e.dataTransfer.files, false);
        }
    });

    /* ---------------- Cấu hình thời gian tự huỷ cho kho đang mở ---------------- */

    $('vaultTtlSelect').addEventListener('change', () => {
        syncCustomTtlVisibility($('vaultTtlSelect'), $('vaultTtlCustom'));
        if ($('vaultTtlSelect').value === 'custom') $('vaultTtlValue').focus();
    });

    $('editExpiryBtn').addEventListener('click', () => {
        if (!activeAuthKeyB64 || busy) return;
        closeInlineDriveAction();
        closeNoteEditor();

        const sel = $('vaultTtlSelect');
        if (!activeExpiresAt || activeExpiresAt <= 0) {
            sel.value = '0';
        } else {
            const remainSec = Math.max(60, Math.round((activeExpiresAt - Date.now()) / 1000));
            const presets = [3600, 86400, 604800, 2592000];
            const nearPreset = presets.find((p) => Math.abs(p - remainSec) <= Math.max(120, p * 0.05));
            if (nearPreset) {
                sel.value = String(nearPreset);
            } else {
                sel.value = 'custom';
                if (remainSec >= 86400 && remainSec % 86400 < 3600) {
                    $('vaultTtlUnit').value = '86400';
                    $('vaultTtlValue').value = String(Math.max(1, Math.round(remainSec / 86400)));
                } else if (remainSec >= 3600) {
                    $('vaultTtlUnit').value = '3600';
                    $('vaultTtlValue').value = String(Math.max(1, Math.round(remainSec / 3600)));
                } else {
                    $('vaultTtlUnit').value = '60';
                    $('vaultTtlValue').value = String(Math.max(1, Math.round(remainSec / 60)));
                }
            }
        }
        syncCustomTtlVisibility(sel, $('vaultTtlCustom'));
        $('expiryConfigPanel').hidden = false;
        sel.focus();
    });

    $('expiryCancelBtn').addEventListener('click', closeExpiryPanel);

    async function saveVaultExpiryConfig() {
        if (!activeAuthKeyB64 || busy) return;
        const ttlChoice = readTtlPickerSeconds($('vaultTtlSelect'), $('vaultTtlValue'), $('vaultTtlUnit'));
        if (!ttlChoice.ok) {
            return setMsg('err', esc(ttlChoice.message));
        }

        busy = true;
        $('expirySaveBtn').disabled = true;
        setMsg('info', '<span class="spinner"></span>Đang cập nhật cấu hình tự huỷ kho…');

        try {
            const res = await fetch('/api/secret/expiry', {
                method: 'PATCH',
                headers: {
                    'Authorization': 'Bearer ' + activeAuthKeyB64,
                    'X-ZKV-TTL': String(ttlChoice.ttlSeconds)
                }
            });
            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Cập nhật thời gian tự huỷ thất bại (HTTP ' + res.status + ').'));
            }
            const info = await res.json();
            activeExpiresAt = typeof info.expiresAt === 'number' ? info.expiresAt : 0;
            closeExpiryPanel();
            renderDriveWorkspace();
            setMsg(
                'ok',
                ttlChoice.ttlSeconds === 0
                    ? 'Đã tắt chế độ tự huỷ — kho này sẽ không tự động bị xoá.'
                    : 'Đã cập nhật hẹn giờ: kho sẽ ' + formatTtlDuration(ttlChoice.ttlSeconds) + '.'
            );
        } catch (err) {
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
            $('expirySaveBtn').disabled = false;
        }
    }

    $('expirySaveBtn').addEventListener('click', saveVaultExpiryConfig);
    $('vaultTtlValue').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') saveVaultExpiryConfig();
        if (e.key === 'Escape') closeExpiryPanel();
    });

    $('delVaultBtn').addEventListener('click', async () => {
        if (busy || !activeAuthKeyB64) return;
        busy = true;
        $('delVaultBtn').disabled = true;
        setMsg('info', '<span class="spinner"></span>Đang xoá toàn bộ kho…');

        try {
            const res = await fetch('/api/secret', {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Xoá kho thất bại (HTTP ' + res.status + ').'));
            }
            $('keyIn').value = '';
            clearActiveVaultUI();
            setMsg('ok', 'Đã xoá vĩnh viễn toàn bộ kho.');
        } catch (err) {
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
            $('delVaultBtn').disabled = false;
        }
    });

    /* ------------------------------------------------------------------ */
    /* Chia sẻ tệp & thư mục — Hộp thoại chủ kho (Read-Only Share Modal)  */
    /* ------------------------------------------------------------------ */

    function setShareModalMsg(text) {
        const el = $('shareModalMsg');
        if (!el) return;
        if (!text) {
            el.hidden = true;
            el.textContent = '';
            return;
        }
        el.hidden = false;
        el.textContent = text;
    }

    async function copyPlainText(text) {
        try {
            await navigator.clipboard.writeText(text);
        } catch {
            const ta = document.createElement('textarea');
            ta.value = text;
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            ta.remove();
        }
    }

    async function refreshShareList(item) {
        const listEl = $('shareActiveList');
        const countEl = $('shareListCount');
        if (!listEl || !activeAuthKeyB64 || !item) return;

        const isFolder = item.type === 'folder';
        listEl.textContent = '';
        const loading = document.createElement('div');
        loading.className = 'share-active-empty';
        loading.textContent = 'Đang tải danh sách liên kết…';
        listEl.appendChild(loading);
        if (countEl) countEl.textContent = '';

        try {
            const endpoint = isFolder
                ? '/api/shares?kind=folder'
                : '/api/shares?blobId=' + encodeURIComponent(item.blobId);
            const res = await fetch(endpoint, {
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || 'Không tải được danh sách chia sẻ.');
            }
            const info = await res.json();
            const serverShares = Array.isArray(info.shares) ? info.shares : [];

            if (!shareModalItem || shareModalItem.id !== item.id) return;

            let shares = serverShares;
            const bindingById = new Map(driveFolderShares.map((b) => [b.shareId, b]));
            if (isFolder) {
                const activeServerIds = new Set(serverShares.map((s) => s.shareId));
                const localForFolder = driveFolderShares.filter((b) => b.folderId === item.id);
                const localIdsForFolder = new Set(localForFolder.map((b) => b.shareId));
                shares = serverShares.filter((s) => localIdsForFolder.has(s.shareId));

                // Dọn liên kết cục bộ nếu đã hết hạn trên server
                const pruned = driveFolderShares.filter((b) => b.folderId !== item.id || activeServerIds.has(b.shareId));
                if (pruned.length !== driveFolderShares.length) {
                    driveFolderShares = pruned;
                    renderDriveWorkspace();
                }
            }

            listEl.textContent = '';
            if (countEl) countEl.textContent = shares.length > 0 ? (shares.length + ' liên kết') : '';

            if (shares.length === 0) {
                const empty = document.createElement('div');
                empty.className = 'share-active-empty';
                empty.textContent = isFolder
                    ? 'Chưa có liên kết chia sẻ nào cho thư mục này.'
                    : 'Chưa có liên kết chia sẻ nào cho tệp này.';
                listEl.appendChild(empty);
                return;
            }

            for (const sh of shares) {
                const row = document.createElement('div');
                row.className = 'share-active-row';
                row.dataset.shareId = sh.shareId;

                const left = document.createElement('div');
                left.className = 'share-active-info';

                const modePill = document.createElement('span');
                modePill.className = 'share-mode-pill' + (isFolder ? ' is-sync' : '');
                modePill.textContent = isFolder
                    ? 'Chỉ đọc · Đồng bộ'
                    : (sh.mode === 'rw' ? 'Cho phép sửa' : 'Chỉ đọc');

                const idCode = document.createElement('code');
                idCode.className = 'share-id-code';
                idCode.textContent = '#' + sh.shareId.slice(0, 10) + '…';

                const meta = document.createElement('span');
                meta.className = 'share-active-meta';
                const expInfo = formatExpiryDisplay(sh.expiresAt);
                meta.textContent = expInfo.text + (isFolder && sh.version > 1 ? ' · v' + sh.version : '');
                meta.title = expInfo.title;

                left.appendChild(modePill);
                left.appendChild(idCode);
                left.appendChild(meta);

                const rowActions = document.createElement('div');
                rowActions.className = 'share-active-actions';

                const binding = isFolder ? bindingById.get(sh.shareId) : null;
                if (binding && binding.shareKey) {
                    const cpBtn = document.createElement('button');
                    cpBtn.type = 'button';
                    cpBtn.className = 'row-text-btn';
                    cpBtn.textContent = 'Copy link';
                    cpBtn.addEventListener('click', async () => {
                        await copyPlainText(window.location.origin + '/#s=' + binding.shareKey);
                        cpBtn.textContent = 'Đã copy';
                        setTimeout(() => { cpBtn.textContent = 'Copy link'; }, 1600);
                    });
                    rowActions.appendChild(cpBtn);
                }

                const revokeBtn = document.createElement('button');
                revokeBtn.type = 'button';
                revokeBtn.className = 'row-text-btn danger revoke-share-btn';
                revokeBtn.textContent = 'Thu hồi';
                revokeBtn.addEventListener('click', () => revokeShareById(sh.shareId, item));
                rowActions.appendChild(revokeBtn);

                row.appendChild(left);
                row.appendChild(rowActions);
                listEl.appendChild(row);
            }
        } catch (err) {
            listEl.textContent = '';
            const empty = document.createElement('div');
            empty.className = 'share-active-empty';
            empty.textContent = err.message || 'Lỗi khi tải danh sách liên kết.';
            listEl.appendChild(empty);
        }
    }

    function openShareModal(item) {
        if (!activeAuthKeyB64 || busy || !item || (item.type !== 'file' && item.type !== 'folder')) return;
        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();

        shareModalItem = item;
        lastCreatedShareId = '';

        const isFolder = item.type === 'folder';
        const visual = fileVisualKind(item);
        const badgeEl = $('shareModalIconBadge');
        badgeEl.className = 'drive-icon ' + visual.badge;
        badgeEl.textContent = '';
        badgeEl.appendChild(createSvgIcon(visual.icon, 17));

        if (isFolder) {
            const subtree = ZKCrypto.buildFolderShareSubtree(driveNodes, item.id);
            const subFolders = subtree.nodes.filter((n) => n.type === 'folder').length;
            const subFiles = subtree.nodes.filter((n) => n.type === 'file').length;
            $('shareModalTitle').textContent = 'Chia sẻ thư mục "' + item.name + '"';
            $('shareModalMeta').textContent = subFolders + ' thư mục con · ' + subFiles + ' tệp · Tự động đồng bộ khi thay đổi';
            if ($('shareListHeading')) $('shareListHeading').textContent = 'Liên kết đang hoạt động của thư mục này';
        } else {
            const chunksLabel = item.totalChunks > 1 ? ' · ' + item.totalChunks + ' khối' : '';
            $('shareModalTitle').textContent = 'Chia sẻ "' + item.name + '"';
            $('shareModalMeta').textContent = (item.mime || 'application/octet-stream') + ' · ' + formatBytes(item.size) + chunksLabel;
            if ($('shareListHeading')) $('shareListHeading').textContent = 'Liên kết đang hoạt động của tệp này';
        }

        $('shareTtlSelect').value = '0';
        syncCustomTtlVisibility($('shareTtlSelect'), $('shareTtlCustom'));
        $('shareResultBox').hidden = true;
        $('shareLinkOutput').value = '';
        setShareModalMsg('');

        $('shareModal').hidden = false;
        document.body.classList.add('modal-open');
        refreshShareList(item);
    }

    async function createReadOnlyShareLink() {
        if (!shareModalItem || !activeAuthKeyB64 || busy) return;
        setShareModalMsg('');

        const ttlChoice = readTtlPickerSeconds($('shareTtlSelect'), $('shareTtlValue'), $('shareTtlUnit'));
        if (!ttlChoice.ok) {
            return setShareModalMsg(ttlChoice.message);
        }

        const item = shareModalItem;
        const isFolder = item.type === 'folder';
        const btn = $('createShareLinkBtn');
        btn.disabled = true;
        btn.textContent = 'Đang tạo liên kết…';

        try {
            const shareKey = ZKCrypto.randomKey();
            let sealed;
            const headers = {
                'Authorization': 'Bearer ' + activeAuthKeyB64,
                'Content-Type': 'application/octet-stream',
                'X-ZKV-Share-Mode': 'ro',
                'X-ZKV-TTL': String(ttlChoice.ttlSeconds)
            };

            if (isFolder) {
                const subtree = ZKCrypto.buildFolderShareSubtree(driveNodes, item.id);
                sealed = await ZKCrypto.encryptShareManifest({
                    kind: 'folder',
                    mode: 'ro',
                    rootFolderId: subtree.rootFolderId,
                    name: subtree.name,
                    nodes: subtree.nodes,
                    updatedAt: Date.now()
                }, shareKey);
                headers['X-ZKV-Share-Id'] = sealed.shareId;
                headers['X-ZKV-Share-Kind'] = 'folder';
                headers['X-ZKV-Blob-Ids'] = sealed.blobIds.length > 0 ? sealed.blobIds.join(',') : 'none';
            } else {
                sealed = await ZKCrypto.encryptShareManifest({
                    kind: 'file',
                    mode: 'ro',
                    nodeId: item.id,
                    name: item.name,
                    mime: item.mime,
                    size: item.size,
                    blobId: item.blobId,
                    fileKey: item.fileKey,
                    noncePrefix: item.noncePrefix,
                    chunkSize: item.chunkSize,
                    totalChunks: item.totalChunks,
                    updatedAt: Date.now()
                }, shareKey);
                headers['X-ZKV-Share-Id'] = sealed.shareId;
                headers['X-ZKV-Share-Kind'] = 'file';
                headers['X-ZKV-Blob-Id'] = item.blobId;
            }

            const res = await fetch('/api/share', {
                method: 'POST',
                headers,
                body: sealed.container
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Không tạo được liên kết chia sẻ (HTTP ' + res.status + ').'));
            }

            if (isFolder) {
                const nextBindings = driveFolderShares.concat([{
                    shareId: sealed.shareId,
                    folderId: item.id,
                    shareKey: sealed.shareKeyB64,
                    createdAt: Date.now()
                }]);
                const saved = await commitDriveNodes(driveNodes, null, {
                    folderShares: nextBindings,
                    silent: true,
                    skipFolderShareSync: true
                });
                if (!saved) {
                    await fetch('/api/share?shareId=' + encodeURIComponent(sealed.shareId), {
                        method: 'DELETE',
                        headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                    }).catch(() => {});
                    throw new Error('Không thể lưu tham chiếu đồng bộ vào bản đồ kho (có thể kho vừa có thay đổi khác — hãy bấm Làm mới).');
                }
            }

            const shareUrl = window.location.origin + '/#s=' + sealed.shareKeyB64;
            lastCreatedShareId = sealed.shareId;
            $('shareLinkOutput').value = shareUrl;
            $('openShareLinkBtn').href = shareUrl;
            $('shareResultBox').hidden = false;
            $('copyShareLinkBtn').textContent = 'Copy link';
            await refreshShareList(item);
        } catch (err) {
            setShareModalMsg(err.message || 'Tạo liên kết chia sẻ thất bại.');
        } finally {
            btn.disabled = false;
            btn.textContent = 'Tạo liên kết chỉ đọc';
        }
    }

    async function revokeShareById(shareId, item) {
        if (!activeAuthKeyB64) return;
        setShareModalMsg('');
        try {
            const res = await fetch('/api/share?shareId=' + encodeURIComponent(shareId), {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok && res.status !== 404) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Thu hồi liên kết thất bại (HTTP ' + res.status + ').'));
            }
            if (item && item.type === 'folder') {
                const nextBindings = driveFolderShares.filter((b) => b.shareId !== shareId);
                if (nextBindings.length !== driveFolderShares.length) {
                    await commitDriveNodes(driveNodes, null, {
                        folderShares: nextBindings,
                        silent: true,
                        skipFolderShareSync: true
                    });
                }
            }
            if (shareId === lastCreatedShareId) {
                lastCreatedShareId = '';
                $('shareResultBox').hidden = true;
                $('shareLinkOutput').value = '';
            }
            await refreshShareList(item);
        } catch (err) {
            setShareModalMsg(err.message || 'Thu hồi liên kết thất bại.');
        }
    }

    $('shareTtlSelect').addEventListener('change', () => {
        syncCustomTtlVisibility($('shareTtlSelect'), $('shareTtlCustom'));
        if ($('shareTtlSelect').value === 'custom') $('shareTtlValue').focus();
    });
    $('createShareLinkBtn').addEventListener('click', createReadOnlyShareLink);
    $('shareModalCloseBtn').addEventListener('click', closeShareModal);
    $('shareModalBackdrop').addEventListener('click', closeShareModal);
    $('copyShareLinkBtn').addEventListener('click', async () => {
        const link = $('shareLinkOutput').value;
        if (!link) return;
        await copyPlainText(link);
        $('copyShareLinkBtn').textContent = 'Đã copy';
        setTimeout(() => { $('copyShareLinkBtn').textContent = 'Copy link'; }, 1600);
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && $('shareModal') && !$('shareModal').hidden) {
            e.preventDefault();
            closeShareModal();
        }
    });

    /* ------------------------------------------------------------------ */
    /* Trang xem tệp chia sẻ cho người nhận (#s=<43-char-Base64URL>)       */
    /* ------------------------------------------------------------------ */

    function parseShareKeyFromHash() {
        const m = /^#s=(.+)$/.exec(window.location.hash || '');
        return m ? decodeURIComponent(m[1]).trim() : null;
    }

    function revokeShareViewResources() {
        const img = $('shareViewImg');
        if (img) {
            img.onload = null;
            img.onerror = null;
            img.removeAttribute('src');
        }
        const frame = $('shareViewPdfFrame');
        if (frame && frame.getAttribute('src')) {
            frame.src = 'about:blank';
            frame.removeAttribute('src');
        }
        if (shareViewBlobUrl) {
            URL.revokeObjectURL(shareViewBlobUrl);
            shareViewBlobUrl = null;
        }
        shareViewBlob = null;
        shareViewTextContent = '';
    }

    function closeSharedView() {
        shareViewSeq++;
        revokeShareViewResources();
        shareViewKeyB64 = '';
        shareViewAuthKeyB64 = '';
        shareViewKind = 'file';
        shareViewMeta = null;
        shareViewImgZoomIndex = PREVIEW_DEFAULT_ZOOM_INDEX;
        shareViewImgRotation = 0;
        shareFolderRootName = '';
        shareFolderNodes = [];
        shareFolderCurrentId = ROOT_ID;
        shareFolderSearchQuery = '';
        shareFolderActiveFile = null;
        if ($('shareFolderSearch')) $('shareFolderSearch').value = '';
        if ($('shareViewBody')) $('shareViewBody').classList.remove('is-folder-browser');
        if ($('shareStage')) $('shareStage').hidden = true;
    }

    function applyShareImgTransform() {
        const img = $('shareViewImg');
        if (!img) return;
        const mode = PREVIEW_ZOOM_MODES[shareViewImgZoomIndex] || 'fit';
        img.className = 'preview-image preview-zoom-' + mode + ' preview-rot-' + shareViewImgRotation;
        $('shareImgZoomResetBtn').textContent = PREVIEW_ZOOM_LABELS[mode] || 'Vừa khung';
        $('shareImgZoomOutBtn').disabled = shareViewImgZoomIndex <= 0;
        $('shareImgZoomInBtn').disabled = shareViewImgZoomIndex >= PREVIEW_ZOOM_MODES.length - 1;
    }

    function buildShareChunkUrl(fileMeta, index) {
        if (shareViewKind === 'folder' && fileMeta && fileMeta.blobId) {
            return '/api/share/chunk?blobId=' + encodeURIComponent(fileMeta.blobId) + '&index=' + index;
        }
        return '/api/share/chunk?index=' + index;
    }

    function hideShareSingleViewers() {
        $('shareViewLoading').hidden = true;
        $('shareViewTextWrap').hidden = true;
        $('shareViewImageWrap').hidden = true;
        $('shareViewPdfFrame').hidden = true;
        $('shareViewBinaryWrap').hidden = true;
        $('shareViewImgControls').hidden = true;
        $('shareViewCopyTextBtn').hidden = true;
        $('shareViewError').hidden = true;
    }

    function showShareViewError(message) {
        hideShareSingleViewers();
        if ($('shareViewFolderWrap')) $('shareViewFolderWrap').hidden = true;
        if ($('shareViewDownloadFolderBtn')) $('shareViewDownloadFolderBtn').hidden = true;
        if ($('shareViewBody')) $('shareViewBody').classList.remove('is-folder-browser');
        $('shareViewErrorText').textContent = message;
        $('shareViewError').hidden = false;
    }

    async function fetchDecryptedShareBlob(onProgress) {
        if (shareViewBlob) return shareViewBlob;
        if (!shareViewMeta || !shareViewAuthKeyB64) {
            throw new Error('Không có thông tin tệp chia sẻ.');
        }
        const fileMeta = shareViewMeta;
        return downloadChunkedFileToBlob(
            fileMeta,
            shareViewAuthKeyB64,
            onProgress,
            (index) => buildShareChunkUrl(fileMeta, index)
        );
    }

    async function downloadActiveShareFile() {
        if (!shareViewMeta || !shareViewAuthKeyB64) return;
        const fileMeta = shareViewMeta;
        const btn = $('shareViewDownloadBtn');
        const binBtn = $('shareViewBinaryDownloadBtn');
        if (btn && btn.disabled) return;

        if (shareViewBlob) {
            const reqId = shareViewSeq;
            const metaEl = $('shareViewMeta');
            const prevMeta = metaEl ? metaEl.textContent : '';
            if (btn) btn.disabled = true;
            try {
                await saveBlobToDisk(shareViewBlob, fileMeta.name);
                if (metaEl) {
                    metaEl.textContent = 'Đã lưu "' + fileMeta.name + '" ra đĩa.';
                    setTimeout(() => {
                        if (shareViewSeq === reqId && metaEl) metaEl.textContent = prevMeta;
                    }, 2500);
                }
            } catch (err) {
                if (err && err.name === 'AbortError') return;
                if (metaEl) {
                    metaEl.textContent = 'Không thể lưu tệp: ' + (err.message || 'Lỗi ghi đĩa.');
                    setTimeout(() => {
                        if (shareViewSeq === reqId && metaEl) metaEl.textContent = prevMeta;
                    }, 4000);
                }
            } finally {
                if (btn && shareViewSeq === reqId) btn.disabled = false;
            }
            return;
        }

        let handle;
        try {
            handle = await openDiskSaveHandle(fileMeta.name);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            showShareViewError(err.message || 'Trình duyệt không hỗ trợ lưu trực tiếp ra đĩa.');
            return;
        }
        if (!shareViewMeta || !shareViewAuthKeyB64) return;

        btn.disabled = true;
        if (binBtn) binBtn.disabled = true;
        $('shareViewBinaryWrap').hidden = true;
        $('shareViewError').hidden = true;
        $('shareViewLoadingText').textContent = 'Đang giải mã & ghi ra đĩa "' + fileMeta.name + '"…';
        $('shareViewProgress').hidden = false;
        $('shareViewProgress').value = 0;
        $('shareViewLoading').hidden = false;

        let writable = null;
        try {
            writable = await handle.createWritable();
            await downloadChunkedFileToWritable(
                fileMeta,
                shareViewAuthKeyB64,
                writable,
                (done, total, bytesDone, bytesTotal) => {
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    $('shareViewProgress').value = Math.max(0, Math.min(100, pct));
                    $('shareViewLoadingText').textContent =
                        'Đang giải mã & ghi ra đĩa khối ' + done + '/' + total + ' (' + pct + '% · ' +
                        formatBytes(bytesDone) + ' / ' + formatBytes(bytesTotal) + ')…';
                },
                (index) => buildShareChunkUrl(fileMeta, index)
            );
            await writable.close();
            writable = null;
            $('shareViewLoading').hidden = true;
            $('shareViewBinaryDesc').textContent = 'Đã giải mã, xác thực toàn vẹn và ghi trực tiếp ra đĩa "' + fileMeta.name + '" (' + fileMeta.totalChunks + ' khối).';
            $('shareViewBinaryWrap').hidden = false;
        } catch (err) {
            if (writable) {
                await writable.abort().catch(() => {});
            }
            showShareViewError(err.message || 'Không thể tải hoặc giải mã tệp chia sẻ.');
        } finally {
            btn.disabled = false;
            if (binBtn) binBtn.disabled = false;
        }
    }

    async function renderSharedSingleFileViewer(meta, reqId) {
        const fileItem = { ...meta, type: 'file' };
        shareViewMeta = fileItem;

        const visual = fileVisualKind(fileItem);
        const badgeEl = $('shareViewIconBadge');
        badgeEl.className = 'drive-icon ' + visual.badge;
        badgeEl.textContent = '';
        badgeEl.appendChild(createSvgIcon(visual.icon, 17));

        const chunksLabel = fileItem.totalChunks > 1 ? ' · ' + fileItem.totalChunks + ' khối' : '';
        $('shareViewTitle').textContent = fileItem.name;
        $('shareViewMeta').textContent = (fileItem.mime || 'application/octet-stream') + ' · ' + formatBytes(fileItem.size) + chunksLabel;
        $('shareViewDownloadBtn').hidden = false;
        $('shareViewDownloadBtn').disabled = false;

        const previewKind = getPreviewKind(fileItem);
        const isText = isEditableTextFile(fileItem);

        // Tệp nhị phân hoặc quá lớn -> không tự động tải toàn bộ, để người nhận chủ động bấm Tải
        if (!isText && !previewKind) {
            $('shareViewLoading').hidden = true;
            $('shareViewBinaryDesc').textContent =
                'Tệp "' + fileItem.name + '" (' + formatBytes(fileItem.size) + chunksLabel +
                ') sẵn sàng giải mã trực tiếp trên trình duyệt của bạn.';
            $('shareViewBinaryWrap').hidden = false;
            return;
        }

        // Văn bản / Ảnh / PDF -> giải mã ngay và hiển thị xem trước an toàn
        $('shareViewLoadingText').textContent = 'Đang giải mã nội dung "' + fileItem.name + '"…';
        $('shareViewProgress').hidden = fileItem.totalChunks <= 1;
        $('shareViewProgress').value = 0;
        $('shareViewLoading').hidden = false;

        const rawBlob = await fetchDecryptedShareBlob((done, total, bytesDone, bytesTotal) => {
            if (reqId !== shareViewSeq) return;
            const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
            $('shareViewProgress').hidden = false;
            $('shareViewProgress').value = Math.max(0, Math.min(100, pct));
            $('shareViewLoadingText').textContent =
                'Đang giải mã khối ' + done + '/' + total + ' (' + pct + '% · ' +
                formatBytes(bytesDone) + ' / ' + formatBytes(bytesTotal) + ')…';
        });
        if (reqId !== shareViewSeq) return;

        shareViewBlob = rawBlob;

        if (isText) {
            const text = await rawBlob.text();
            if (reqId !== shareViewSeq) return;
            shareViewTextContent = text;
            $('shareViewText').textContent = text;
            $('shareViewLoading').hidden = true;
            $('shareViewTextWrap').hidden = false;
            $('shareViewCopyTextBtn').hidden = false;
            return;
        }

        const headBytes = new Uint8Array(await rawBlob.slice(0, 1024).arrayBuffer());
        if (reqId !== shareViewSeq) return;

        const verifiedMime = verifyDecryptedPreviewMime(headBytes, previewKind, fileItem.mime, fileItem.name);
        if (!verifiedMime) {
            const kindLabel = previewKind === 'pdf' ? 'PDF (%PDF-)' : 'ảnh hợp lệ';
            showShareViewError(
                'Nội dung sau giải mã không khớp chữ ký định dạng ' + kindLabel +
                '. Đã chặn hiển thị trực tiếp để đảm bảo an toàn — bạn vẫn có thể bấm Tải tệp về máy.'
            );
            return;
        }

        const safeBlob = new Blob([rawBlob], { type: verifiedMime });
        shareViewBlob = safeBlob;
        const url = URL.createObjectURL(safeBlob);
        shareViewBlobUrl = url;

        if (previewKind === 'image') {
            shareViewImgZoomIndex = PREVIEW_DEFAULT_ZOOM_INDEX;
            shareViewImgRotation = 0;
            applyShareImgTransform();
            const img = $('shareViewImg');
            img.alt = fileItem.name;
            img.onload = () => {
                if (reqId !== shareViewSeq) return;
                $('shareViewLoading').hidden = true;
                $('shareViewImageWrap').hidden = false;
                $('shareViewImgControls').hidden = false;
                if (img.naturalWidth > 0 && img.naturalHeight > 0) {
                    $('shareViewMeta').textContent =
                        verifiedMime + ' · ' + img.naturalWidth + ' × ' + img.naturalHeight + ' px · ' +
                        formatBytes(fileItem.size) + chunksLabel;
                }
            };
            img.onerror = () => {
                if (reqId !== shareViewSeq) return;
                showShareViewError('Trình duyệt không thể hiển thị ảnh này — hãy bấm Tải tệp về máy.');
            };
            img.src = url;
            return;
        }

        // PDF
        $('shareViewMeta').textContent = verifiedMime + ' · ' + formatBytes(fileItem.size) + chunksLabel;
        $('shareViewLoading').hidden = true;
        const frame = $('shareViewPdfFrame');
        frame.hidden = false;
        frame.src = url;
    }

    function updateSharedFolderHeaderMeta(versionNum) {
        const badgeEl = $('shareViewIconBadge');
        badgeEl.className = 'drive-icon is-folder';
        badgeEl.textContent = '';
        badgeEl.appendChild(createSvgIcon('folder', 17));

        const foldersCount = shareFolderNodes.filter((n) => n.type === 'folder').length;
        const files = shareFolderNodes.filter((n) => n.type === 'file');
        const totalSize = files.reduce((acc, f) => acc + f.size, 0);
        const verPart = versionNum ? (' · Đồng bộ v' + versionNum) : '';

        $('shareViewTitle').textContent = shareFolderRootName;
        $('shareViewMeta').textContent = foldersCount + ' thư mục · ' + files.length + ' tệp · ' + formatBytes(totalSize) + verPart;
    }

    async function downloadSharedFolderFileDirect(fileNode) {
        if (!fileNode || !shareViewAuthKeyB64) return;
        let handle;
        try {
            handle = await openDiskSaveHandle(fileNode.name);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            const metaEl = $('shareViewMeta');
            if (metaEl) metaEl.textContent = err.message || 'Trình duyệt không hỗ trợ lưu trực tiếp ra đĩa.';
            return;
        }

        const reqId = shareViewSeq;
        const metaEl = $('shareViewMeta');
        const prevMeta = metaEl ? metaEl.textContent : '';
        let writable = null;
        try {
            writable = await handle.createWritable();
            await downloadChunkedFileToWritable(
                fileNode,
                shareViewAuthKeyB64,
                writable,
                (done, total, bytesDone, bytesTotal) => {
                    if (reqId !== shareViewSeq || !metaEl) return;
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    metaEl.textContent = 'Đang giải mã & lưu "' + fileNode.name + '" (' + done + '/' + total + ' · ' + pct + '%)…';
                },
                (index) => buildShareChunkUrl(fileNode, index)
            );
            await writable.close();
            writable = null;
            if (reqId === shareViewSeq && metaEl) {
                metaEl.textContent = 'Đã giải mã và lưu "' + fileNode.name + '" ra đĩa.';
                setTimeout(() => {
                    if (shareViewSeq === reqId && !shareFolderActiveFile && metaEl) metaEl.textContent = prevMeta;
                }, 2500);
            }
        } catch (err) {
            if (writable) {
                await writable.abort().catch(() => {});
            }
            if (reqId === shareViewSeq && metaEl) {
                metaEl.textContent = 'Lỗi tải tệp "' + fileNode.name + '": ' + (err.message || 'Thất bại');
            }
        }
    }

    async function downloadSharedFolderAsZip(targetFolderId, targetFolderName) {
        if (shareViewKind !== 'folder' || !shareViewAuthKeyB64) return;
        const baseName = (targetFolderName || shareFolderRootName || 'Thu-muc-chia-se').trim() || 'Thu-muc-chia-se';
        const zipName = baseName + '.zip';

        const btn = $('shareViewDownloadFolderBtn');
        if (btn && btn.disabled) return;

        let handle;
        try {
            handle = await openDiskSaveHandle(zipName);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            const metaEl = $('shareViewMeta');
            if (metaEl) metaEl.textContent = err.message || 'Trình duyệt không hỗ trợ lưu trực tiếp ra đĩa.';
            return;
        }

        const reqId = shareViewSeq;
        const metaEl = $('shareViewMeta');
        const prevMeta = metaEl ? metaEl.textContent : '';
        if (btn) btn.disabled = true;

        let writable = null;
        try {
            writable = await handle.createWritable();
            const res = await streamFolderToZipWritable(
                shareFolderNodes,
                targetFolderId,
                baseName,
                shareViewAuthKeyB64,
                writable,
                (filesDone, totalFiles, bytesDone, bytesTotal, currentName) => {
                    if (reqId !== shareViewSeq || !metaEl) return;
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    metaEl.textContent =
                        'Đang đóng gói "' + zipName + '" — ' + filesDone + '/' + totalFiles +
                        ' tệp (' + currentName + ' · ' + pct + '%)…';
                },
                (fileNode, index) => buildShareChunkUrl(fileNode, index)
            );
            await writable.close();
            writable = null;
            if (reqId === shareViewSeq && metaEl) {
                metaEl.textContent =
                    'Đã giải mã và lưu "' + zipName + '" (' +
                    res.fileCount + ' tệp · ' + formatBytes(res.zipBytes) + ').';
                setTimeout(() => {
                    if (shareViewSeq === reqId && !shareFolderActiveFile && metaEl) metaEl.textContent = prevMeta;
                }, 2500);
            }
        } catch (err) {
            if (writable) {
                await writable.abort().catch(() => {});
            }
            if (reqId === shareViewSeq && metaEl) {
                metaEl.textContent = 'Lỗi tải thư mục "' + zipName + '": ' + (err.message || 'Thất bại');
            }
        } finally {
            if (btn && shareViewSeq === reqId) btn.disabled = false;
        }
    }

    async function openSharedFolderFileViewer(fileNode) {
        if (shareViewKind !== 'folder' || !fileNode || !shareViewAuthKeyB64) return;
        const reqId = ++shareViewSeq;
        revokeShareViewResources();
        hideShareSingleViewers();
        shareFolderActiveFile = fileNode;

        $('shareViewFolderWrap').hidden = true;
        $('shareViewBody').classList.remove('is-folder-browser');
        $('shareViewBackToFolderBtn').hidden = false;
        $('shareViewRefreshBtn').hidden = true;
        if ($('shareViewDownloadFolderBtn')) $('shareViewDownloadFolderBtn').hidden = true;

        try {
            await renderSharedSingleFileViewer(fileNode, reqId);
        } catch (err) {
            if (reqId !== shareViewSeq) return;
            showShareViewError(err.message || 'Không thể tải hoặc giải mã tệp trong thư mục chia sẻ.');
        }
    }

    function returnToSharedFolderBrowser() {
        if (shareViewKind !== 'folder') return;
        shareViewSeq++;
        revokeShareViewResources();
        hideShareSingleViewers();
        shareFolderActiveFile = null;
        shareViewMeta = null;

        $('shareViewBackToFolderBtn').hidden = true;
        $('shareViewDownloadBtn').hidden = true;
        $('shareViewDownloadBtn').disabled = true;
        $('shareViewRefreshBtn').hidden = false;
        if ($('shareViewDownloadFolderBtn')) {
            $('shareViewDownloadFolderBtn').hidden = false;
            $('shareViewDownloadFolderBtn').disabled = false;
        }
        $('shareViewBody').classList.add('is-folder-browser');
        $('shareViewFolderWrap').hidden = false;

        updateSharedFolderHeaderMeta();
        renderSharedFolderView();
    }

    function renderSharedFolderView() {
        if (shareViewKind !== 'folder') return;
        if (shareFolderCurrentId !== ROOT_ID &&
            !shareFolderNodes.some((n) => n.id === shareFolderCurrentId && n.type === 'folder')) {
            shareFolderCurrentId = ROOT_ID;
        }

        const navigateSharedFolder = (id) => {
            shareFolderCurrentId = id;
            shareFolderSearchQuery = '';
            if ($('shareFolderSearch')) $('shareFolderSearch').value = '';
            renderSharedFolderView();
        };

        renderBreadcrumbDOM(
            $('shareFolderBreadcrumb'),
            shareFolderNodes,
            shareFolderCurrentId,
            navigateSharedFolder,
            shareFolderRootName
        );

        const listEl = $('shareFolderList');
        listEl.textContent = '';

        const q = shareFolderSearchQuery.trim().toLowerCase();
        const visibleItems = q
            ? sortDriveItems(shareFolderNodes.filter((n) => n.name.toLowerCase().includes(q)))
            : sortDriveItems(shareFolderNodes.filter((n) => (n.parentId || ROOT_ID) === shareFolderCurrentId));

        if (visibleItems.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'drive-empty';
            empty.textContent = q
                ? 'Không tìm thấy mục nào khớp từ khoá "' + shareFolderSearchQuery.trim() + '".'
                : 'Thư mục này chưa có tệp nào.';
            listEl.appendChild(empty);
            return;
        }

        for (const item of visibleItems) {
            const row = document.createElement('div');
            row.className = 'drive-row share-folder-row';
            row.dataset.nodeId = item.id;

            const main = document.createElement('div');
            main.className = 'drive-main';

            const visual = fileVisualKind(item);
            const previewKind = item.type === 'file' ? getPreviewKind(item) : null;
            const icon = document.createElement('span');
            icon.className = 'drive-icon ' + visual.badge;
            icon.appendChild(createSvgIcon(visual.icon, 17));

            const titleGroup = document.createElement('div');
            titleGroup.className = 'drive-title-group';

            const nameBtn = document.createElement('button');
            nameBtn.type = 'button';
            nameBtn.className = 'drive-name-btn' + (item.type === 'folder' ? ' is-folder' : '');
            nameBtn.textContent = item.name;

            if (item.type === 'folder') {
                nameBtn.addEventListener('click', () => navigateSharedFolder(item.id));
            } else if (isEditableTextFile(item) || previewKind) {
                nameBtn.addEventListener('click', () => openSharedFolderFileViewer(item));
            } else {
                nameBtn.addEventListener('click', () => downloadSharedFolderFileDirect(item));
            }

            const sub = document.createElement('span');
            sub.className = 'drive-sub';
            const locPath = q ? getFolderPathString(shareFolderNodes, item.parentId || ROOT_ID, shareFolderRootName) : '';

            const metaCol = document.createElement('div');
            metaCol.className = 'drive-meta-col';

            if (item.type === 'folder') {
                const subIds = ZKCrypto.collectSubtreeIds(shareFolderNodes, item.id);
                sub.textContent = locPath || 'Thư mục';
                metaCol.textContent = (subIds.size - 1) + ' mục bên trong';
            } else {
                const chunksLabel = item.totalChunks > 1 ? ' · ' + item.totalChunks + ' khối' : '';
                sub.textContent = locPath ? (locPath + ' · ' + item.mime) : item.mime;
                metaCol.textContent = formatBytes(item.size) + chunksLabel;
            }

            titleGroup.appendChild(nameBtn);
            titleGroup.appendChild(sub);
            main.appendChild(icon);
            main.appendChild(titleGroup);

            const actions = document.createElement('div');
            actions.className = 'drive-actions';

            if (item.type === 'folder') {
                const openBtn = document.createElement('button');
                openBtn.type = 'button';
                openBtn.className = 'ghost btn-xs';
                openBtn.textContent = 'Mở';
                openBtn.addEventListener('click', () => navigateSharedFolder(item.id));
                actions.appendChild(openBtn);

                const dlDirBtn = document.createElement('button');
                dlDirBtn.type = 'button';
                dlDirBtn.className = 'primary btn-xs share-folder-dl-dir-btn';
                dlDirBtn.textContent = 'Tải';
                dlDirBtn.title = 'Tải thư mục con này thành tệp .zip';
                dlDirBtn.addEventListener('click', () => downloadSharedFolderAsZip(item.id, item.name));
                actions.appendChild(dlDirBtn);
            } else {
                if (isEditableTextFile(item) || previewKind) {
                    const viewBtn = document.createElement('button');
                    viewBtn.type = 'button';
                    viewBtn.className = 'ghost btn-xs share-folder-view-btn';
                    viewBtn.textContent = 'Xem';
                    viewBtn.addEventListener('click', () => openSharedFolderFileViewer(item));
                    actions.appendChild(viewBtn);
                }
                const dlBtn = document.createElement('button');
                dlBtn.type = 'button';
                dlBtn.className = 'primary btn-xs share-folder-download-btn';
                dlBtn.textContent = 'Tải';
                dlBtn.addEventListener('click', () => downloadSharedFolderFileDirect(item));
                actions.appendChild(dlBtn);
            }

            row.appendChild(main);
            row.appendChild(metaCol);
            row.appendChild(actions);
            listEl.appendChild(row);
        }
    }

    async function openSharedLinkFromHash(shareKeyB64, options) {
        const opts = options || {};
        const preserveFolderId = opts.preserveFolderId || ROOT_ID;
        const reqId = ++shareViewSeq;
        clearActiveVaultUI();
        revokeShareViewResources();

        shareViewKeyB64 = shareKeyB64;
        shareFolderActiveFile = null;

        $('accessPanel').hidden = true;
        $('driveWorkspace').hidden = true;
        $('shareStage').hidden = false;

        $('shareViewTitle').textContent = 'Đang mở liên kết chia sẻ…';
        $('shareViewMeta').textContent = '';
        $('shareViewExpiryNote').textContent = '';
        $('shareViewModeBadge').textContent = 'Chỉ đọc';
        $('shareViewBackToFolderBtn').hidden = true;
        $('shareViewRefreshBtn').hidden = true;
        if ($('shareViewDownloadFolderBtn')) $('shareViewDownloadFolderBtn').hidden = true;
        $('shareViewDownloadBtn').hidden = false;
        $('shareViewDownloadBtn').disabled = true;
        hideShareSingleViewers();
        $('shareViewFolderWrap').hidden = true;
        $('shareViewBody').classList.remove('is-folder-browser');
        $('shareViewProgress').hidden = true;
        $('shareViewLoadingText').textContent = 'Đang tải & giải mã thông tin chia sẻ…';
        $('shareViewLoading').hidden = false;

        try {
            const derived = await ZKCrypto.deriveShareKeys(shareKeyB64);
            const res = await fetch('/api/share', {
                headers: { 'Authorization': 'Bearer ' + derived.authKeyB64 }
            });
            if (reqId !== shareViewSeq) return;

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || 'Liên kết chia sẻ không tồn tại, đã hết hạn hoặc bị thu hồi.');
            }

            const modeHeader = (res.headers.get('X-ZKV-Share-Mode') || 'ro').toLowerCase();
            const verHeader = Number(res.headers.get('X-ZKV-Share-Version') || '1');
            const expHeader = Number(res.headers.get('X-ZKV-Share-Expires') || '0');
            const container = new Uint8Array(await res.arrayBuffer());
            if (reqId !== shareViewSeq) return;

            const meta = await ZKCrypto.decryptShareManifest(container, shareKeyB64);
            if (reqId !== shareViewSeq) return;

            shareViewAuthKeyB64 = derived.authKeyB64;
            shareViewKind = meta.kind || 'file';

            const expInfo = formatExpiryDisplay(expHeader);
            $('shareViewExpiryNote').textContent = expInfo.text;
            $('shareViewExpiryNote').title = expInfo.title;

            if (shareViewKind === 'folder') {
                shareFolderRootName = meta.name;
                shareFolderNodes = meta.nodes || [];
                shareFolderCurrentId = shareFolderNodes.some((n) => n.id === preserveFolderId && n.type === 'folder')
                    ? preserveFolderId
                    : ROOT_ID;
                shareFolderSearchQuery = '';
                if ($('shareFolderSearch')) $('shareFolderSearch').value = '';

                $('shareViewModeBadge').textContent = 'Chỉ đọc · Thư mục';
                $('shareViewDownloadBtn').hidden = true;
                $('shareViewDownloadBtn').disabled = true;
                $('shareViewRefreshBtn').hidden = false;
                if ($('shareViewDownloadFolderBtn')) {
                    $('shareViewDownloadFolderBtn').hidden = false;
                    $('shareViewDownloadFolderBtn').disabled = false;
                }
                $('shareViewLoading').hidden = true;
                $('shareViewBody').classList.add('is-folder-browser');
                $('shareViewFolderWrap').hidden = false;

                updateSharedFolderHeaderMeta(verHeader);
                renderSharedFolderView();
                return;
            }

            $('shareViewModeBadge').textContent = modeHeader === 'rw' ? 'Cho phép sửa' : 'Chỉ đọc';
            await renderSharedSingleFileViewer(meta, reqId);
        } catch (err) {
            if (reqId !== shareViewSeq) return;
            $('shareViewTitle').textContent = 'Không thể mở liên kết chia sẻ';
            showShareViewError(err.message || 'Liên kết chia sẻ không hợp lệ hoặc đã hết hạn.');
        }
    }

    $('shareViewDownloadBtn').addEventListener('click', downloadActiveShareFile);
    $('shareViewBinaryDownloadBtn').addEventListener('click', downloadActiveShareFile);
    $('shareViewBackToFolderBtn').addEventListener('click', returnToSharedFolderBrowser);
    $('shareViewRefreshBtn').addEventListener('click', () => {
        if (shareViewKeyB64 && shareViewKind === 'folder') {
            openSharedLinkFromHash(shareViewKeyB64, { preserveFolderId: shareFolderCurrentId });
        }
    });
    if ($('shareViewDownloadFolderBtn')) {
        $('shareViewDownloadFolderBtn').addEventListener('click', () => {
            if (shareViewKind !== 'folder' || !shareViewAuthKeyB64) return;
            const curNode = shareFolderCurrentId === ROOT_ID
                ? null
                : shareFolderNodes.find((n) => n.id === shareFolderCurrentId && n.type === 'folder');
            const name = curNode ? curNode.name : shareFolderRootName;
            downloadSharedFolderAsZip(shareFolderCurrentId, name);
        });
    }
    if ($('shareFolderSearch')) {
        $('shareFolderSearch').addEventListener('input', () => {
            shareFolderSearchQuery = $('shareFolderSearch').value;
            renderSharedFolderView();
        });
    }
    $('shareViewCopyTextBtn').addEventListener('click', async () => {
        if (!shareViewTextContent) return;
        await copyPlainText(shareViewTextContent);
        $('shareViewCopyTextBtn').textContent = 'Đã copy';
        setTimeout(() => { $('shareViewCopyTextBtn').textContent = 'Copy nội dung'; }, 1600);
    });
    $('shareImgZoomOutBtn').addEventListener('click', () => {
        if (shareViewImgZoomIndex > 0) {
            shareViewImgZoomIndex--;
            applyShareImgTransform();
        }
    });
    $('shareImgZoomInBtn').addEventListener('click', () => {
        if (shareViewImgZoomIndex < PREVIEW_ZOOM_MODES.length - 1) {
            shareViewImgZoomIndex++;
            applyShareImgTransform();
        }
    });
    $('shareImgZoomResetBtn').addEventListener('click', () => {
        shareViewImgZoomIndex = PREVIEW_DEFAULT_ZOOM_INDEX;
        shareViewImgRotation = 0;
        applyShareImgTransform();
    });
    $('shareImgRotateBtn').addEventListener('click', () => {
        shareViewImgRotation = (shareViewImgRotation + 90) % 360;
        applyShareImgTransform();
    });
    $('shareGoHomeBtn').addEventListener('click', () => {
        closeSharedView();
        history.replaceState(null, '', '/');
        $('accessPanel').hidden = false;
    });

    window.addEventListener('hashchange', () => {
        const shareKey = parseShareKeyFromHash();
        if (shareKey) {
            openSharedLinkFromHash(shareKey);
        } else if ($('shareStage') && !$('shareStage').hidden) {
            closeSharedView();
            $('accessPanel').hidden = false;
        }
    });

    window.addEventListener('pagehide', revokeShareViewResources);

    /* ------------------------------------------------------------------ */
    /* Khởi động                                                           */
    /* ------------------------------------------------------------------ */

    if (!window.ZKCrypto || !window.ZKKeycode) {
        setMsg('err', 'Không tải được thư viện mã hoá. Hãy mở qua http://localhost.');
    } else {
        const initialShareKey = parseShareKeyFromHash();
        if (initialShareKey) {
            openSharedLinkFromHash(initialShareKey);
        }

        fetch('/api/health')
            .then((r) => (r.ok ? r.json() : null))
            .then((info) => {
                if (!info) return;
                if (Number.isFinite(info.maxFileBytes) && info.maxFileBytes > 0) {
                    maxFileBytes = info.maxFileBytes;
                }
                if (Number.isFinite(info.maxVaultBytes) && info.maxVaultBytes > 0) {
                    maxVaultBytes = info.maxVaultBytes;
                }
                if (Number.isFinite(info.minTtlSeconds) && info.minTtlSeconds > 0) {
                    minTtlSeconds = info.minTtlSeconds;
                }
                if (Number.isFinite(info.maxTtlSeconds) && info.maxTtlSeconds > 0) {
                    maxTtlSeconds = info.maxTtlSeconds;
                }
            })
            .catch(() => {});
    }
})();
