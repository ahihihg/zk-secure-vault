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
    const SESSION_KEY_STORAGE = 'zkv_active_key';
    const SESSION_FOLDER_STORAGE = 'zkv_active_folder';
    const LOCAL_KEYRING_STORAGE = 'zkv_local_keyring_v1';

    let unlockedKeyringEntries = null; // null = đang khoá, Array = đã mở khoá trên RAM
    let unlockedKeyringAuth = null;    // { mode: 'pin', pin } | { mode: 'webauthn-prf', prfOutput, credIdB64u, prfSaltB64u }
    let saveKeyringSelectedMode = 'pin';
    let platformWebAuthnSupported = false;
    let renamingKeyringId = '';
    let keyringBusy = false;

    function saveSessionKey(keyStr) {
        try {
            if (window.sessionStorage && keyStr) {
                window.sessionStorage.setItem(SESSION_KEY_STORAGE, keyStr);
            }
        } catch { /* bỏ qua nếu trình duyệt chặn sessionStorage */ }
    }

    function loadSessionKey() {
        try {
            return (window.sessionStorage && window.sessionStorage.getItem(SESSION_KEY_STORAGE)) || '';
        } catch {
            return '';
        }
    }

    function saveSessionFolder(folderId) {
        try {
            if (window.sessionStorage) {
                window.sessionStorage.setItem(SESSION_FOLDER_STORAGE, folderId || ROOT_ID);
            }
        } catch { /* bỏ qua */ }
    }

    function loadSessionFolder() {
        try {
            return (window.sessionStorage && window.sessionStorage.getItem(SESSION_FOLDER_STORAGE)) || ROOT_ID;
        } catch {
            return ROOT_ID;
        }
    }

    function clearSessionStorage() {
        try {
            if (window.sessionStorage) {
                window.sessionStorage.removeItem(SESSION_KEY_STORAGE);
                window.sessionStorage.removeItem(SESSION_FOLDER_STORAGE);
            }
        } catch { /* bỏ qua */ }
    }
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
    const UPLOAD_CONCURRENCY = 6;
    const DOWNLOAD_CONCURRENCY = 4;
    const MAX_CHUNK_RETRIES = 4;
    const FRAMED_MANIFEST_CONTENT_TYPE = 'application/vnd.zkv.framed+octet-stream';

    function packFramedManifest(blobIds, containerBytes) {
        const list = Array.isArray(blobIds) ? blobIds : [];
        const metaBytes = new TextEncoder().encode(JSON.stringify({ blobIds: list }));
        const container = containerBytes instanceof Uint8Array
            ? containerBytes
            : new Uint8Array(containerBytes);
        const framed = new Uint8Array(4 + metaBytes.byteLength + container.byteLength);
        new DataView(framed.buffer).setUint32(0, metaBytes.byteLength, false);
        framed.set(metaBytes, 4);
        framed.set(container, 4 + metaBytes.byteLength);
        return framed;
    }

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

    function setMsg(kind, text, options) {
        const el = $('statusMsg');
        if (!el) return;
        if (!kind) {
            el.hidden = true;
            el.textContent = '';
            return;
        }
        const opts = options || {};
        el.hidden = false;
        el.className = 'msg ' + kind;
        el.textContent = '';
        if (opts.spinner) {
            const sp = document.createElement('span');
            sp.className = 'spinner';
            sp.setAttribute('aria-hidden', 'true');
            el.appendChild(sp);
        }
        el.appendChild(document.createTextNode(String(text == null ? '' : text)));
    }

    const confirmButtonState = new WeakMap();

    function setConfirmBtnLabel(btn, label) {
        if (!btn) return;
        const svg = btn.querySelector('svg');
        if (!svg) {
            btn.textContent = label;
            return;
        }
        while (btn.lastChild && btn.lastChild !== svg) {
            btn.removeChild(btn.lastChild);
        }
        btn.appendChild(document.createTextNode(' ' + label));
    }

    function resetConfirmButton(btn) {
        if (!btn) return;
        const state = confirmButtonState.get(btn);
        if (state && state.timer) clearTimeout(state.timer);
        if (state && state.defaultLabel) {
            setConfirmBtnLabel(btn, state.defaultLabel);
        }
        confirmButtonState.delete(btn);
        delete btn.dataset.confirmArmed;
        btn.classList.remove('is-confirm-armed');
    }

    function requireTwoStepConfirm(btn, armLabel, defaultLabel) {
        if (!btn) return true;
        if (btn.dataset.confirmArmed === '1') {
            resetConfirmButton(btn);
            return true;
        }
        setConfirmBtnLabel(btn, armLabel);
        btn.dataset.confirmArmed = '1';
        btn.classList.add('is-confirm-armed');
        const timer = setTimeout(() => resetConfirmButton(btn), 5000);
        confirmButtonState.set(btn, { timer, defaultLabel });
        return false;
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

    const MAX_FALLBACK_DOWNLOAD_BYTES = 250 * 1024 * 1024; // Giới hạn tải qua Blob cho trình duyệt không có showSaveFilePicker

    function triggerBlobDownload(blob, filename) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename || 'file.bin';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60_000);
    }

    async function openDiskSaveHandle(filename) {
        if (typeof window.showSaveFilePicker === 'function') {
            return window.showSaveFilePicker({
                suggestedName: filename || 'file.bin'
            });
        }
        if (typeof Blob === 'undefined' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
            throw new Error(
                'Trình duyệt hiện tại không hỗ trợ tải tệp trực tiếp. ' +
                'Vui lòng dùng Chrome, Edge hoặc Firefox bản mới trên HTTPS/localhost.'
            );
        }
        return {
            async createWritable() {
                let parts = [];
                let totalBytes = 0;
                let closed = false;
                return {
                    async write(data) {
                        if (closed) throw new Error('Luồng ghi tệp đã đóng.');
                        const chunk = data instanceof Blob
                            ? data
                            : (data instanceof Uint8Array ? data.slice() : new Uint8Array(data));
                        const len = chunk.size != null ? chunk.size : chunk.byteLength;
                        if (totalBytes + len > MAX_FALLBACK_DOWNLOAD_BYTES) {
                            parts = [];
                            throw new Error(
                                'Tệp hoặc gói .zip vượt quá giới hạn tải qua RAM (250 MB) trên trình duyệt này. ' +
                                'Hãy dùng Chrome hoặc Edge trên máy tính để ghi trực tiếp ra đĩa tới 2 GB.'
                            );
                        }
                        totalBytes += len;
                        parts.push(chunk);
                    },
                    async close() {
                        if (closed) return;
                        closed = true;
                        const blob = new Blob(parts, { type: 'application/octet-stream' });
                        parts = [];
                        triggerBlobDownload(blob, filename || 'file.bin');
                    },
                    async abort() {
                        closed = true;
                        parts = [];
                    }
                };
            }
        };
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
                if ((res.status >= 400 && res.status < 500 && res.status !== 429) || res.status === 507) {
                    err.noRetry = true;
                    throw err;
                }
                if (res.status === 429) {
                    const retryAfterRaw = res.headers && typeof res.headers.get === 'function'
                        ? res.headers.get('Retry-After')
                        : '';
                    const retryAfterSec = Number(retryAfterRaw);
                    err.retryDelayMs = Number.isFinite(retryAfterSec) && retryAfterSec > 0
                        ? Math.min(5000, Math.round(retryAfterSec * 1000))
                        : 500 * attempt;
                }
                lastErr = err;
            } catch (err) {
                if (err.noRetry) throw err;
                lastErr = err;
            }
            if (attempt < MAX_CHUNK_RETRIES) {
                const waitMs = (lastErr && lastErr.retryDelayMs) ? lastErr.retryDelayMs : (250 * attempt);
                await sleep(waitMs);
            }
        }
        throw lastErr || new Error('Không thể tải khối dữ liệu lên server.');
    }

    function formatTransferSpeed(bytes, elapsedMs) {
        if (!Number.isFinite(bytes) || !Number.isFinite(elapsedMs) || bytes <= 0 || elapsedMs < 150) {
            return '';
        }
        const bytesPerSec = bytes / (elapsedMs / 1000);
        if (bytesPerSec >= 1024 * 1024) {
            return (bytesPerSec / (1024 * 1024)).toFixed(1) + ' MB/s';
        }
        if (bytesPerSec >= 1024) {
            return Math.round(bytesPerSec / 1024) + ' KB/s';
        }
        return Math.round(bytesPerSec) + ' B/s';
    }

    async function uploadFilesBatchInChunks(fileEntries, authKeyB64, onProgress, chunkUrlBuilder) {
        const list = Array.isArray(fileEntries) ? fileEntries : [];
        if (list.length === 0) return [];

        const chunkSize = ZKCrypto.DEFAULT_CHUNK_BYTES;
        const jobs = list.map((entry) => {
            const source = entry && entry.file !== undefined ? entry.file : entry;
            const isRawBytes = source instanceof Uint8Array;
            const totalSize = isRawBytes ? source.byteLength : source.size;
            const totalChunks = ZKCrypto.countChunksForSize(totalSize, chunkSize);
            return {
                source,
                isRawBytes,
                safeName: (entry && entry.safeName) || (source && source.name) || 'tệp',
                totalSize,
                totalChunks,
                cipherPromise: null,
                cipher: null,
                completedChunks: 0
            };
        });

        let totalChunksAll = 0;
        for (const j of jobs) totalChunksAll += j.totalChunks;

        let nextFileIdx = 0;
        let nextChunkIdx = 0;
        let uploadedBytes = 0;
        let completedFiles = 0;
        let abortError = null;
        const totalFiles = jobs.length;

        function claimNextTask() {
            while (nextFileIdx < jobs.length) {
                const jobIdx = nextFileIdx;
                const job = jobs[jobIdx];
                if (nextChunkIdx < job.totalChunks) {
                    const chunkIdx = nextChunkIdx++;
                    if (nextChunkIdx >= job.totalChunks) {
                        nextFileIdx++;
                        nextChunkIdx = 0;
                    }
                    return { job, chunkIdx };
                }
                nextFileIdx++;
                nextChunkIdx = 0;
            }
            return null;
        }

        async function worker() {
            while (!abortError) {
                const task = claimNextTask();
                if (!task) return;
                const { job, chunkIdx } = task;

                try {
                    if (!job.cipherPromise) {
                        job.cipherPromise = ZKCrypto.createFileCipher({ chunkSize }).then((c) => {
                            job.cipher = c;
                            return c;
                        });
                    }
                    const cipher = await job.cipherPromise;
                    if (abortError) return;

                    const start = chunkIdx * chunkSize;
                    const end = Math.min(start + chunkSize, job.totalSize);
                    const plainSlice = job.isRawBytes
                        ? job.source.subarray(start, end)
                        : new Uint8Array(await job.source.slice(start, end).arrayBuffer());
                    const isLast = chunkIdx === job.totalChunks - 1;

                    const encryptedPart = await ZKCrypto.encryptChunk(plainSlice, cipher, chunkIdx, isLast);
                    const url = chunkUrlBuilder
                        ? chunkUrlBuilder(cipher.blobId, chunkIdx)
                        : '/api/secret/chunk?blobId=' + encodeURIComponent(cipher.blobId) + '&index=' + chunkIdx;

                    await putSingleChunkWithRetry(url, authKeyB64, encryptedPart);

                    uploadedBytes += plainSlice.byteLength;
                    job.completedChunks++;
                    if (job.completedChunks === job.totalChunks) {
                        completedFiles++;
                    }
                    if (onProgress) {
                        onProgress({
                            uploadedBytes,
                            completedFiles,
                            totalFiles,
                            lastFileName: job.safeName
                        });
                    }
                } catch (err) {
                    abortError = abortError || err;
                    return;
                }
            }
        }

        const workerCount = Math.min(UPLOAD_CONCURRENCY, totalChunksAll);
        await Promise.all(Array.from({ length: workerCount }, () => worker()));

        if (abortError) throw abortError;

        return jobs.map((job) => ({
            blobId: job.cipher.blobId,
            fileKey: job.cipher.fileKey,
            noncePrefix: job.cipher.noncePrefix,
            chunkSize,
            totalChunks: job.totalChunks
        }));
    }

    async function uploadBlobBytesInChunks(sourceFileOrBytes, authKeyB64, onChunkDone, chunkUrlBuilder) {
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
                const url = chunkUrlBuilder
                    ? chunkUrlBuilder(cipher.blobId, index)
                    : '/api/secret/chunk?blobId=' + encodeURIComponent(cipher.blobId) + '&index=' + index;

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
    let driveFileShares = [];   // [{ shareId, blobId, nodeId, shareKey, createdAt }] — phục vụ Share Dashboard & Copy link
    let driveFolderDrops = [];  // [{ dropId, folderId, dropToken, pubKey, privKey, title, description, createdAt }]
    let driveTrash = [];        // [{ id, deletedAt, purgeAt, originalParentId, originalPath, rootNodeId, nodes }]
    let driveViewTab = 'drive'; // 'drive' | 'trash'
    const selectedNodeIds = new Set();
    let shareDashFilter = 'all'; // 'all' | 'file' | 'folder'
    let pendingDropItems = [];
    let dropInboxExpanded = false;
    let lastCreatedDropId = '';
    let driveFolderId = ROOT_ID;
    let driveSearchQuery = '';
    let visiblePreviewableItems = []; // danh sách ảnh/PDF trong view hiện tại để chuyển tiếp ←/→
    let pendingAction = null;     // { mode: 'mkdir'|'rename'|'move'|'batch-move', targetId?: string, targetIds?: string[] }
    let editingNoteNodeId = null; // null khi tạo tệp .txt mới, hoặc id của node tệp đang sửa

    let previewRequestSeq = 0;
    let activePreviewUrl = null;
    let activePreviewBlob = null;
    let activePreviewItem = null;
    let activePreviewKind = null;
    let previewZoomIndex = 0;
    let previewRotation = 0;

    let shareModalItem = null;
    let shareModalFolderPerm = 'ro';
    let lastCreatedShareId = '';
    let shareFolderDropMeta = null;
    let shareFolderUploading = false;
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

    let dropViewSeq = 0;
    let dropViewTokenB64 = '';
    let dropViewAuthKeyB64 = '';
    let dropViewPubKeyB64 = '';
    let dropViewMaxFileBytes = maxFileBytes;
    let dropViewRemainingItems = 0;
    let dropViewUploading = false;

    let activeVersionNodeId = null;
    const versionDiffCache = new Map();
    let versionModalBusy = false;
    let versionDiffReqSeq = 0;

    let driveViewMode = 'grid'; // 'grid' | 'list'
    let driveTypeFilter = 'all';
    const recentAccessMap = new Map();
    const RECENT_SYNC_DEBOUNCE_MS = 10_000;
    let recentAccessDirty = false;
    let recentSyncTimer = null;
    let recentSyncInFlight = false;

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

    function hasOpenModal() {
        return !(
            (!$('previewModal') || $('previewModal').hidden) &&
            (!$('shareModal') || $('shareModal').hidden) &&
            (!$('versionModal') || $('versionModal').hidden) &&
            (!$('dropModal') || $('dropModal').hidden) &&
            (!$('shareDashboardModal') || $('shareDashboardModal').hidden) &&
            (!$('newVaultKeyModal') || $('newVaultKeyModal').hidden) &&
            (!$('saveKeyringModal') || $('saveKeyringModal').hidden)
        );
    }

    function syncBodyModalClass() {
        document.body.classList.toggle('modal-open', hasOpenModal());
    }

    function openNewVaultKeyModal(keyStr) {
        const modal = $('newVaultKeyModal');
        if (!modal || !keyStr) return;
        if ($('newVaultKeyCode')) $('newVaultKeyCode').textContent = keyStr;
        if ($('newVaultKeyCopyBtn')) $('newVaultKeyCopyBtn').textContent = 'Copy key';
        modal.hidden = false;
        syncBodyModalClass();
        if ($('newVaultKeyCopyBtn')) $('newVaultKeyCopyBtn').focus();
    }

    function closeNewVaultKeyModal() {
        const modal = $('newVaultKeyModal');
        if (!modal) return;
        modal.hidden = true;
        if ($('newVaultKeyCode')) $('newVaultKeyCode').textContent = '';
        syncBodyModalClass();
    }

    function closeShareModal() {
        shareModalItem = null;
        lastCreatedShareId = '';
        if ($('shareModal')) $('shareModal').hidden = true;
        if ($('shareResultBox')) $('shareResultBox').hidden = true;
        if ($('shareModalMsg')) $('shareModalMsg').hidden = true;
        syncBodyModalClass();
    }

    function closeShareDashboardModal() {
        resetConfirmButton($('shareDashRevokeAllBtn'));
        if ($('shareDashboardModal')) $('shareDashboardModal').hidden = true;
        if ($('shareDashMsg')) $('shareDashMsg').hidden = true;
        syncBodyModalClass();
    }

    function closeDropModal() {
        lastCreatedDropId = '';
        if ($('dropModal')) $('dropModal').hidden = true;
        if ($('dropResultBox')) $('dropResultBox').hidden = true;
        if ($('dropModalMsg')) $('dropModalMsg').hidden = true;
        syncBodyModalClass();
    }

    function setVersionModalMsg(kind, text) {
        const el = $('versionModalMsg');
        if (!el) return;
        if (!kind) {
            el.hidden = true;
            el.textContent = '';
            return;
        }
        el.hidden = false;
        el.className = 'msg ' + kind;
        el.textContent = text;
    }

    function setVersionModalProgress(percentOrNull) {
        const el = $('versionModalProgress');
        if (!el) return;
        if (percentOrNull == null) {
            el.hidden = true;
            el.value = 0;
            return;
        }
        el.hidden = false;
        el.value = Math.max(0, Math.min(100, Math.round(percentOrNull)));
    }

    function closeVersionModal() {
        activeVersionNodeId = null;
        versionDiffCache.clear();
        versionDiffReqSeq++;
        if ($('versionModal')) $('versionModal').hidden = true;
        if ($('versionList')) $('versionList').textContent = '';
        if ($('versionDiffTable')) $('versionDiffTable').textContent = '';
        if ($('versionDiffStats')) $('versionDiffStats').textContent = '';
        if ($('versionDiffStatus')) $('versionDiffStatus').hidden = true;
        if ($('versionDiffSection')) $('versionDiffSection').hidden = true;
        setVersionModalMsg(null);
        setVersionModalProgress(null);
        syncBodyModalClass();
    }

    function clearActiveVaultUI() {
        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();
        closeShareModal();
        closeShareDashboardModal();
        closeDropModal();
        closeVersionModal();
        closeFilePreview();
        closeNewVaultKeyModal();
        closeSaveKeyringModal();
        closeMobileDrawer();
        clearSessionStorage();
        resetConfirmButton($('delVaultBtn'));
        resetConfirmButton($('trashEmptyBtn'));
        $('driveWorkspace').hidden = true;
        $('accessPanel').hidden = false;
        $('keyBox').hidden = true;
        $('keyBox').classList.remove('is-expanded');
        if ($('toggleKeyBtn')) $('toggleKeyBtn').textContent = 'Xem';
        $('keyOut').textContent = '';
        if ($('accessFeedbackMount') && $('feedbackBar')) {
            $('accessFeedbackMount').appendChild($('feedbackBar'));
        }
        if ($('dropInboxBanner')) $('dropInboxBanner').hidden = true;
        if ($('dropInboxPanel')) $('dropInboxPanel').hidden = true;
        if ($('driveDropBadge')) $('driveDropBadge').hidden = true;
        if ($('batchActionBar')) $('batchActionBar').hidden = true;
        if ($('trashNoticeBar')) $('trashNoticeBar').hidden = true;
        if ($('driveShareDashCount')) $('driveShareDashCount').hidden = true;
        if ($('driveTrashCount')) $('driveTrashCount').hidden = true;
        if ($('mobileTrashBadge')) $('mobileTrashBadge').hidden = true;
        if ($('trashToolbar')) $('trashToolbar').hidden = true;
        activeKeyString = '';
        activeRootKey = null;
        activeAuthKeyB64 = '';
        activeManifestVersion = 1;
        activeExpiresAt = 0;
        driveNodes = [];
        driveFolderShares = [];
        driveFileShares = [];
        driveFolderDrops = [];
        driveTrash = [];
        driveViewTab = 'drive';
        selectedNodeIds.clear();
        shareDashFilter = 'all';
        pendingDropItems = [];
        dropInboxExpanded = false;
        visiblePreviewableItems = [];
        recentAccessMap.clear();
        cancelRecentAccessSync();
        recentAccessDirty = false;
        driveFolderId = ROOT_ID;
        driveSearchQuery = '';
        driveTypeFilter = 'all';
        lastKey = '';
        renderSavedVaultsPanel();
    }

    function syncFilterChipUI() {
        const bar = $('driveFilterBar');
        if (!bar) return;
        const chips = bar.querySelectorAll('.filter-chip');
        for (const chip of chips) {
            const active = chip.dataset.filter === driveTypeFilter;
            chip.classList.toggle('is-active', active);
            chip.setAttribute('aria-pressed', active ? 'true' : 'false');
        }
    }

    function activateVaultSession(
        rootKey,
        authKeyB64,
        version,
        expiresAt,
        nodes,
        folderShares,
        recentAccess,
        folderDrops,
        fileShares,
        trash
    ) {
        activeRootKey = rootKey;
        activeAuthKeyB64 = authKeyB64;
        activeKeyString = ZKKeycode.encode(rootKey);
        activeManifestVersion = version || 1;
        activeExpiresAt = expiresAt || 0;
        driveNodes = nodes || [];
        driveFolderShares = Array.isArray(folderShares) ? folderShares : [];
        driveFileShares = Array.isArray(fileShares) ? fileShares : [];
        driveFolderDrops = Array.isArray(folderDrops) ? folderDrops : [];
        driveTrash = Array.isArray(trash) ? trash : [];
        driveViewTab = 'drive';
        selectedNodeIds.clear();
        shareDashFilter = 'all';
        pendingDropItems = [];
        dropInboxExpanded = false;
        hydrateRecentAccess(recentAccess);
        driveFolderId = ROOT_ID;
        driveSearchQuery = '';
        driveTypeFilter = 'all';
        $('driveSearch').value = '';
        syncFilterChipUI();

        $('keyOut').textContent = activeKeyString;
        $('keyBox').classList.remove('is-expanded');
        if ($('toggleKeyBtn')) $('toggleKeyBtn').textContent = 'Xem';
        $('keyBox').hidden = false;
        $('accessPanel').hidden = true;
        $('driveWorkspace').hidden = false;
        saveSessionKey(activeKeyString);
        saveSessionFolder(driveFolderId);
        if ($('workspaceFeedbackMount') && $('feedbackBar')) {
            $('workspaceFeedbackMount').appendChild($('feedbackBar'));
        }
        syncSaveToKeyringBtn();
        renderDriveWorkspace();
        renderDropInbox();
    }

    /* ------------------------------------------------------------------ */
    /* Khởi tạo Kho mới (Trống hoặc kèm danh sách tệp ban đầu)             */
    /* ------------------------------------------------------------------ */

    async function createNewVault(initialFileList) {
        if (busy) return;
        const ttlChoice = readTtlPickerSeconds($('createTtlSelect'), $('createTtlValue'), $('createTtlUnit'));
        if (!ttlChoice.ok) {
            return setMsg('err', ttlChoice.message);
        }

        const files = Array.from(initialFileList || []);

        let totalInitBytes = 0;
        for (const f of files) {
            if (f.size > maxFileBytes) {
                return setMsg('err', 'Tệp "' + f.name + '" vượt giới hạn ' + formatBytes(maxFileBytes) + '/tệp.');
            }
            totalInitBytes += f.size;
        }
        if (totalInitBytes > maxVaultBytes) {
            return setMsg('err', 'Tổng dung lượng vượt giới hạn ' + formatBytes(maxVaultBytes) + '/kho.');
        }

        busy = true;
        $('createVaultBtn').disabled = true;
        setProgress(files.length > 0 ? 0 : null);
        setMsg('info', 'Đang khởi tạo kho…', { spinner: true });

        try {
            const rootKey = ZKCrypto.randomKey();
            const derived = await ZKCrypto.deriveKeys(rootKey);
            const initNodes = [];
            const now = Date.now();
            const planned = [];
            const nameCheckNodes = [];
            for (let i = 0; i < files.length; i++) {
                const f = files[i];
                const safeName = deduplicateSiblingName(nameCheckNodes, ROOT_ID, 'file', f.name);
                nameCheckNodes.push({ type: 'file', parentId: ROOT_ID, name: safeName });
                planned.push({ file: f, safeName });
            }

            const startedAt = performance.now();
            const metas = await uploadFilesBatchInChunks(planned, derived.authKeyB64, (prog) => {
                const pct = totalInitBytes > 0 ? Math.round((prog.uploadedBytes / totalInitBytes) * 100) : 100;
                const speed = formatTransferSpeed(prog.uploadedBytes, performance.now() - startedAt);
                setProgress(pct);
                setMsg(
                    'info',
                    'Đang mã hoá & tải tệp (' +
                    prog.completedFiles + '/' + prog.totalFiles + ' tệp · ' + pct + '% · ' +
                    formatBytes(prog.uploadedBytes) + ' / ' + formatBytes(totalInitBytes) +
                    (speed ? ' · ' + speed : '') + ')…',
                    { spinner: true }
                );
            });

            for (let i = 0; i < planned.length; i++) {
                const { file: f, safeName } = planned[i];
                const meta = metas[i];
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

            const initRecent = initNodes.map((n) => ({
                nodeId: n.id,
                lastOpenedAt: now,
                openCount: 1
            }));
            const sealed = await ZKCrypto.encryptDriveManifest({
                nodes: initNodes,
                recentAccess: initRecent
            }, rootKey);
            const res = await fetch('/api/secret', {
                method: 'POST',
                headers: {
                    'Authorization': 'Bearer ' + sealed.authKeyB64,
                    'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                    'X-ZKV-TTL': String(ttlChoice.ttlSeconds)
                },
                body: packFramedManifest(sealed.blobIds, sealed.container)
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Khởi tạo kho thất bại (HTTP ' + res.status + ').'));
            }

            const info = await res.json();
            $('keyIn').value = '';
            lastKey = '';
            activateVaultSession(rootKey, derived.authKeyB64, info.version || 1, info.expiresAt, initNodes, [], initRecent, [], [], []);
            openNewVaultKeyModal(activeKeyString);

            setMsg('ok', 'Đã tạo kho mới.');
        } catch (err) {
            setMsg('err', err.message);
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

    async function openVaultByKey(rawKey, keepCurrentFolder, opts) {
        if (busy) return;
        busy = true;

        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();
        closeVersionModal();
        closeFilePreview();
        setProgress(null);
        setMsg('info', 'Đang mở kho…', { spinner: true });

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

            setMsg('info', 'Đang giải mã cây thư mục trên máy bạn…', { spinner: true });
            const manifest = await ZKCrypto.decryptDriveManifest(container, rootKey);

            const prevFolder = keepCurrentFolder ? driveFolderId : ROOT_ID;
            const prevViewTab = keepCurrentFolder ? driveViewTab : 'drive';
            activateVaultSession(
                rootKey,
                derived.authKeyB64,
                verHeader,
                expHeader,
                manifest.nodes,
                manifest.folderShares,
                manifest.recentAccess,
                manifest.folderDrops,
                manifest.fileShares,
                manifest.trash
            );
            if (keepCurrentFolder) {
                driveFolderId = prevFolder;
                driveViewTab = prevViewTab;
                renderDriveWorkspace();
            } else if (opts && opts.restoreFolder && opts.restoreFolder !== ROOT_ID) {
                if (driveNodes.some((n) => n && n.id === opts.restoreFolder && n.type === 'folder')) {
                    driveFolderId = opts.restoreFolder;
                    renderDriveWorkspace();
                }
            }
            if (typeof ZKCrypto.purgeExpiredTrashEntries === 'function' && driveTrash.length > 0) {
                const trashCheck = ZKCrypto.purgeExpiredTrashEntries(driveTrash, Date.now());
                if (trashCheck.expiredTrash.length > 0) {
                    busy = false;
                    await commitDriveNodes(driveNodes, null, {
                        trash: trashCheck.activeTrash,
                        silent: true,
                        skipFolderShareSync: true
                    }).catch(() => {});
                }
            }
            await refreshPendingDropItems().catch(() => {});
            setMsg(null);
        } catch (err) {
            clearActiveVaultUI();
            setMsg('err', err.message);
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
                    setMsg('err', err.message);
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
        await copyPlainText(key);
        $('copyBtn').textContent = 'Đã copy';
        setTimeout(() => { $('copyBtn').textContent = 'Copy key'; }, 1600);
    });

    if ($('newVaultKeyCopyBtn')) {
        $('newVaultKeyCopyBtn').addEventListener('click', async () => {
            const key = ($('newVaultKeyCode') && $('newVaultKeyCode').textContent) || activeKeyString;
            if (!key) return;
            await copyPlainText(key);
            $('newVaultKeyCopyBtn').textContent = 'Đã copy!';
            setTimeout(() => {
                if ($('newVaultKeyCopyBtn')) $('newVaultKeyCopyBtn').textContent = 'Copy key';
            }, 2000);
        });
    }
    if ($('newVaultKeyCloseBtn')) $('newVaultKeyCloseBtn').addEventListener('click', closeNewVaultKeyModal);
    if ($('newVaultKeySaveLocalBtn')) {
        $('newVaultKeySaveLocalBtn').addEventListener('click', () => {
            closeNewVaultKeyModal();
            openSaveKeyringModal();
        });
    }
    if ($('newVaultKeyXBtn')) $('newVaultKeyXBtn').addEventListener('click', closeNewVaultKeyModal);
    if ($('newVaultKeyBackdrop')) $('newVaultKeyBackdrop').addEventListener('click', closeNewVaultKeyModal);

    /* ------------------------------------------------------------------ */
    /* Sổ kho mã hoá cục bộ trên trình duyệt (Opt-in, WebAuthn PRF / PIN)  */
    /* ------------------------------------------------------------------ */

    function setKeyringMsg(elId, kind, text) {
        const el = $(elId);
        if (!el) return;
        if (!kind || !text) {
            el.hidden = true;
            el.textContent = '';
            return;
        }
        el.hidden = false;
        el.className = 'msg keyring-msg ' + kind;
        el.textContent = text;
    }

    function readLocalKeyringEnvelope() {
        try {
            if (!window.localStorage) return null;
            const raw = window.localStorage.getItem(LOCAL_KEYRING_STORAGE);
            if (!raw) return null;
            const env = JSON.parse(raw);
            if (!env || typeof env !== 'object') return null;
            if (env.v !== ZKCrypto.VERSION_LOCAL_KEYRING) return null;
            if (env.mode !== 'pin' && env.mode !== 'webauthn-prf') return null;
            if (typeof env.saltB64u !== 'string' || typeof env.dataB64u !== 'string') return null;
            return env;
        } catch {
            return null;
        }
    }

    function writeLocalKeyringEnvelope(envelope) {
        if (!window.localStorage) {
            throw new Error('Trình duyệt không hỗ trợ hoặc đang chặn localStorage.');
        }
        window.localStorage.setItem(LOCAL_KEYRING_STORAGE, JSON.stringify(envelope));
    }

    function lockLocalKeyringState() {
        unlockedKeyringEntries = null;
        unlockedKeyringAuth = null;
        renamingKeyringId = '';
        if ($('keyringUnlockPinIn')) $('keyringUnlockPinIn').value = '';
        setKeyringMsg('keyringUnlockMsg', null, '');
        resetConfirmButton($('keyringClearAllBtn'));
        resetConfirmButton($('keyringWipeLockedBtn'));
        syncSaveToKeyringBtn();
        renderSavedVaultsPanel();
    }

    function wipeLocalKeyringStorage() {
        try {
            if (window.localStorage) {
                window.localStorage.removeItem(LOCAL_KEYRING_STORAGE);
            }
        } catch { /* bỏ qua */ }
        lockLocalKeyringState();
    }

    async function persistUnlockedKeyring() {
        if (!Array.isArray(unlockedKeyringEntries) || !unlockedKeyringAuth) return;
        if (unlockedKeyringEntries.length === 0) {
            wipeLocalKeyringStorage();
            return;
        }
        let envelope;
        if (unlockedKeyringAuth.mode === 'webauthn-prf') {
            envelope = await ZKCrypto.encryptLocalKeyringWithPrf(
                unlockedKeyringEntries,
                unlockedKeyringAuth.prfOutput,
                {
                    credIdB64u: unlockedKeyringAuth.credIdB64u,
                    prfSalt: ZKCrypto.base64UrlToBytes(unlockedKeyringAuth.prfSaltB64u)
                }
            );
        } else {
            envelope = await ZKCrypto.encryptLocalKeyringWithPin(
                unlockedKeyringEntries,
                unlockedKeyringAuth.pin
            );
        }
        writeLocalKeyringEnvelope(envelope);
        syncSaveToKeyringBtn();
        renderSavedVaultsPanel();
    }

    function syncSaveToKeyringBtn() {
        const btn = $('saveToKeyringBtn');
        if (!btn) return;
        const alreadySaved = Boolean(
            activeKeyString &&
            Array.isArray(unlockedKeyringEntries) &&
            unlockedKeyringEntries.some((item) => item && item.key === activeKeyString)
        );
        btn.textContent = alreadySaved ? 'Đã lưu' : 'Lưu máy';
        btn.classList.toggle('is-saved', alreadySaved);
        btn.title = alreadySaved
            ? 'Kho này đã có trong sổ kho trên trình duyệt (bấm để đổi tên gợi nhớ)'
            : 'Lưu key vào sổ kho mã hoá trên trình duyệt này';
    }

    function maskVaultKey(keyStr) {
        const s = String(keyStr || '');
        if (s.length <= 14) return 'ZKV1-••••';
        return s.slice(0, 8) + '••••' + s.slice(-6);
    }

    function mapWebAuthnError(err) {
        if (err && err.code === 'PRF_UNSUPPORTED') return err.message;
        if (err && err.name === 'NotAllowedError') {
            return 'Bạn đã huỷ xác thực thiết bị hoặc hết thời gian chờ.';
        }
        if (err && err.name === 'InvalidStateError') {
            return 'Khoá thiết bị này đã tồn tại hoặc không khả dụng.';
        }
        if (err && err.name === 'SecurityError') {
            return getWebAuthnUnavailableReason() ||
                'Tên miền hiện tại không hỗ trợ WebAuthn (không dùng được trên địa chỉ IP trực tiếp). Hãy mở qua localhost / tên miền HTTPS hoặc dùng Mã PIN cục bộ.';
        }
        return (err && err.message) || 'Không thể xác thực bằng khoá thiết bị.';
    }

    function isIpAddressHostname(hostname) {
        const h = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
        if (!h) return false;
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
        return h.includes(':') || h.startsWith('[');
    }

    function isValidWebAuthnHostname(hostname) {
        const h = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
        if (!h || isIpAddressHostname(h)) return false;
        if (h === 'localhost' || h.endsWith('.localhost')) return true;
        return h.includes('.');
    }

    function getWebAuthnUnavailableReason() {
        if (!window.isSecureContext) {
            return 'Cần truy cập qua HTTPS hoặc http://localhost để dùng khoá thiết bị.';
        }
        const host = String(window.location.hostname || '').trim().toLowerCase().replace(/\.$/, '');
        if (isIpAddressHostname(host)) {
            if (host === '127.0.0.1' || host === '::1' || host === '[::1]') {
                const portSuffix = window.location.port ? ':' + window.location.port : '';
                return 'Trình duyệt không hỗ trợ WebAuthn trên địa chỉ IP (' + host + '). Hãy mở qua http://localhost' + portSuffix + ' hoặc tên miền HTTPS, hoặc dùng Mã PIN cục bộ.';
            }
            return 'Trình duyệt không hỗ trợ WebAuthn trên địa chỉ IP trực tiếp. Hãy truy cập qua tên miền HTTPS hoặc dùng Mã PIN cục bộ.';
        }
        return 'Thiết bị hoặc trình duyệt này chưa hỗ trợ WebAuthn PRF — hãy dùng mã PIN cục bộ.';
    }

    async function detectPlatformWebAuthn() {
        try {
            if (!window.isSecureContext) return false;
            if (!isValidWebAuthnHostname(window.location.hostname)) return false;
            if (typeof window.PublicKeyCredential !== 'function') return false;
            if (typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== 'function') return false;
            if (!navigator.credentials || typeof navigator.credentials.create !== 'function' || typeof navigator.credentials.get !== 'function') {
                return false;
            }
            return Boolean(await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
        } catch {
            return false;
        }
    }

    function createPrfUnsupportedError() {
        const e = new Error('Thiết bị hoặc trình duyệt này chưa hỗ trợ WebAuthn PRF — hãy dùng mã PIN cục bộ.');
        e.code = 'PRF_UNSUPPORTED';
        return e;
    }

    async function getWebAuthnPrfOutput(credIdB64u, prfSaltB64u) {
        const challenge = crypto.getRandomValues(new Uint8Array(32));
        const prfSalt = ZKCrypto.base64UrlToBytes(prfSaltB64u);
        const publicKey = {
            challenge,
            timeout: 60000,
            userVerification: 'required',
            extensions: {
                prf: {
                    eval: { first: prfSalt }
                }
            }
        };
        if (credIdB64u) {
            publicKey.allowCredentials = [{
                type: 'public-key',
                id: ZKCrypto.base64UrlToBytes(credIdB64u)
            }];
        }
        const assertion = await navigator.credentials.get({ publicKey });
        if (!assertion) throw createPrfUnsupportedError();
        const ext = typeof assertion.getClientExtensionResults === 'function'
            ? assertion.getClientExtensionResults()
            : null;
        const first = ext && ext.prf && ext.prf.results && ext.prf.results.first;
        if (!first) throw createPrfUnsupportedError();
        const prfBytes = first instanceof Uint8Array
            ? first.slice()
            : new Uint8Array(first instanceof ArrayBuffer ? first : first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength));
        if (prfBytes.length < 16) throw createPrfUnsupportedError();
        return prfBytes;
    }

    async function enrollWebAuthnPrf() {
        const prfSalt = crypto.getRandomValues(new Uint8Array(ZKCrypto.LOCAL_KEYRING_PRF_SALT_BYTES));
        const prfSaltB64u = ZKCrypto.bytesToBase64Url(prfSalt);
        const challenge = crypto.getRandomValues(new Uint8Array(32));
        const userId = crypto.getRandomValues(new Uint8Array(16));
        const cred = await navigator.credentials.create({
            publicKey: {
                challenge,
                rp: { name: 'ZK-Vault' },
                user: {
                    id: userId,
                    name: 'zk-vault-local-keyring',
                    displayName: 'ZK-Vault Sổ kho cục bộ'
                },
                pubKeyCredParams: [
                    { type: 'public-key', alg: -7 },
                    { type: 'public-key', alg: -257 }
                ],
                authenticatorSelection: {
                    authenticatorAttachment: 'platform',
                    userVerification: 'required',
                    residentKey: 'preferred'
                },
                timeout: 60000,
                extensions: {
                    prf: {
                        eval: { first: prfSalt }
                    }
                }
            }
        });
        if (!cred || !cred.rawId) throw createPrfUnsupportedError();
        const credIdB64u = ZKCrypto.bytesToBase64Url(new Uint8Array(cred.rawId));
        const ext = typeof cred.getClientExtensionResults === 'function'
            ? cred.getClientExtensionResults()
            : null;
        const first = ext && ext.prf && ext.prf.results && ext.prf.results.first;
        if (first) {
            const prfBytes = first instanceof Uint8Array
                ? first.slice()
                : new Uint8Array(first instanceof ArrayBuffer ? first : first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength));
            if (prfBytes.length >= 16) {
                return { credIdB64u, prfSaltB64u, prfOutput: prfBytes };
            }
        }
        if (ext && ext.prf && ext.prf.enabled === true) {
            const prfOutput = await getWebAuthnPrfOutput(credIdB64u, prfSaltB64u);
            return { credIdB64u, prfSaltB64u, prfOutput };
        }
        throw createPrfUnsupportedError();
    }

    function applySaveKeyringModeUI(mode) {
        saveKeyringSelectedMode = mode === 'webauthn-prf' ? 'webauthn-prf' : 'pin';
        const prfBtn = $('keyringModePrfBtn');
        const pinBtn = $('keyringModePinBtn');
        const pinFields = $('saveKeyringPinFields');
        if (prfBtn) {
            prfBtn.classList.toggle('is-active', saveKeyringSelectedMode === 'webauthn-prf');
            prfBtn.setAttribute('aria-pressed', saveKeyringSelectedMode === 'webauthn-prf' ? 'true' : 'false');
        }
        if (pinBtn) {
            pinBtn.classList.toggle('is-active', saveKeyringSelectedMode === 'pin');
            pinBtn.setAttribute('aria-pressed', saveKeyringSelectedMode === 'pin' ? 'true' : 'false');
        }
        if (pinFields) pinFields.hidden = saveKeyringSelectedMode !== 'pin';
    }

    async function openSaveKeyringModal() {
        const modal = $('saveKeyringModal');
        if (!modal || !activeKeyString) return;
        setKeyringMsg('saveKeyringMsg', null, '');
        if ($('saveKeyringPinIn')) $('saveKeyringPinIn').value = '';
        if ($('saveKeyringPinConfirmIn')) $('saveKeyringPinConfirmIn').value = '';
        if ($('saveKeyringExistingPinIn')) $('saveKeyringExistingPinIn').value = '';

        const existingEntry = Array.isArray(unlockedKeyringEntries)
            ? unlockedKeyringEntries.find((item) => item && item.key === activeKeyString)
            : null;
        if ($('saveKeyringNameIn')) {
            $('saveKeyringNameIn').value = existingEntry ? existingEntry.name : '';
        }

        const env = readLocalKeyringEnvelope();
        const setupBlock = $('saveKeyringSetupBlock');
        const unlockBlock = $('saveKeyringUnlockBlock');
        if (Array.isArray(unlockedKeyringEntries)) {
            if (setupBlock) setupBlock.hidden = true;
            if (unlockBlock) unlockBlock.hidden = true;
        } else if (env) {
            if (setupBlock) setupBlock.hidden = true;
            if (unlockBlock) unlockBlock.hidden = false;
            if ($('saveKeyringExistingPinRow')) $('saveKeyringExistingPinRow').hidden = env.mode !== 'pin';
            if ($('saveKeyringExistingPrfHint')) $('saveKeyringExistingPrfHint').hidden = env.mode !== 'webauthn-prf';
        } else {
            if (setupBlock) setupBlock.hidden = false;
            if (unlockBlock) unlockBlock.hidden = true;
            platformWebAuthnSupported = await detectPlatformWebAuthn();
            if ($('keyringModePrfBtn')) $('keyringModePrfBtn').disabled = !platformWebAuthnSupported;
            if ($('keyringPrfUnsupportedNote')) {
                $('keyringPrfUnsupportedNote').textContent = platformWebAuthnSupported ? '' : getWebAuthnUnavailableReason();
                $('keyringPrfUnsupportedNote').hidden = platformWebAuthnSupported;
            }
            applySaveKeyringModeUI(platformWebAuthnSupported ? 'webauthn-prf' : 'pin');
        }

        modal.hidden = false;
        syncBodyModalClass();
        if ($('saveKeyringNameIn')) $('saveKeyringNameIn').focus();
    }

    function closeSaveKeyringModal() {
        const modal = $('saveKeyringModal');
        if (!modal) return;
        modal.hidden = true;
        if ($('saveKeyringPinIn')) $('saveKeyringPinIn').value = '';
        if ($('saveKeyringPinConfirmIn')) $('saveKeyringPinConfirmIn').value = '';
        if ($('saveKeyringExistingPinIn')) $('saveKeyringExistingPinIn').value = '';
        setKeyringMsg('saveKeyringMsg', null, '');
        syncBodyModalClass();
    }

    async function handleConfirmSaveKeyring() {
        if (keyringBusy || !activeKeyString) return;
        const nameRaw = ($('saveKeyringNameIn') ? $('saveKeyringNameIn').value : '').trim();
        if (!nameRaw) {
            setKeyringMsg('saveKeyringMsg', 'err', 'Vui lòng nhập tên gợi nhớ cho kho.');
            if ($('saveKeyringNameIn')) $('saveKeyringNameIn').focus();
            return;
        }
        const entryName = nameRaw.slice(0, 80);
        const btn = $('saveKeyringConfirmBtn');
        keyringBusy = true;
        if (btn) btn.disabled = true;
        setKeyringMsg('saveKeyringMsg', 'info', 'Đang mã hoá sổ kho cục bộ…');

        try {
            const env = readLocalKeyringEnvelope();
            const now = Date.now();
            const nextItem = {
                id: ZKCrypto.randomNodeId('k'),
                name: entryName,
                key: activeKeyString,
                savedAt: now
            };

            if (Array.isArray(unlockedKeyringEntries) && unlockedKeyringAuth) {
                const updated = unlockedKeyringEntries.filter((x) => x.key !== activeKeyString);
                updated.push(nextItem);
                unlockedKeyringEntries = ZKCrypto.normalizeKeyringEntries(updated);
                await persistUnlockedKeyring();
            } else if (env) {
                let entries;
                let auth;
                if (env.mode === 'webauthn-prf') {
                    const prfOutput = await getWebAuthnPrfOutput(env.credIdB64u || '', env.prfSaltB64u);
                    entries = await ZKCrypto.decryptLocalKeyringWithPrf(env, prfOutput);
                    auth = {
                        mode: 'webauthn-prf',
                        prfOutput,
                        credIdB64u: env.credIdB64u || '',
                        prfSaltB64u: env.prfSaltB64u
                    };
                } else {
                    const pin = $('saveKeyringExistingPinIn') ? $('saveKeyringExistingPinIn').value : '';
                    if (pin.length < 4) {
                        setKeyringMsg('saveKeyringMsg', 'err', 'Vui lòng nhập mã PIN hiện tại (tối thiểu 4 ký tự).');
                        if ($('saveKeyringExistingPinIn')) $('saveKeyringExistingPinIn').focus();
                        return;
                    }
                    entries = await ZKCrypto.decryptLocalKeyringWithPin(env, pin);
                    auth = { mode: 'pin', pin };
                }
                const updated = entries.filter((x) => x.key !== activeKeyString);
                updated.push(nextItem);
                unlockedKeyringEntries = ZKCrypto.normalizeKeyringEntries(updated);
                unlockedKeyringAuth = auth;
                await persistUnlockedKeyring();
            } else if (saveKeyringSelectedMode === 'webauthn-prf') {
                const enrolled = await enrollWebAuthnPrf();
                const normalized = ZKCrypto.normalizeKeyringEntries([nextItem]);
                const sealedEnv = await ZKCrypto.encryptLocalKeyringWithPrf(
                    normalized,
                    enrolled.prfOutput,
                    {
                        credIdB64u: enrolled.credIdB64u,
                        prfSalt: ZKCrypto.base64UrlToBytes(enrolled.prfSaltB64u)
                    }
                );
                writeLocalKeyringEnvelope(sealedEnv);
                unlockedKeyringEntries = normalized;
                unlockedKeyringAuth = {
                    mode: 'webauthn-prf',
                    prfOutput: enrolled.prfOutput,
                    credIdB64u: enrolled.credIdB64u,
                    prfSaltB64u: enrolled.prfSaltB64u
                };
            } else {
                const pin = $('saveKeyringPinIn') ? $('saveKeyringPinIn').value : '';
                const confirmPin = $('saveKeyringPinConfirmIn') ? $('saveKeyringPinConfirmIn').value : '';
                if (pin.length < 4 || pin.length > 128) {
                    setKeyringMsg('saveKeyringMsg', 'err', 'Mã PIN phải dài từ 4 đến 128 ký tự.');
                    if ($('saveKeyringPinIn')) $('saveKeyringPinIn').focus();
                    return;
                }
                if (pin !== confirmPin) {
                    setKeyringMsg('saveKeyringMsg', 'err', 'Hai lần nhập mã PIN không khớp.');
                    if ($('saveKeyringPinConfirmIn')) $('saveKeyringPinConfirmIn').focus();
                    return;
                }
                const normalized = ZKCrypto.normalizeKeyringEntries([nextItem]);
                const sealedEnv = await ZKCrypto.encryptLocalKeyringWithPin(normalized, pin);
                writeLocalKeyringEnvelope(sealedEnv);
                unlockedKeyringEntries = normalized;
                unlockedKeyringAuth = { mode: 'pin', pin };
            }

            syncSaveToKeyringBtn();
            renderSavedVaultsPanel();
            closeSaveKeyringModal();
            setMsg('ok', 'Đã mã hoá và lưu kho "' + entryName + '" trên trình duyệt này.');
        } catch (err) {
            if (err && (err.code === 'PRF_UNSUPPORTED' || err.name === 'SecurityError')) {
                platformWebAuthnSupported = false;
                if ($('keyringModePrfBtn')) $('keyringModePrfBtn').disabled = true;
                if ($('keyringPrfUnsupportedNote')) {
                    $('keyringPrfUnsupportedNote').textContent = err.name === 'SecurityError'
                        ? getWebAuthnUnavailableReason()
                        : err.message;
                    $('keyringPrfUnsupportedNote').hidden = false;
                }
                applySaveKeyringModeUI('pin');
            }
            setKeyringMsg('saveKeyringMsg', 'err', mapWebAuthnError(err));
        } finally {
            keyringBusy = false;
            if (btn) btn.disabled = false;
        }
    }

    async function unlockKeyringWithPin() {
        if (keyringBusy) return;
        const env = readLocalKeyringEnvelope();
        if (!env || env.mode !== 'pin') return;
        const pin = $('keyringUnlockPinIn') ? $('keyringUnlockPinIn').value : '';
        if (pin.length < 4) {
            setKeyringMsg('keyringUnlockMsg', 'err', 'Vui lòng nhập mã PIN (tối thiểu 4 ký tự).');
            if ($('keyringUnlockPinIn')) $('keyringUnlockPinIn').focus();
            return;
        }
        keyringBusy = true;
        if ($('keyringUnlockPinBtn')) $('keyringUnlockPinBtn').disabled = true;
        setKeyringMsg('keyringUnlockMsg', 'info', 'Đang giải mã sổ kho…');
        try {
            const entries = await ZKCrypto.decryptLocalKeyringWithPin(env, pin);
            unlockedKeyringEntries = entries;
            unlockedKeyringAuth = { mode: 'pin', pin };
            if ($('keyringUnlockPinIn')) $('keyringUnlockPinIn').value = '';
            setKeyringMsg('keyringUnlockMsg', null, '');
            syncSaveToKeyringBtn();
            renderSavedVaultsPanel();
        } catch (err) {
            setKeyringMsg('keyringUnlockMsg', 'err', err.message || 'Mã PIN không đúng.');
            if ($('keyringUnlockPinIn')) $('keyringUnlockPinIn').select();
        } finally {
            keyringBusy = false;
            if ($('keyringUnlockPinBtn')) $('keyringUnlockPinBtn').disabled = false;
        }
    }

    async function unlockKeyringWithPrf() {
        if (keyringBusy) return;
        const env = readLocalKeyringEnvelope();
        if (!env || env.mode !== 'webauthn-prf') return;
        keyringBusy = true;
        if ($('keyringUnlockPrfBtn')) $('keyringUnlockPrfBtn').disabled = true;
        setKeyringMsg('keyringUnlockMsg', 'info', 'Đang chờ xác thực trên thiết bị…');
        try {
            const prfOutput = await getWebAuthnPrfOutput(env.credIdB64u || '', env.prfSaltB64u);
            const entries = await ZKCrypto.decryptLocalKeyringWithPrf(env, prfOutput);
            unlockedKeyringEntries = entries;
            unlockedKeyringAuth = {
                mode: 'webauthn-prf',
                prfOutput,
                credIdB64u: env.credIdB64u || '',
                prfSaltB64u: env.prfSaltB64u
            };
            setKeyringMsg('keyringUnlockMsg', null, '');
            syncSaveToKeyringBtn();
            renderSavedVaultsPanel();
        } catch (err) {
            setKeyringMsg('keyringUnlockMsg', 'err', mapWebAuthnError(err));
        } finally {
            keyringBusy = false;
            if ($('keyringUnlockPrfBtn')) $('keyringUnlockPrfBtn').disabled = false;
        }
    }

    function renderSavedVaultsPanel() {
        const section = $('savedVaultsSection');
        const lockedCard = $('keyringLockedCard');
        const listCard = $('keyringListCard');
        const listEl = $('keyringVaultList');
        if (!section || !lockedCard || !listCard || !listEl) return;

        syncSaveToKeyringBtn();
        const env = readLocalKeyringEnvelope();
        if (!env) {
            section.hidden = true;
            lockedCard.hidden = true;
            listCard.hidden = true;
            listEl.textContent = '';
            return;
        }

        section.hidden = false;
        if (!Array.isArray(unlockedKeyringEntries)) {
            lockedCard.hidden = false;
            listCard.hidden = true;
            listEl.textContent = '';
            if ($('keyringModeBadge')) {
                $('keyringModeBadge').textContent = env.mode === 'webauthn-prf' ? 'Khoá thiết bị' : 'Mã PIN';
            }
            if ($('keyringPrfUnlockRow')) $('keyringPrfUnlockRow').hidden = env.mode !== 'webauthn-prf';
            if ($('keyringPinUnlockRow')) $('keyringPinUnlockRow').hidden = env.mode !== 'pin';
            return;
        }

        lockedCard.hidden = true;
        listCard.hidden = false;
        if ($('keyringCountBadge')) $('keyringCountBadge').textContent = String(unlockedKeyringEntries.length);
        listEl.textContent = '';

        for (const entry of unlockedKeyringEntries) {
            const li = document.createElement('li');
            li.className = 'keyring-row';

            const info = document.createElement('div');
            info.className = 'keyring-row-info';

            const actions = document.createElement('div');
            actions.className = 'keyring-row-actions';

            if (renamingKeyringId === entry.id) {
                const input = document.createElement('input');
                input.type = 'text';
                input.className = 'text-input keyring-rename-input';
                input.maxLength = 80;
                input.value = entry.name;
                input.setAttribute('aria-label', 'Tên mới cho kho đã lưu');

                const saveRename = async () => {
                    const nextName = input.value.trim().slice(0, 80);
                    if (!nextName) {
                        input.focus();
                        return;
                    }
                    entry.name = nextName;
                    renamingKeyringId = '';
                    try {
                        await persistUnlockedKeyring();
                    } catch (err) {
                        setMsg('err', (err && err.message) || 'Không lưu được tên kho mới.');
                    }
                };

                input.addEventListener('keydown', (e) => {
                    if (e.key === 'Enter') {
                        e.preventDefault();
                        saveRename();
                    } else if (e.key === 'Escape') {
                        e.preventDefault();
                        renamingKeyringId = '';
                        renderSavedVaultsPanel();
                    }
                });

                info.appendChild(input);

                const saveBtn = document.createElement('button');
                saveBtn.type = 'button';
                saveBtn.className = 'btn btn-primary btn-xs';
                saveBtn.textContent = 'Lưu';
                saveBtn.addEventListener('click', saveRename);

                const cancelBtn = document.createElement('button');
                cancelBtn.type = 'button';
                cancelBtn.className = 'btn-key-quiet';
                cancelBtn.textContent = 'Huỷ';
                cancelBtn.addEventListener('click', () => {
                    renamingKeyringId = '';
                    renderSavedVaultsPanel();
                });

                actions.appendChild(saveBtn);
                actions.appendChild(cancelBtn);
                li.appendChild(info);
                li.appendChild(actions);
                listEl.appendChild(li);
                setTimeout(() => input.focus(), 0);
                continue;
            }

            const nameSpan = document.createElement('span');
            nameSpan.className = 'keyring-row-name';
            nameSpan.textContent = entry.name;
            nameSpan.title = entry.name;

            const keySpan = document.createElement('span');
            keySpan.className = 'keyring-row-key';
            keySpan.textContent = maskVaultKey(entry.key);

            info.appendChild(nameSpan);
            info.appendChild(keySpan);

            const openBtn = document.createElement('button');
            openBtn.type = 'button';
            openBtn.className = 'btn btn-primary btn-xs keyring-open-btn';
            openBtn.textContent = 'Mở';
            openBtn.addEventListener('click', () => {
                setKeyringMsg('keyringUnlockMsg', null, '');
                lastKey = entry.key;
                openVaultByKey(entry.key, false);
            });

            const renameBtn = document.createElement('button');
            renameBtn.type = 'button';
            renameBtn.className = 'btn-key-quiet keyring-rename-btn';
            renameBtn.textContent = 'Đổi tên';
            renameBtn.addEventListener('click', () => {
                renamingKeyringId = entry.id;
                renderSavedVaultsPanel();
            });

            const delBtn = document.createElement('button');
            delBtn.type = 'button';
            delBtn.className = 'btn-key-quiet keyring-delete-btn';
            delBtn.textContent = 'Xoá';
            delBtn.addEventListener('click', async () => {
                if (!Array.isArray(unlockedKeyringEntries)) return;
                unlockedKeyringEntries = unlockedKeyringEntries.filter((x) => x.id !== entry.id);
                try {
                    await persistUnlockedKeyring();
                } catch (err) {
                    setMsg('err', (err && err.message) || 'Không xoá được mục khỏi sổ kho.');
                }
            });

            actions.appendChild(openBtn);
            actions.appendChild(renameBtn);
            actions.appendChild(delBtn);

            li.appendChild(info);
            li.appendChild(actions);
            listEl.appendChild(li);
        }
    }

    if ($('saveToKeyringBtn')) $('saveToKeyringBtn').addEventListener('click', openSaveKeyringModal);
    if ($('saveKeyringXBtn')) $('saveKeyringXBtn').addEventListener('click', closeSaveKeyringModal);
    if ($('saveKeyringCancelBtn')) $('saveKeyringCancelBtn').addEventListener('click', closeSaveKeyringModal);
    if ($('saveKeyringBackdrop')) $('saveKeyringBackdrop').addEventListener('click', closeSaveKeyringModal);
    if ($('saveKeyringConfirmBtn')) $('saveKeyringConfirmBtn').addEventListener('click', handleConfirmSaveKeyring);
    if ($('keyringModePrfBtn')) {
        $('keyringModePrfBtn').addEventListener('click', () => {
            if (!platformWebAuthnSupported) return;
            applySaveKeyringModeUI('webauthn-prf');
        });
    }
    if ($('keyringModePinBtn')) {
        $('keyringModePinBtn').addEventListener('click', () => applySaveKeyringModeUI('pin'));
    }
    if ($('keyringUnlockPrfBtn')) $('keyringUnlockPrfBtn').addEventListener('click', unlockKeyringWithPrf);
    if ($('keyringUnlockPinBtn')) $('keyringUnlockPinBtn').addEventListener('click', unlockKeyringWithPin);
    if ($('keyringUnlockPinIn')) {
        $('keyringUnlockPinIn').addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                unlockKeyringWithPin();
            }
        });
    }
    if ($('keyringLockBtn')) $('keyringLockBtn').addEventListener('click', lockLocalKeyringState);
    if ($('keyringWipeLockedBtn')) {
        $('keyringWipeLockedBtn').addEventListener('click', () => {
            if (!requireTwoStepConfirm($('keyringWipeLockedBtn'), 'Bấm lại để xoá', 'Xoá sổ kho')) {
                setKeyringMsg('keyringUnlockMsg', 'info', 'Bấm lại trong 5 giây để xoá toàn bộ sổ kho khỏi trình duyệt này.');
                return;
            }
            wipeLocalKeyringStorage();
            setMsg('info', 'Đã xoá sổ kho khỏi trình duyệt này.');
        });
    }
    if ($('keyringClearAllBtn')) {
        $('keyringClearAllBtn').addEventListener('click', () => {
            if (!requireTwoStepConfirm($('keyringClearAllBtn'), 'Bấm lại để xoá', 'Xoá tất cả')) {
                return;
            }
            wipeLocalKeyringStorage();
            setMsg('info', 'Đã xoá sổ kho khỏi trình duyệt này.');
        });
    }

    if ($('toggleKeyBtn')) {
        $('toggleKeyBtn').addEventListener('click', () => {
            const expanded = $('keyBox').classList.toggle('is-expanded');
            $('toggleKeyBtn').textContent = expanded ? 'Thu gọn' : 'Xem';
        });
    }

    function setMobileDrawerOpen(open) {
        const ws = $('driveWorkspace');
        const btn = $('mobileMenuBtn');
        const isOpen = Boolean(open && ws && !ws.hidden);
        if (ws) ws.classList.toggle('is-drawer-open', isOpen);
        if (btn) btn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
        document.body.classList.toggle('drawer-open', isOpen);
    }

    function openMobileDrawer() {
        setMobileDrawerOpen(true);
    }

    function closeMobileDrawer() {
        setMobileDrawerOpen(false);
    }

    function toggleMobileDrawer() {
        const ws = $('driveWorkspace');
        const currentlyOpen = Boolean(ws && ws.classList.contains('is-drawer-open'));
        setMobileDrawerOpen(!currentlyOpen);
    }

    if ($('mobileMenuBtn')) $('mobileMenuBtn').addEventListener('click', toggleMobileDrawer);
    if ($('sidebarCloseBtn')) $('sidebarCloseBtn').addEventListener('click', closeMobileDrawer);
    if ($('sidebarBackdrop')) $('sidebarBackdrop').addEventListener('click', closeMobileDrawer);
    if ($('driveFolderTree')) {
        $('driveFolderTree').addEventListener('click', (e) => {
            if (e.target && e.target.closest('.tree-item')) {
                closeMobileDrawer();
            }
        });
    }
    if ($('mobileNavDriveBtn')) {
        $('mobileNavDriveBtn').addEventListener('click', () => {
            if (!activeRootKey || busy) return;
            closeMobileDrawer();
            if (driveViewTab !== 'drive') {
                driveViewTab = 'drive';
                selectedNodeIds.clear();
                renderDriveWorkspace();
            } else if (driveFolderId !== ROOT_ID) {
                driveFolderId = ROOT_ID;
                saveSessionFolder(driveFolderId);
                renderDriveWorkspace();
            }
            window.scrollTo({ top: 0, behavior: 'smooth' });
        });
    }
    if ($('mobileNavFolderBtn')) {
        $('mobileNavFolderBtn').addEventListener('click', () => {
            closeMobileDrawer();
            if ($('driveNewFolderBtn')) $('driveNewFolderBtn').click();
        });
    }
    if ($('mobileNavTrashBtn')) {
        $('mobileNavTrashBtn').addEventListener('click', () => {
            closeMobileDrawer();
            if ($('driveTrashNavBtn')) $('driveTrashNavBtn').click();
        });
    }

    function applyTheme(dark) {
        if (dark) {
            document.documentElement.setAttribute('data-theme', 'dark');
        } else {
            document.documentElement.removeAttribute('data-theme');
        }
        const metaTheme = $('themeColorMeta');
        if (metaTheme) metaTheme.setAttribute('content', dark ? '#08111f' : '#0b74de');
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

    $('lockVaultBtn').addEventListener('click', async () => {
        if (busy) return;
        if (recentAccessDirty) {
            await flushRecentAccessToManifest();
        }
        $('keyIn').value = '';
        clearActiveVaultUI();
        setMsg('info', 'Đã đóng kho.');
    });

    /* ------------------------------------------------------------------ */
    /* Hiển thị & Thao tác trên Drive Workspace                            */
    /* ------------------------------------------------------------------ */

    function computeVaultTotalBytes(nodes, trashList) {
        let total = 0;
        const addFileBytes = (n) => {
            if (!n || n.type !== 'file') return;
            total += Number(n.size) || 0;
            if (Array.isArray(n.versions)) {
                for (const v of n.versions) {
                    if (v) total += Number(v.size) || 0;
                }
            }
        };
        for (const n of nodes || []) addFileBytes(n);
        for (const entry of trashList || []) {
            if (!entry || !Array.isArray(entry.nodes)) continue;
            for (const n of entry.nodes) addFileBytes(n);
        }
        return total;
    }

    function cancelRecentAccessSync() {
        if (recentSyncTimer) {
            clearTimeout(recentSyncTimer);
            recentSyncTimer = null;
        }
    }

    function serializeRecentAccess(nodes) {
        const validIds = new Set(
            (nodes || []).filter((n) => n && n.type === 'file').map((n) => n.id)
        );
        const items = [];
        for (const [nodeId, rec] of recentAccessMap.entries()) {
            if (!validIds.has(nodeId) || !rec || rec.openCount < 1 || !(rec.lastOpenedAt > 0)) continue;
            items.push({
                nodeId,
                lastOpenedAt: rec.lastOpenedAt,
                openCount: rec.openCount
            });
        }
        items.sort((a, b) => b.lastOpenedAt - a.lastOpenedAt);
        return items.slice(0, ZKCrypto.MAX_RECENT_ACCESS || 20);
    }

    function hydrateRecentAccess(rawList) {
        cancelRecentAccessSync();
        recentAccessMap.clear();
        recentAccessDirty = false;
        if (!Array.isArray(rawList)) return;
        for (const item of rawList) {
            if (!item || !item.nodeId) continue;
            recentAccessMap.set(item.nodeId, {
                lastOpenedAt: Number(item.lastOpenedAt),
                openCount: Number(item.openCount)
            });
        }
    }

    async function flushRecentAccessToManifest() {
        cancelRecentAccessSync();
        if (!recentAccessDirty || !activeRootKey || busy || recentSyncInFlight) return false;

        recentSyncInFlight = true;
        try {
            const recentPayload = serializeRecentAccess(driveNodes);
            const sealed = await ZKCrypto.encryptDriveManifest({
                nodes: driveNodes,
                folderShares: driveFolderShares,
                fileShares: driveFileShares,
                folderDrops: driveFolderDrops,
                trash: driveTrash,
                recentAccess: recentPayload
            }, activeRootKey);
            if (!activeRootKey) return false;

            const res = await fetch('/api/secret', {
                method: 'PUT',
                headers: {
                    'Authorization': 'Bearer ' + sealed.authKeyB64,
                    'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                    'X-ZKV-If-Version': String(activeManifestVersion)
                },
                body: packFramedManifest(sealed.blobIds, sealed.container)
            });
            if (!res.ok) return false;

            const info = await res.json().catch(() => ({}));
            if (!activeRootKey) return false;
            activeManifestVersion = info.version || (activeManifestVersion + 1);
            if (typeof info.expiresAt === 'number') activeExpiresAt = info.expiresAt;
            recentAccessDirty = false;

            const foldersCount = driveNodes.filter((n) => n.type === 'folder').length;
            const filesCount = driveNodes.filter((n) => n.type === 'file').length;
            const totalSize = computeVaultTotalBytes(driveNodes);
            if ($('driveStats')) {
                $('driveStats').textContent =
                    foldersCount + ' thư mục · ' + filesCount + ' tệp · ' +
                    formatBytes(totalSize) + ' · v' + activeManifestVersion;
            }
            return true;
        } catch {
            return false;
        } finally {
            recentSyncInFlight = false;
        }
    }

    function scheduleRecentAccessSync() {
        cancelRecentAccessSync();
        recentSyncTimer = setTimeout(() => {
            recentSyncTimer = null;
            flushRecentAccessToManifest();
        }, RECENT_SYNC_DEBOUNCE_MS);
    }

    function recordNodeAccess(nodeId, options) {
        if (!nodeId) return;
        const opts = options || {};
        const prev = recentAccessMap.get(nodeId);
        recentAccessMap.set(nodeId, {
            lastOpenedAt: Date.now(),
            openCount: prev ? prev.openCount + 1 : 1
        });
        if (!opts.skipSync) {
            recentAccessDirty = true;
            scheduleRecentAccessSync();
        }
        if (!opts.skipRender) {
            renderRecentSection();
        }
    }

    function getFileExtBadge(item) {
        const ext = getFileExtension(item && item.name);
        if (ext) return ext.slice(0, 6).toUpperCase();
        const mime = String((item && item.mime) || '').toLowerCase();
        if (mime.includes('pdf')) return 'PDF';
        if (mime.startsWith('text/')) return 'TXT';
        if (mime.startsWith('image/')) return 'IMG';
        return 'FILE';
    }

    function renderHighlightedText(el, rawText, matchRanges) {
        const text = String(rawText == null ? '' : rawText);
        el.textContent = '';
        if (!Array.isArray(matchRanges) || matchRanges.length === 0) {
            el.textContent = text;
            return;
        }
        let cursor = 0;
        for (const range of matchRanges) {
            const start = Math.max(cursor, range[0]);
            const end = Math.min(text.length, range[1]);
            if (start > cursor) {
                el.appendChild(document.createTextNode(text.slice(cursor, start)));
            }
            if (end > start) {
                const mark = document.createElement('mark');
                mark.className = 'search-hit';
                mark.textContent = text.slice(start, end);
                el.appendChild(mark);
            }
            cursor = Math.max(cursor, end);
        }
        if (cursor < text.length) {
            el.appendChild(document.createTextNode(text.slice(cursor)));
        }
    }

    function formatRelativeRecentLabel(entry) {
        if (!entry.isOpened) return 'Mới cập nhật';
        const diffMs = Math.max(0, Date.now() - entry.lastOpenedAt);
        if (diffMs < 60_000) return 'Vừa mở';
        if (diffMs < 3_600_000) return 'Mở ' + Math.floor(diffMs / 60_000) + ' phút trước';
        if (diffMs < 86_400_000) return 'Mở ' + Math.floor(diffMs / 3_600_000) + ' giờ trước';
        return new Date(entry.lastOpenedAt).toLocaleDateString('vi-VN');
    }

    function openDriveFileItem(item) {
        if (!item || item.type !== 'file') return;
        if (isEditableTextFile(item)) {
            openTextFileInEditor(item);
        } else if (getPreviewKind(item)) {
            openFilePreview(item);
        } else {
            downloadFileItem(item);
        }
    }

    function renderRecentSection() {
        const section = $('recentSection');
        const listEl = $('recentList');
        const metaEl = $('recentMeta');
        if (!section || !listEl) return;

        const isFiltering = driveSearchQuery.trim() !== '' || driveTypeFilter !== 'all';
        if (isFiltering || !activeRootKey) {
            section.hidden = true;
            listEl.textContent = '';
            return;
        }

        const ranked = ZKSearch.rankRecentlyOpened(driveNodes, recentAccessMap, { limit: 6 });
        if (ranked.length === 0) {
            section.hidden = true;
            listEl.textContent = '';
            return;
        }

        section.hidden = false;
        if (metaEl) {
            const hasOpened = ranked.some((r) => r.isOpened);
            metaEl.textContent = hasOpened
                ? 'Đồng bộ mã hoá trong kho · Xếp hạng Frecency'
                : 'Tệp mới cập nhật gần đây trong kho';
        }
        listEl.textContent = '';

        for (const entry of ranked) {
            const item = entry.node;
            const visual = fileVisualKind(item);

            const card = document.createElement('button');
            card.type = 'button';
            card.className = 'recent-card';
            card.dataset.nodeId = item.id;
            card.addEventListener('click', () => openDriveFileItem(item));

            const icon = document.createElement('span');
            icon.className = 'drive-icon ' + visual.badge;
            icon.appendChild(createSvgIcon(visual.icon, 16));

            const info = document.createElement('div');
            info.className = 'recent-card-info';

            const nameSpan = document.createElement('span');
            nameSpan.className = 'recent-card-name';
            nameSpan.textContent = item.name;

            const subRow = document.createElement('span');
            subRow.className = 'recent-card-sub';

            const pill = document.createElement('span');
            pill.className = 'recent-time-pill' + (entry.isOpened ? '' : ' is-edited');
            pill.textContent = formatRelativeRecentLabel(entry);

            const pathSpan = document.createElement('span');
            pathSpan.className = 'recent-card-path';
            pathSpan.textContent = getFolderPathString(driveNodes, item.parentId || ROOT_ID);

            subRow.appendChild(pill);
            subRow.appendChild(pathSpan);
            info.appendChild(nameSpan);
            info.appendChild(subRow);
            card.appendChild(icon);
            card.appendChild(info);
            listEl.appendChild(card);
        }
    }

    function createDriveActionsElement(item, previewKind, onOpenFolder) {
        const actions = document.createElement('div');
        actions.className = 'drive-actions';

        if (item.type === 'folder') {
            const openBtn = document.createElement('button');
            openBtn.type = 'button';
            openBtn.className = 'ghost btn-xs';
            openBtn.textContent = 'Mở';
            openBtn.addEventListener('click', () => onOpenFolder(item.id));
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

            const histCount = Array.isArray(item.versions) ? item.versions.length + 1 : 1;
            const histBtn = document.createElement('button');
            histBtn.type = 'button';
            histBtn.className = 'row-text-btn history-item-btn';
            histBtn.textContent = histCount > 1 ? 'Lịch sử (' + histCount + ')' : 'Lịch sử';
            histBtn.addEventListener('click', () => openVersionModal(item));
            actions.appendChild(histBtn);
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

        return actions;
    }

    let lastVisibleDriveItems = [];

    function updateSidebarManageCounts() {
        const shareCountEl = $('driveShareDashCount');
        if (shareCountEl) {
            const shareTotal = driveFileShares.length + driveFolderShares.length;
            shareCountEl.hidden = shareTotal === 0;
            shareCountEl.textContent = String(shareTotal);
        }
        const trashCountEl = $('driveTrashCount');
        if (trashCountEl) {
            trashCountEl.hidden = driveTrash.length === 0;
            trashCountEl.textContent = String(driveTrash.length);
        }
        const trashNav = $('driveTrashNavBtn');
        if (trashNav) {
            trashNav.classList.toggle('active', driveViewTab === 'trash');
        }
        const mobileTrashBadge = $('mobileTrashBadge');
        if (mobileTrashBadge) {
            mobileTrashBadge.hidden = driveTrash.length === 0;
            mobileTrashBadge.textContent = String(driveTrash.length);
        }
        if ($('mobileNavDriveBtn')) {
            $('mobileNavDriveBtn').classList.toggle('is-active', driveViewTab === 'drive');
        }
        if ($('mobileNavTrashBtn')) {
            $('mobileNavTrashBtn').classList.toggle('is-active', driveViewTab === 'trash');
        }
    }

    function updateBatchSelectionUI(visibleItems) {
        const selectAllWrap = $('driveSelectAllWrap');
        const selectAllEl = $('driveSelectAllCb');
        const barEl = $('batchActionBar');
        const countEl = $('batchSelectedCount');
        const items = Array.isArray(visibleItems) ? visibleItems : lastVisibleDriveItems;

        if (driveViewTab !== 'drive') {
            if (selectAllWrap) selectAllWrap.hidden = true;
            if (selectAllEl) {
                selectAllEl.checked = false;
                selectAllEl.indeterminate = false;
            }
            if (barEl) barEl.hidden = true;
            return;
        }

        if (selectAllWrap) selectAllWrap.hidden = false;
        if (selectAllEl) {
            selectAllEl.disabled = items.length === 0;
            const visibleSelected = items.filter((it) => selectedNodeIds.has(it.id)).length;
            selectAllEl.checked = items.length > 0 && visibleSelected === items.length;
            selectAllEl.indeterminate = visibleSelected > 0 && visibleSelected < items.length;
        }

        const totalSelected = selectedNodeIds.size;
        if (barEl) barEl.hidden = totalSelected === 0;
        if (countEl) countEl.textContent = 'Đã chọn ' + totalSelected + ' mục';

        document.querySelectorAll('#driveList .drive-row').forEach((row) => {
            const id = row.dataset.nodeId;
            const isSel = !!(id && selectedNodeIds.has(id));
            row.classList.toggle('is-selected', isSel);
            const cb = row.querySelector('.drive-row-cb');
            if (cb) cb.checked = isSel;
        });
    }

    function buildTrashEntriesForNodeIds(allNodes, targetRootIds) {
        const byId = buildNodeMap(allNodes);
        const rootSet = new Set(targetRootIds || []);
        const filteredRoots = [];

        for (const id of rootSet) {
            const node = byId.get(id);
            if (!node) continue;
            let cursor = node.parentId || ROOT_ID;
            let hasSelectedAncestor = false;
            const guard = new Set([id]);
            while (cursor && cursor !== ROOT_ID && !guard.has(cursor)) {
                if (rootSet.has(cursor)) {
                    hasSelectedAncestor = true;
                    break;
                }
                guard.add(cursor);
                const parentNode = byId.get(cursor);
                cursor = parentNode ? (parentNode.parentId || ROOT_ID) : ROOT_ID;
            }
            if (!hasSelectedAncestor) filteredRoots.push(node);
        }

        const removeIds = new Set();
        const newEntries = [];
        const now = Date.now();
        const retentionMs = ZKCrypto.DEFAULT_TRASH_RETENTION_MS || (30 * 24 * 3600 * 1000);

        for (const rootNode of filteredRoots) {
            const subIds = ZKCrypto.collectSubtreeIds(allNodes, rootNode.id);
            const clonedNodes = [];
            for (const n of allNodes) {
                if (!subIds.has(n.id)) continue;
                removeIds.add(n.id);
                if (n.id === rootNode.id) {
                    clonedNodes.push({ ...n, parentId: ROOT_ID });
                } else {
                    clonedNodes.push({ ...n });
                }
            }
            if (clonedNodes.length > 0) {
                newEntries.push({
                    id: ZKCrypto.randomNodeId('t'),
                    deletedAt: now,
                    purgeAt: now + retentionMs,
                    originalParentId: rootNode.parentId || ROOT_ID,
                    originalPath: getFolderPathString(allNodes, rootNode.parentId || ROOT_ID),
                    rootNodeId: rootNode.id,
                    nodes: clonedNodes
                });
            }
        }

        const nextNodes = allNodes.filter((n) => !removeIds.has(n.id));
        const nextTrash = driveTrash.concat(newEntries);
        return {
            nextNodes,
            nextTrash,
            movedNodeCount: removeIds.size,
            entryCount: newEntries.length
        };
    }

    async function restoreTrashEntries(entriesToRestore) {
        if (!activeRootKey || busy) return;
        const list = Array.isArray(entriesToRestore) ? entriesToRestore.slice() : [];
        if (list.length === 0) return;

        let workingNodes = driveNodes.map((n) => ({ ...n }));
        const existingIds = new Set(workingNodes.map((n) => n.id));
        const restoredIds = new Set();
        const now = Date.now();

        for (const entry of list) {
            if (!entry || !Array.isArray(entry.nodes) || entry.nodes.length === 0) continue;
            const rootExists = entry.originalParentId === ROOT_ID ||
                workingNodes.some((n) => n.id === entry.originalParentId && n.type === 'folder');
            const destParentId = rootExists ? (entry.originalParentId || ROOT_ID) : ROOT_ID;

            const idMap = new Map();
            for (const n of entry.nodes) {
                if (existingIds.has(n.id)) {
                    const freshId = ZKCrypto.randomNodeId(n.type === 'folder' ? 'f' : 'n');
                    idMap.set(n.id, freshId);
                    existingIds.add(freshId);
                } else {
                    idMap.set(n.id, n.id);
                    existingIds.add(n.id);
                }
            }

            const origRoot = entry.nodes.find((n) => n.id === entry.rootNodeId);
            if (!origRoot) continue;
            const safeRootName = deduplicateSiblingName(workingNodes, destParentId, origRoot.type, origRoot.name);

            for (const n of entry.nodes) {
                const newId = idMap.get(n.id);
                const isEntryRoot = n.id === entry.rootNodeId;
                const mappedParent = isEntryRoot
                    ? destParentId
                    : (idMap.get(n.parentId || ROOT_ID) || destParentId);
                workingNodes.push({
                    ...n,
                    id: newId,
                    parentId: mappedParent,
                    name: isEntryRoot ? safeRootName : n.name,
                    updatedAt: now
                });
            }
            restoredIds.add(entry.id);
        }

        if (restoredIds.size === 0) return;
        const nextTrash = driveTrash.filter((e) => !restoredIds.has(e.id));
        const label = list.length === 1
            ? 'Đã khôi phục "' + ((list[0].nodes.find((n) => n.id === list[0].rootNodeId) || {}).name || 'mục') + '" từ Thùng rác.'
            : 'Đã khôi phục ' + restoredIds.size + ' mục từ Thùng rác về kho.';

        const ok = await commitDriveNodes(workingNodes, label, { trash: nextTrash });
        if (ok && nextTrash.length === 0 && driveViewTab === 'trash') {
            driveViewTab = 'drive';
            renderDriveWorkspace();
        }
    }

    async function purgeTrashEntries(entryIds) {
        if (!activeRootKey || busy) return;
        const dropSet = new Set(entryIds || []);
        if (dropSet.size === 0) return;

        const nextTrash = driveTrash.filter((e) => !dropSet.has(e.id));
        const label = nextTrash.length === 0
            ? 'Đã dọn sạch Thùng rác và xoá vĩnh viễn dữ liệu trên S3/MinIO.'
            : 'Đã xoá vĩnh viễn ' + dropSet.size + ' mục khỏi Thùng rác.';

        await commitDriveNodes(driveNodes, label, {
            trash: nextTrash,
            skipFolderShareSync: true
        });
    }

    function createDriveItemElement(entry, isGrid, isSearchMode, onOpenFolder, visibleItems) {
        const item = entry.node;
        const visual = fileVisualKind(item);
        const previewKind = item.type === 'file' ? getPreviewKind(item) : null;
        const locPath = isSearchMode ? getFolderPathString(driveNodes, item.parentId || ROOT_ID) : '';

        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.className = 'drive-checkbox drive-row-cb';
        cb.checked = selectedNodeIds.has(item.id);
        cb.setAttribute('aria-label', 'Chọn ' + item.name);
        cb.addEventListener('click', (e) => e.stopPropagation());
        cb.addEventListener('change', () => {
            if (cb.checked) selectedNodeIds.add(item.id);
            else selectedNodeIds.delete(item.id);
            updateBatchSelectionUI(visibleItems);
        });

        const nameBtn = document.createElement('button');
        nameBtn.type = 'button';
        nameBtn.className = 'drive-name-btn' + (item.type === 'folder' ? ' is-folder' : '');
        renderHighlightedText(nameBtn, item.name, entry.matchRanges);
        if (item.type === 'folder') {
            nameBtn.addEventListener('click', () => onOpenFolder(item.id));
        } else {
            nameBtn.addEventListener('click', () => openDriveFileItem(item));
        }

        const sub = document.createElement('span');
        sub.className = 'drive-sub';

        const isSharedFolder = item.type === 'folder' && driveFolderShares.some((b) => b.folderId === item.id);
        const subIdsCount = item.type === 'folder'
            ? (ZKCrypto.collectSubtreeIds(driveNodes, item.id).size - 1)
            : 0;
        const chunksLabel = item.type === 'file' && item.totalChunks > 1 ? ' · ' + item.totalChunks + ' khối' : '';
        const verCount = item.type === 'file' && Array.isArray(item.versions) ? item.versions.length + 1 : 1;
        const verTag = item.type === 'file' && (item.version > 1 || verCount > 1) ? ' · v' + (item.version || 1) : '';
        const fileSummary = item.type === 'file' ? (formatBytes(item.size) + chunksLabel + verTag) : '';

        if (item.type === 'folder') {
            sub.textContent = (locPath || (subIdsCount + ' mục bên trong')) + (isSharedFolder ? ' · Đang chia sẻ' : '');
        } else {
            sub.textContent = locPath ? (locPath + ' · ' + item.mime) : item.mime;
        }

        const actions = createDriveActionsElement(item, previewKind, onOpenFolder);

        const matchLabels = {
            typo: 'Gợi ý sửa lỗi gõ',
            fuzzy: 'Khớp mờ',
            path: 'Khớp đường dẫn'
        };
        const matchLabel = isSearchMode && matchLabels[entry.matchKind] ? matchLabels[entry.matchKind] : '';
        const selectedCls = selectedNodeIds.has(item.id) ? ' is-selected' : '';

        if (!isGrid) {
            const row = document.createElement('div');
            row.className = 'drive-row' + selectedCls;
            row.dataset.nodeId = item.id;

            const main = document.createElement('div');
            main.className = 'drive-main';
            main.appendChild(cb);

            const icon = document.createElement('span');
            icon.className = 'drive-icon ' + visual.badge;
            icon.appendChild(createSvgIcon(visual.icon, 17));

            const titleGroup = document.createElement('div');
            titleGroup.className = 'drive-title-group';
            titleGroup.appendChild(nameBtn);
            titleGroup.appendChild(sub);
            main.appendChild(icon);
            main.appendChild(titleGroup);

            const metaCol = document.createElement('div');
            metaCol.className = 'drive-meta-col';
            if (item.type === 'folder') {
                metaCol.textContent = subIdsCount + ' mục bên trong' + (matchLabel ? ' · ' + matchLabel : '');
            } else {
                metaCol.textContent = fileSummary + (matchLabel ? ' · ' + matchLabel : '');
            }

            row.appendChild(main);
            row.appendChild(metaCol);
            row.appendChild(actions);
            return row;
        }

        const card = document.createElement('div');
        card.className = 'drive-row drive-card ' + (item.type === 'folder' ? 'is-folder-card' : 'is-file-card') + selectedCls;
        card.dataset.nodeId = item.id;

        const head = document.createElement('div');
        head.className = 'card-head';
        head.appendChild(cb);

        const icon = document.createElement('span');
        icon.className = 'drive-icon ' + visual.badge;
        icon.appendChild(createSvgIcon(visual.icon, 17));

        const titleGroup = document.createElement('div');
        titleGroup.className = 'drive-title-group';
        titleGroup.appendChild(nameBtn);
        titleGroup.appendChild(sub);

        head.appendChild(icon);
        head.appendChild(titleGroup);

        if (item.type === 'folder') {
            if (matchLabel) {
                const pill = document.createElement('span');
                pill.className = 'drive-match-pill';
                pill.textContent = matchLabel;
                card.appendChild(head);
                card.appendChild(pill);
            } else {
                card.appendChild(head);
            }
            card.appendChild(actions);
            return card;
        }

        const tile = document.createElement('button');
        tile.type = 'button';
        tile.className = 'card-preview-tile ' + visual.badge;
        tile.title = 'Nhấn để mở "' + item.name + '"';
        tile.addEventListener('click', () => openDriveFileItem(item));

        const tileTop = document.createElement('div');
        tileTop.className = 'card-tile-top';
        tileTop.appendChild(createSvgIcon(visual.icon, 26));

        const extBadge = document.createElement('span');
        extBadge.className = 'card-ext-badge';
        extBadge.textContent = getFileExtBadge(item);
        tileTop.appendChild(extBadge);

        const tileMeta = document.createElement('span');
        tileMeta.className = 'card-tile-meta';
        tileMeta.textContent = fileSummary;

        tile.appendChild(tileTop);
        tile.appendChild(tileMeta);

        const footer = document.createElement('div');
        footer.className = 'card-footer';
        if (matchLabel) {
            const pill = document.createElement('span');
            pill.className = 'drive-match-pill';
            pill.textContent = matchLabel;
            footer.appendChild(pill);
        }
        footer.appendChild(actions);

        card.appendChild(head);
        card.appendChild(tile);
        card.appendChild(footer);
        return card;
    }

    function renderTrashWorkspace(navigateToFolder) {
        const crumbEl = $('driveBreadcrumb');
        if (crumbEl) {
            crumbEl.textContent = '';
            const homeBtn = document.createElement('button');
            homeBtn.type = 'button';
            homeBtn.className = 'crumb-btn';
            homeBtn.appendChild(createSvgIcon('home', 15));
            const homeLabel = document.createElement('span');
            homeLabel.textContent = 'Kho gốc';
            homeBtn.appendChild(homeLabel);
            homeBtn.addEventListener('click', () => navigateToFolder(ROOT_ID));
            crumbEl.appendChild(homeBtn);

            const sep = document.createElement('span');
            sep.className = 'crumb-sep';
            sep.textContent = '/';
            crumbEl.appendChild(sep);

            const activeBtn = document.createElement('button');
            activeBtn.type = 'button';
            activeBtn.className = 'crumb-btn active';
            const trashTitle = document.createElement('span');
            trashTitle.textContent = 'Thùng rác (tự xoá sau 30 ngày)';
            activeBtn.appendChild(trashTitle);
            crumbEl.appendChild(activeBtn);
        }

        if ($('driveDropBoxBtn')) $('driveDropBoxBtn').hidden = true;
        if ($('driveDownloadCurrentBtn')) $('driveDownloadCurrentBtn').hidden = true;
        if ($('driveViewToggle')) $('driveViewToggle').hidden = true;
        if ($('driveFilterBar')) $('driveFilterBar').hidden = true;
        if ($('recentSection')) $('recentSection').hidden = true;
        if ($('trashToolbar')) $('trashToolbar').hidden = false;
        if ($('trashNoticeBar')) $('trashNoticeBar').hidden = driveTrash.length === 0;
        if ($('trashRestoreAllBtn')) $('trashRestoreAllBtn').disabled = driveTrash.length === 0;
        if ($('trashEmptyBtn')) {
            $('trashEmptyBtn').disabled = driveTrash.length === 0;
            if (driveTrash.length === 0) resetConfirmButton($('trashEmptyBtn'));
        }
        if ($('driveSearchClearBtn')) {
            $('driveSearchClearBtn').hidden = driveSearchQuery.length === 0;
        }

        const surfaceEl = $('driveSurface');
        const listHeadEl = $('driveListHead');
        const listEl = $('driveList');
        if (surfaceEl) {
            surfaceEl.classList.remove('is-grid-view');
            surfaceEl.classList.add('is-list-view');
        }
        if (listHeadEl) listHeadEl.hidden = false;
        listEl.classList.remove('is-grid-view');
        listEl.classList.add('is-list-view');

        lastVisibleDriveItems = [];
        visiblePreviewableItems = [];
        updateBatchSelectionUI([]);

        listEl.textContent = '';

        const q = driveSearchQuery.trim().toLowerCase();
        const sorted = driveTrash.slice().sort((a, b) => (b.deletedAt || 0) - (a.deletedAt || 0));
        const visibleTrash = q
            ? sorted.filter((entry) => {
                const rootNode = entry.nodes.find((n) => n.id === entry.rootNodeId);
                return rootNode && rootNode.name.toLowerCase().includes(q);
            })
            : sorted;

        if (visibleTrash.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'drive-empty';
            empty.textContent = q
                ? 'Không có mục nào trong Thùng rác khớp "' + driveSearchQuery.trim() + '".'
                : 'Thùng rác đang trống.';
            listEl.appendChild(empty);
            return;
        }

        for (const entry of visibleTrash) {
            const rootNode = entry.nodes.find((n) => n.id === entry.rootNodeId);
            if (!rootNode) continue;

            const row = document.createElement('div');
            row.className = 'drive-row';
            row.dataset.trashId = entry.id;

            const main = document.createElement('div');
            main.className = 'drive-main';

            const visual = fileVisualKind(rootNode);
            const icon = document.createElement('span');
            icon.className = 'drive-icon ' + visual.badge;
            icon.appendChild(createSvgIcon(visual.icon, 17));

            const titleGroup = document.createElement('div');
            titleGroup.className = 'drive-title-group';

            const titleEl = document.createElement('span');
            titleEl.className = 'drive-name-btn' + (rootNode.type === 'folder' ? ' is-folder' : '');
            titleEl.textContent = rootNode.name;

            const sub = document.createElement('span');
            sub.className = 'drive-sub';
            const remainDays = entry.purgeAt > 0
                ? Math.max(1, Math.ceil((entry.purgeAt - Date.now()) / 86_400_000))
                : 30;
            sub.textContent = 'Từ: ' + (entry.originalPath || 'Kho gốc') + ' · còn ' + remainDays + ' ngày';

            const metaCol = document.createElement('div');
            metaCol.className = 'drive-meta-col';
            if (rootNode.type === 'folder') {
                const totalFiles = entry.nodes.filter((n) => n.type === 'file');
                const bytes = totalFiles.reduce((acc, f) => acc + f.size, 0);
                metaCol.textContent = (entry.nodes.length - 1) + ' mục con · ' + formatBytes(bytes);
            } else {
                metaCol.textContent = formatBytes(rootNode.size);
            }

            titleGroup.appendChild(titleEl);
            titleGroup.appendChild(sub);
            main.appendChild(icon);
            main.appendChild(titleGroup);

            const actions = document.createElement('div');
            actions.className = 'drive-actions';

            const restoreBtn = document.createElement('button');
            restoreBtn.type = 'button';
            restoreBtn.className = 'primary btn-xs trash-restore-btn';
            restoreBtn.textContent = 'Khôi phục';
            restoreBtn.addEventListener('click', () => restoreTrashEntries([entry]));
            actions.appendChild(restoreBtn);

            const purgeBtn = document.createElement('button');
            purgeBtn.type = 'button';
            purgeBtn.className = 'row-text-btn danger trash-purge-btn';
            purgeBtn.textContent = 'Xoá vĩnh viễn';
            purgeBtn.addEventListener('click', () => purgeTrashEntries([entry.id]));
            actions.appendChild(purgeBtn);

            row.appendChild(main);
            row.appendChild(metaCol);
            row.appendChild(actions);
            listEl.appendChild(row);
        }
    }

    function renderDriveWorkspace() {
        const folders = driveNodes.filter((n) => n.type === 'folder');
        const files = driveNodes.filter((n) => n.type === 'file');
        const totalSize = computeVaultTotalBytes(driveNodes);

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
        if (activeKeyString) {
            saveSessionFolder(driveFolderId);
        }

        const existingNodeIds = new Set(driveNodes.map((n) => n.id));
        for (const selId of Array.from(selectedNodeIds)) {
            if (!existingNodeIds.has(selId)) selectedNodeIds.delete(selId);
        }

        const navigateToFolder = (id) => {
            driveViewTab = 'drive';
            driveFolderId = id;
            selectedNodeIds.clear();
            $('driveSearch').value = '';
            driveSearchQuery = '';
            driveTypeFilter = 'all';
            syncFilterChipUI();
            closeInlineDriveAction();
            closeNoteEditor();
            closeExpiryPanel();
            closeVersionModal();
            closeFilePreview();
            renderDriveWorkspace();
        };

        renderSidebarTreeDOM(
            $('driveFolderTree'),
            driveNodes,
            driveViewTab === 'trash' ? '' : driveFolderId,
            navigateToFolder
        );
        updateSidebarManageCounts();

        if (driveViewTab === 'trash') {
            renderTrashWorkspace(navigateToFolder);
            return;
        }

        if ($('driveDropBoxBtn')) $('driveDropBoxBtn').hidden = false;
        if ($('driveDownloadCurrentBtn')) $('driveDownloadCurrentBtn').hidden = false;
        if ($('driveViewToggle')) $('driveViewToggle').hidden = false;
        if ($('driveFilterBar')) $('driveFilterBar').hidden = false;
        if ($('trashToolbar')) $('trashToolbar').hidden = true;
        if ($('trashNoticeBar')) $('trashNoticeBar').hidden = true;

        renderBreadcrumbDOM($('driveBreadcrumb'), driveNodes, driveFolderId, navigateToFolder);
        renderRecentSection();

        const isGrid = driveViewMode === 'grid';
        const surfaceEl = $('driveSurface');
        const listHeadEl = $('driveListHead');
        const listEl = $('driveList');
        if (surfaceEl) {
            surfaceEl.classList.toggle('is-grid-view', isGrid);
            surfaceEl.classList.toggle('is-list-view', !isGrid);
        }
        if (listHeadEl) listHeadEl.hidden = isGrid;
        listEl.classList.toggle('is-grid-view', isGrid);
        listEl.classList.toggle('is-list-view', !isGrid);
        if ($('viewGridBtn')) {
            $('viewGridBtn').classList.toggle('is-active', isGrid);
            $('viewGridBtn').setAttribute('aria-pressed', isGrid ? 'true' : 'false');
        }
        if ($('viewListBtn')) {
            $('viewListBtn').classList.toggle('is-active', !isGrid);
            $('viewListBtn').setAttribute('aria-pressed', !isGrid ? 'true' : 'false');
        }
        if ($('driveSearchClearBtn')) {
            $('driveSearchClearBtn').hidden = driveSearchQuery.length === 0;
        }

        listEl.textContent = '';

        const trimmedQuery = driveSearchQuery.trim();
        const isSearchMode = trimmedQuery !== '' || driveTypeFilter !== 'all';

        const entries = isSearchMode
            ? ZKSearch.searchDriveNodes(driveNodes, trimmedQuery, {
                typeFilter: driveTypeFilter,
                getFolderPath: (fid) => getFolderPathString(driveNodes, fid),
                accessMap: recentAccessMap
            })
            : sortDriveItems(driveNodes.filter((n) => (n.parentId || ROOT_ID) === driveFolderId)).map((node) => ({
                node,
                score: 0,
                matchKind: 'browse',
                matchRanges: [],
                folderPath: ''
            }));

        const summaryEl = $('searchResultSummary');
        if (summaryEl) {
            if (isSearchMode) {
                summaryEl.hidden = false;
                summaryEl.textContent = trimmedQuery
                    ? ('Tìm thấy ' + entries.length + ' kết quả (Fuzzy + Damerau–Levenshtein)')
                    : ('Đang lọc: ' + entries.length + ' mục');
            } else {
                summaryEl.hidden = true;
                summaryEl.textContent = '';
            }
        }

        const visibleItems = entries.map((e) => e.node);
        lastVisibleDriveItems = visibleItems;
        visiblePreviewableItems = visibleItems.filter((n) => getPreviewKind(n) !== null);
        updateBatchSelectionUI(visibleItems);

        if (entries.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'drive-empty';
            empty.textContent = isSearchMode
                ? 'Không tìm thấy tệp hay thư mục nào phù hợp với bộ lọc hiện tại.'
                : 'Thư mục này đang trống — tạo thư mục mới, tạo tệp .txt hoặc tải tệp từ thanh bên trái.';
            listEl.appendChild(empty);
            return;
        }

        if (!isGrid) {
            for (const entry of entries) {
                listEl.appendChild(createDriveItemElement(entry, false, isSearchMode, navigateToFolder, visibleItems));
            }
            return;
        }

        const folderEntries = entries.filter((e) => e.node.type === 'folder');
        const fileEntries = entries.filter((e) => e.node.type === 'file');

        if (folderEntries.length > 0) {
            const group = document.createElement('div');
            group.className = 'drive-group';
            const title = document.createElement('div');
            title.className = 'drive-group-title';
            title.textContent = 'Thư mục (' + folderEntries.length + ')';
            const grid = document.createElement('div');
            grid.className = 'drive-grid-folders';
            for (const entry of folderEntries) {
                grid.appendChild(createDriveItemElement(entry, true, isSearchMode, navigateToFolder, visibleItems));
            }
            group.appendChild(title);
            group.appendChild(grid);
            listEl.appendChild(group);
        }

        if (fileEntries.length > 0) {
            const group = document.createElement('div');
            group.className = 'drive-group';
            const title = document.createElement('div');
            title.className = 'drive-group-title';
            title.textContent = 'Tệp tin (' + fileEntries.length + ')';
            const grid = document.createElement('div');
            grid.className = 'drive-grid-files';
            for (const entry of fileEntries) {
                grid.appendChild(createDriveItemElement(entry, true, isSearchMode, navigateToFolder, visibleItems));
            }
            group.appendChild(title);
            group.appendChild(grid);
            listEl.appendChild(group);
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
                const mode = b.mode === 'rw' ? 'rw' : 'ro';
                const subtree = ZKCrypto.buildFolderShareSubtree(nextNodes, b.folderId);
                const payload = {
                    kind: 'folder',
                    mode,
                    rootFolderId: subtree.rootFolderId,
                    name: subtree.name,
                    nodes: subtree.nodes,
                    updatedAt: Date.now()
                };
                if (mode === 'rw' && b.dropId) {
                    const linkedDrop = driveFolderDrops.find((d) => d && d.dropId === b.dropId);
                    if (linkedDrop) {
                        payload.drop = {
                            dropId: linkedDrop.dropId,
                            dropToken: linkedDrop.dropToken,
                            pubKey: linkedDrop.pubKey,
                            description: linkedDrop.description || ''
                        };
                    }
                }
                const sealed = await ZKCrypto.encryptShareManifest(payload, b.shareKey);

                const res = await fetch('/api/share', {
                    method: 'PUT',
                    headers: {
                        'Authorization': 'Bearer ' + activeAuthKeyB64,
                        'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                        'X-ZKV-Share-Id': b.shareId,
                        'X-ZKV-Share-Kind': 'folder'
                    },
                    body: packFramedManifest(sealed.blobIds, sealed.container)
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
        cancelRecentAccessSync();
        busy = true;
        if (!opts.silent) {
            setMsg('info', 'Đang lưu thay đổi…', { spinner: true });
        }

        try {
            const prevNodes = driveNodes;
            const prevBindings = driveFolderShares;
            const prevFileShares = driveFileShares;
            const prevDrops = driveFolderDrops;

            const validFolderIds = new Set(nextNodes.filter((n) => n.type === 'folder').map((n) => n.id));
            const validBlobIds = new Set(nextNodes.filter((n) => n.type === 'file' && n.blobId).map((n) => n.blobId));

            const rawNextBindings = Array.isArray(opts.folderShares) ? opts.folderShares : driveFolderShares;
            const nextBindings = rawNextBindings.filter((b) => validFolderIds.has(b.folderId));
            const removedBindings = prevBindings.filter((b) => !nextBindings.some((nb) => nb.shareId === b.shareId));

            const rawNextFileShares = Array.isArray(opts.fileShares) ? opts.fileShares : driveFileShares;
            const nextFileShares = rawNextFileShares.filter((s) => validBlobIds.has(s.blobId));
            const removedFileShares = prevFileShares.filter((s) => !nextFileShares.some((ns) => ns.shareId === s.shareId));

            const rawNextDrops = Array.isArray(opts.folderDrops) ? opts.folderDrops : driveFolderDrops;
            const nextDrops = rawNextDrops.filter((d) => d.folderId === ROOT_ID || validFolderIds.has(d.folderId));
            const removedDrops = prevDrops.filter((d) => !nextDrops.some((nd) => nd.dropId === d.dropId));

            const nextTrash = Array.isArray(opts.trash) ? opts.trash : driveTrash;

            if (Array.isArray(opts.touchNodeIds)) {
                for (const id of opts.touchNodeIds) {
                    recordNodeAccess(id, { skipSync: true, skipRender: true });
                }
            }
            const nextRecent = serializeRecentAccess(nextNodes);

            const sealed = await ZKCrypto.encryptDriveManifest({
                nodes: nextNodes,
                folderShares: nextBindings,
                fileShares: nextFileShares,
                folderDrops: nextDrops,
                trash: nextTrash,
                recentAccess: nextRecent
            }, activeRootKey);
            const res = await fetch('/api/secret', {
                method: 'PUT',
                headers: {
                    'Authorization': 'Bearer ' + sealed.authKeyB64,
                    'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                    'X-ZKV-If-Version': String(activeManifestVersion)
                },
                body: packFramedManifest(sealed.blobIds, sealed.container)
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
            driveFileShares = nextFileShares;
            driveFolderDrops = nextDrops;
            driveTrash = nextTrash;
            recentAccessDirty = false;
            const validFileIds = new Set(nextNodes.filter((n) => n.type === 'file').map((n) => n.id));
            for (const keyId of Array.from(recentAccessMap.keys())) {
                if (!validFileIds.has(keyId)) recentAccessMap.delete(keyId);
            }

            const allRemovedShareIds = removedBindings.map((b) => b.shareId)
                .concat(removedFileShares.map((s) => s.shareId));
            if (allRemovedShareIds.length > 0) {
                await Promise.allSettled(
                    allRemovedShareIds.map((sid) => fetch('/api/share?shareId=' + encodeURIComponent(sid), {
                        method: 'DELETE',
                        headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                    }))
                );
            }

            if (removedDrops.length > 0) {
                const removedDropIds = new Set(removedDrops.map((d) => d.dropId));
                pendingDropItems = pendingDropItems.filter((it) => !removedDropIds.has(it.dropId));
                renderDropInbox();
                await Promise.allSettled(
                    removedDrops.map((d) => fetch('/api/drop?dropId=' + encodeURIComponent(d.dropId), {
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
                setMsg('err', err.message);
            }
            return false;
        } finally {
            busy = false;
        }
    }

    async function downloadFileMetaToDisk(fileMeta, suggestedName) {
        if (busy || !activeAuthKeyB64) return;
        const targetName = suggestedName || fileMeta.name;
        let handle;
        try {
            handle = await openDiskSaveHandle(targetName);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            setMsg('err', err.message);
            return;
        }
        if (busy || !activeAuthKeyB64) return;

        busy = true;
        setProgress(0);
        setMsg('info', 'Đang tải, giải mã & ghi ra đĩa "' + targetName + '"…', { spinner: true });

        let writable = null;
        try {
            writable = await handle.createWritable();
            await downloadChunkedFileToWritable(
                fileMeta,
                activeAuthKeyB64,
                writable,
                (done, total, bytesDone, bytesTotal) => {
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    setProgress(pct);
                    setMsg(
                        'info',
                        'Đang giải mã & ghi ra đĩa "' + targetName + '" — khối ' +
                        done + '/' + total + ' (' + pct + '% · ' +
                        formatBytes(bytesDone) + ' / ' + formatBytes(bytesTotal) + ')…',
                        { spinner: true }
                    );
                }
            );
            await writable.close();
            writable = null;
            if (fileMeta && fileMeta.id) recordNodeAccess(fileMeta.id);
            setMsg('ok', 'Đã giải mã, xác thực toàn vẹn và ghi trực tiếp ra đĩa "' + targetName + '" (' + fileMeta.totalChunks + ' khối).');
        } catch (err) {
            if (writable) {
                await writable.abort().catch(() => {});
            }
            setMsg('err', err.message);
        } finally {
            busy = false;
            setProgress(null);
        }
    }

    async function downloadFileItem(item) {
        return downloadFileMetaToDisk(item, item.name);
    }

    async function streamEntriesToZipWritable(
        entries,
        authKeyB64,
        writable,
        onProgress,
        chunkUrlBuilderForFile
    ) {
        if (!window.ZKZip) {
            throw new Error('Không tải được mô-đun đóng gói ZIP.');
        }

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
        return streamEntriesToZipWritable(entries, authKeyB64, writable, onProgress, chunkUrlBuilderForFile);
    }

    async function downloadSelectedAsZip() {
        if (busy || !activeAuthKeyB64 || selectedNodeIds.size === 0 || !window.ZKZip) return;
        const entries = ZKZip.collectSelectedEntries(driveNodes, selectedNodeIds);
        if (entries.length === 0) return;

        let baseName = 'ZK-Vault-Selected';
        if (selectedNodeIds.size === 1) {
            const singleId = Array.from(selectedNodeIds)[0];
            const singleNode = driveNodes.find((n) => n.id === singleId);
            if (singleNode && singleNode.name) baseName = singleNode.name;
        }
        const zipName = baseName + '.zip';

        let handle;
        try {
            handle = await openDiskSaveHandle(zipName);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            setMsg('err', err.message);
            return;
        }
        if (busy || !activeAuthKeyB64) return;

        busy = true;
        setProgress(0);
        setMsg('info', 'Đang giải mã và đóng gói ' + selectedNodeIds.size + ' mục vào "' + zipName + '"…', { spinner: true });

        let writable = null;
        try {
            writable = await handle.createWritable();
            const res = await streamEntriesToZipWritable(
                entries,
                activeAuthKeyB64,
                writable,
                (filesDone, totalFiles, bytesDone, bytesTotal, currentName) => {
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    setProgress(pct);
                    setMsg(
                        'info',
                        'Đang đóng gói "' + zipName + '" — ' +
                        filesDone + '/' + totalFiles + ' tệp (' + currentName + ' · ' + pct + '%)…',
                        { spinner: true }
                    );
                },
                (fileNode, index) => '/api/secret/chunk?blobId=' + encodeURIComponent(fileNode.blobId) + '&index=' + index
            );
            await writable.close();
            writable = null;
            setMsg(
                'ok',
                'Đã giải mã và lưu "' + zipName + '" (' +
                res.fileCount + ' tệp · ' + formatBytes(res.zipBytes) + ') ra đĩa.'
            );
        } catch (err) {
            if (writable) {
                await writable.abort().catch(() => {});
            }
            setMsg('err', err.message);
        } finally {
            busy = false;
            setProgress(null);
        }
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
            setMsg('err', err.message);
            return;
        }
        if (busy || !activeAuthKeyB64) return;

        busy = true;
        setProgress(0);
        setMsg('info', 'Đang giải mã và đóng gói "' + zipName + '"…', { spinner: true });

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
                        'Đang đóng gói "' + zipName + '" — ' +
                        filesDone + '/' + totalFiles + ' tệp (' + currentName + ' · ' + pct + '%)…',
                        { spinner: true }
                    );
                },
                (fileNode, index) => '/api/secret/chunk?blobId=' + encodeURIComponent(fileNode.blobId) + '&index=' + index
            );
            await writable.close();
            writable = null;
            setMsg(
                'ok',
                'Đã giải mã và tải thư mục "' + zipName + '" (' +
                res.fileCount + ' tệp · ' + formatBytes(res.zipBytes) + ').'
            );
        } catch (err) {
            if (writable) {
                await writable.abort().catch(() => {});
            }
            setMsg('err', err.message);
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
        recordNodeAccess(item.id);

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

        if ($('previewShortcuts')) {
            $('previewShortcuts').textContent = kind === 'image'
                ? 'Esc đóng · ← → chuyển tệp · + - phóng to · R xoay'
                : 'Esc đóng · ← → chuyển tệp';
        }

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
            setMsg('ok', 'Đã lưu tệp đã giải mã "' + activePreviewItem.name + '" ra đĩa.');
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
            setMsg('err', err.message);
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
        closeMobileDrawer();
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
        setMsg('info', 'Đang giải mã tệp văn bản "' + item.name + '"…', { spinner: true });

        try {
            const blob = await downloadChunkedFileToBlob(item, activeAuthKeyB64, null);
            const text = await blob.text();
            editingNoteNodeId = item.id;
            $('noteEditorTitle').textContent = 'Xem / Sửa tệp văn bản';
            $('noteNameInput').value = item.name;
            $('noteContentInput').value = text;
            $('noteEditorPanel').hidden = false;
            setMsg(null);
            recordNodeAccess(item.id);
            $('noteContentInput').focus();
        } catch (err) {
            setMsg('err', err.message);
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
            return setMsg('err', err.message);
        }

        const targetNode = editingNoteNodeId
            ? driveNodes.find((n) => n.id === editingNoteNodeId)
            : null;
        const parentId = targetNode ? (targetNode.parentId || ROOT_ID) : driveFolderId;

        if (hasSiblingWithSameName(driveNodes, parentId, 'file', cleanName, targetNode ? targetNode.id : null)) {
            return setMsg('err', 'Đã có tệp cùng tên "' + cleanName + '" trong thư mục này.');
        }

        const contentBytes = new TextEncoder().encode($('noteContentInput').value);
        if (contentBytes.byteLength > maxFileBytes) {
            return setMsg('err', 'Tệp "' + cleanName + '" vượt giới hạn ' + formatBytes(maxFileBytes) + '.');
        }
        const existingBytes = computeVaultTotalBytes(driveNodes, driveTrash);
        if (existingBytes + contentBytes.byteLength > maxVaultBytes) {
            return setMsg('err', 'Tổng dung lượng kho vượt giới hạn ' + formatBytes(maxVaultBytes) + '.');
        }

        busy = true;
        $('noteSaveBtn').disabled = true;
        setMsg('info', 'Đang mã hoá tệp "' + cleanName + '"…', { spinner: true });

        try {
            const meta = await uploadBlobBytesInChunks(contentBytes, activeAuthKeyB64, null);
            const now = Date.now();
            let nextNodes;

            if (targetNode) {
                const updatedNode = ZKCrypto.pushFileVersionSnapshot(targetNode, {
                    name: cleanName,
                    mime: targetNode.mime || 'text/plain; charset=utf-8',
                    size: contentBytes.byteLength,
                    blobId: meta.blobId,
                    fileKey: meta.fileKey,
                    noncePrefix: meta.noncePrefix,
                    chunkSize: meta.chunkSize,
                    totalChunks: meta.totalChunks,
                    updatedAt: now
                });
                nextNodes = driveNodes.map((n) => (n.id === targetNode.id ? updatedNode : n));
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
            const savedVer = targetNode
                ? ((Number.isInteger(targetNode.version) && targetNode.version >= 1 ? targetNode.version : 1) + 1)
                : 1;
            const savedNodeId = targetNode ? targetNode.id : nextNodes[nextNodes.length - 1].id;
            const ok = await commitDriveNodes(
                nextNodes,
                targetNode
                    ? 'Đã lưu phiên bản v' + savedVer + ' của tệp "' + cleanName + '".'
                    : 'Đã tạo tệp "' + cleanName + '".',
                { touchNodeIds: [savedNodeId] }
            );
            if (ok) {
                closeNoteEditor();
            }
        } catch (err) {
            setMsg('err', err.message);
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

    if ($('driveSearchClearBtn')) {
        $('driveSearchClearBtn').addEventListener('click', () => {
            $('driveSearch').value = '';
            driveSearchQuery = '';
            renderDriveWorkspace();
            $('driveSearch').focus();
        });
    }

    if ($('viewGridBtn')) {
        $('viewGridBtn').addEventListener('click', () => {
            if (driveViewMode === 'grid') return;
            driveViewMode = 'grid';
            renderDriveWorkspace();
        });
    }

    if ($('viewListBtn')) {
        $('viewListBtn').addEventListener('click', () => {
            if (driveViewMode === 'list') return;
            driveViewMode = 'list';
            renderDriveWorkspace();
        });
    }

    if ($('driveFilterBar')) {
        $('driveFilterBar').addEventListener('click', (e) => {
            const btn = e.target.closest('.filter-chip');
            if (!btn || !btn.dataset.filter) return;
            driveTypeFilter = btn.dataset.filter;
            syncFilterChipUI();
            renderDriveWorkspace();
        });
    }

    document.addEventListener('keydown', (e) => {
        if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
        if ($('driveWorkspace') && $('driveWorkspace').hidden) return;
        if (hasOpenModal()) {
            return;
        }
        const tag = (document.activeElement && document.activeElement.tagName) || '';
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
        e.preventDefault();
        $('driveSearch').focus();
    });

    $('driveReloadBtn').addEventListener('click', () => {
        if (activeKeyString && !busy) openVaultByKey(activeKeyString, true);
    });

    if ($('driveDropBoxBtn')) {
        $('driveDropBoxBtn').addEventListener('click', openDropModal);
    }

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
        closeMobileDrawer();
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

    function openBatchMoveAction() {
        if (!activeRootKey || busy || selectedNodeIds.size === 0) return;
        closeNoteEditor();
        closeExpiryPanel();

        const byId = buildNodeMap(driveNodes);
        const topTargets = [];
        for (const id of selectedNodeIds) {
            const node = byId.get(id);
            if (!node) continue;
            let cur = node.parentId || ROOT_ID;
            let hasAnc = false;
            const guard = new Set([id]);
            while (cur && cur !== ROOT_ID && !guard.has(cur)) {
                if (selectedNodeIds.has(cur)) { hasAnc = true; break; }
                guard.add(cur);
                const p = byId.get(cur);
                cur = p ? (p.parentId || ROOT_ID) : ROOT_ID;
            }
            if (!hasAnc) topTargets.push(node);
        }
        if (topTargets.length === 0) return;

        pendingAction = { mode: 'batch-move', targetIds: topTargets.map((n) => n.id) };
        $('driveActionLabel').textContent = 'Chuyển ' + topTargets.length + ' mục tới:';
        $('driveActionInput').hidden = true;

        const sel = $('driveMoveSelect');
        sel.textContent = '';

        const forbidden = new Set();
        for (const t of topTargets) {
            if (t.type === 'folder') {
                for (const subId of ZKCrypto.collectSubtreeIds(driveNodes, t.id)) {
                    forbidden.add(subId);
                }
            }
        }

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
            if (c.id === driveFolderId) opt.selected = true;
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
                    return setMsg('err', 'Thư mục "' + name + '" đã tồn tại trong thư mục này.');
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
                await commitDriveNodes(nextNodes, 'Đã tạo thư mục "' + name + '".');
                return;
            }

            if (act.mode === 'rename') {
                const target = driveNodes.find((n) => n.id === act.targetId);
                if (!target) return closeInlineDriveAction();
                const newName = ZKCrypto.sanitizeNodeName($('driveActionInput').value);
                if (newName === target.name) return closeInlineDriveAction();

                if (hasSiblingWithSameName(driveNodes, target.parentId || ROOT_ID, target.type, newName, target.id)) {
                    return setMsg('err', 'Đã có mục cùng tên "' + newName + '" ở thư mục này.');
                }
                const nextNodes = driveNodes.map((n) =>
                    n.id === target.id ? { ...n, name: newName, updatedAt: Date.now() } : n
                );
                closeInlineDriveAction();
                await commitDriveNodes(nextNodes, 'Đã đổi tên thành "' + newName + '".');
                return;
            }

            if (act.mode === 'move') {
                const target = driveNodes.find((n) => n.id === act.targetId);
                if (!target) return closeInlineDriveAction();
                const destFolderId = $('driveMoveSelect').value || ROOT_ID;
                if (destFolderId === (target.parentId || ROOT_ID)) return closeInlineDriveAction();

                if (hasSiblingWithSameName(driveNodes, destFolderId, target.type, target.name, target.id)) {
                    return setMsg('err', 'Thư mục đích đã có mục trùng tên "' + target.name + '".');
                }
                const nextNodes = driveNodes.map((n) =>
                    n.id === target.id ? { ...n, parentId: destFolderId, updatedAt: Date.now() } : n
                );
                closeInlineDriveAction();
                await commitDriveNodes(nextNodes, 'Đã di chuyển "' + target.name + '".');
                return;
            }

            if (act.mode === 'batch-move') {
                const destFolderId = $('driveMoveSelect').value || ROOT_ID;
                const moveSet = new Set(act.targetIds || []);
                const working = driveNodes.map((n) => ({ ...n }));
                const now = Date.now();
                let movedCount = 0;

                for (let i = 0; i < working.length; i++) {
                    const n = working[i];
                    if (!moveSet.has(n.id)) continue;
                    if ((n.parentId || ROOT_ID) === destFolderId) continue;
                    const tempWithout = working.filter((x) => x.id !== n.id);
                    const safeName = deduplicateSiblingName(tempWithout, destFolderId, n.type, n.name);
                    working[i] = { ...n, parentId: destFolderId, name: safeName, updatedAt: now };
                    movedCount++;
                }

                closeInlineDriveAction();
                if (movedCount === 0) return;
                selectedNodeIds.clear();
                await commitDriveNodes(working, 'Đã di chuyển ' + movedCount + ' mục.');
            }
        } catch (err) {
            setMsg('err', err.message);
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
        closeVersionModal();
        closeFilePreview();
        selectedNodeIds.delete(item.id);
        const { nextNodes, nextTrash, movedNodeCount } = buildTrashEntriesForNodeIds(driveNodes, [item.id]);
        const label = item.type === 'folder'
            ? 'Đã chuyển thư mục "' + item.name + '" (' + movedNodeCount + ' mục) vào Thùng rác.'
            : 'Đã chuyển tệp "' + item.name + '" vào Thùng rác.';
        await commitDriveNodes(nextNodes, label, { trash: nextTrash });
    }

    async function moveSelectedToTrash() {
        if (!activeRootKey || busy || selectedNodeIds.size === 0) return;
        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();
        closeVersionModal();
        closeFilePreview();
        const { nextNodes, nextTrash, entryCount, movedNodeCount } = buildTrashEntriesForNodeIds(driveNodes, selectedNodeIds);
        if (entryCount === 0) return;
        selectedNodeIds.clear();
        const label = entryCount === 1
            ? 'Đã chuyển 1 mục (' + movedNodeCount + ' mục con) vào Thùng rác.'
            : 'Đã chuyển ' + entryCount + ' mục (' + movedNodeCount + ' mục tổng cộng) vào Thùng rác.';
        await commitDriveNodes(nextNodes, label, { trash: nextTrash });
    }

    if ($('driveSelectAllCb')) {
        $('driveSelectAllCb').addEventListener('change', () => {
            if (driveViewTab !== 'drive') return;
            const visibleItems = lastVisibleDriveItems.slice();
            if ($('driveSelectAllCb').checked) {
                for (const it of visibleItems) selectedNodeIds.add(it.id);
            } else {
                for (const it of visibleItems) selectedNodeIds.delete(it.id);
            }
            updateBatchSelectionUI(visibleItems);
        });
    }
    if ($('batchClearBtn')) {
        $('batchClearBtn').addEventListener('click', () => {
            selectedNodeIds.clear();
            renderDriveWorkspace();
        });
    }
    if ($('batchZipBtn')) $('batchZipBtn').addEventListener('click', downloadSelectedAsZip);
    if ($('batchMoveBtn')) $('batchMoveBtn').addEventListener('click', openBatchMoveAction);
    if ($('batchDeleteBtn')) $('batchDeleteBtn').addEventListener('click', moveSelectedToTrash);

    if ($('driveTrashNavBtn')) {
        $('driveTrashNavBtn').addEventListener('click', () => {
            if (!activeRootKey || busy) return;
            closeMobileDrawer();
            driveViewTab = driveViewTab === 'trash' ? 'drive' : 'trash';
            selectedNodeIds.clear();
            $('driveSearch').value = '';
            driveSearchQuery = '';
            closeInlineDriveAction();
            closeNoteEditor();
            closeExpiryPanel();
            closeVersionModal();
            closeFilePreview();
            renderDriveWorkspace();
        });
    }
    if ($('trashRestoreAllBtn')) {
        $('trashRestoreAllBtn').addEventListener('click', () => restoreTrashEntries(driveTrash));
    }
    if ($('trashEmptyBtn')) {
        $('trashEmptyBtn').addEventListener('click', () => {
            if (!activeRootKey || busy || driveTrash.length === 0) return;
            if (!requireTwoStepConfirm($('trashEmptyBtn'), 'Bấm lại để dọn sạch', 'Dọn thùng rác')) {
                setMsg('info', 'Bấm lại nút "Dọn thùng rác" trong 5 giây để xoá vĩnh viễn mọi mục trong Thùng rác.');
                return;
            }
            purgeTrashEntries(driveTrash.map((e) => e.id));
        });
    }

    async function uploadFilesIntoWorkspace(fileList, preserveRelativePath) {
        const files = Array.from(fileList || []);
        if (files.length === 0 || !activeRootKey || busy) return;

        if (driveViewTab === 'trash') {
            driveViewTab = 'drive';
            driveFolderId = ROOT_ID;
        }

        const existingBytes = computeVaultTotalBytes(driveNodes, driveTrash);

        let batchBytes = 0;
        for (const f of files) {
            if (f.size > maxFileBytes) {
                return setMsg('err', 'Tệp "' + f.name + '" vượt giới hạn ' + formatBytes(maxFileBytes) + '.');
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
            const nameCheckNodes = workingNodes.slice();
            const planned = [];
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

                const safeName = deduplicateSiblingName(nameCheckNodes, targetParent, 'file', rawName);
                nameCheckNodes.push({ type: 'file', parentId: targetParent, name: safeName });
                planned.push({ file: f, targetParent, safeName });
            }

            const startedAt = performance.now();
            const metas = await uploadFilesBatchInChunks(planned, activeAuthKeyB64, (prog) => {
                const pct = batchBytes > 0 ? Math.round((prog.uploadedBytes / batchBytes) * 100) : 100;
                const speed = formatTransferSpeed(prog.uploadedBytes, performance.now() - startedAt);
                setProgress(pct);
                setMsg(
                    'info',
                    'Đang mã hoá & tải lên (' +
                    prog.completedFiles + '/' + prog.totalFiles + ' tệp · ' + pct + '% · ' +
                    formatBytes(prog.uploadedBytes) + ' / ' + formatBytes(batchBytes) +
                    (speed ? ' · ' + speed : '') + ')…',
                    { spinner: true }
                );
            });

            for (let i = 0; i < planned.length; i++) {
                const { file: f, targetParent, safeName } = planned[i];
                const meta = metas[i];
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
            const addedIds = workingNodes.slice(driveNodes.length).filter((n) => n.type === 'file').map((n) => n.id);
            await commitDriveNodes(workingNodes, 'Đã tải lên ' + files.length + ' tệp.', { touchNodeIds: addedIds });
        } catch (err) {
            setMsg('err', err.message);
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
            return setMsg('err', ttlChoice.message);
        }

        busy = true;
        $('expirySaveBtn').disabled = true;
        setMsg('info', 'Đang cập nhật cấu hình tự huỷ kho…', { spinner: true });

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
            setMsg('err', err.message);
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
        if (!requireTwoStepConfirm($('delVaultBtn'), 'Bấm lại để xoá kho', 'Xoá toàn bộ kho')) {
            setMsg('info', 'Bấm lại nút "Xoá toàn bộ kho" trong 5 giây để xác nhận xoá vĩnh viễn.');
            return;
        }
        cancelRecentAccessSync();
        busy = true;
        $('delVaultBtn').disabled = true;
        setMsg('info', 'Đang xoá toàn bộ kho…', { spinner: true });

        try {
            const res = await fetch('/api/secret', {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Xoá kho thất bại (HTTP ' + res.status + ').'));
            }
            const deletedKey = activeKeyString;
            $('keyIn').value = '';
            clearActiveVaultUI();
            if (deletedKey && Array.isArray(unlockedKeyringEntries)) {
                const nextEntries = unlockedKeyringEntries.filter((x) => x.key !== deletedKey);
                if (nextEntries.length !== unlockedKeyringEntries.length) {
                    unlockedKeyringEntries = nextEntries;
                    await persistUnlockedKeyring().catch(() => {});
                }
            }
            setMsg('ok', 'Đã xoá vĩnh viễn toàn bộ kho.');
        } catch (err) {
            setMsg('err', err.message);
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
            const [res, dropRes] = await Promise.all([
                fetch(endpoint, {
                    headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                }),
                isFolder
                    ? fetch('/api/drops', { headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 } }).catch(() => null)
                    : Promise.resolve(null)
            ]);
            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || 'Không tải được danh sách chia sẻ.');
            }
            const info = await res.json();
            const serverShares = Array.isArray(info.shares) ? info.shares : [];
            let serverDrops = [];
            if (isFolder && dropRes && dropRes.ok) {
                const dropInfo = await dropRes.json().catch(() => ({}));
                serverDrops = Array.isArray(dropInfo.drops) ? dropInfo.drops : [];
            }

            if (!shareModalItem || shareModalItem.id !== item.id) return;

            let shares = serverShares;
            let standaloneDrops = [];
            const bindingById = new Map(driveFolderShares.map((b) => [b.shareId, b]));
            const fileBindingById = new Map(driveFileShares.map((s) => [s.shareId, s]));
            const linkedDropIds = new Set(driveFolderShares.filter((b) => b && b.dropId).map((b) => b.dropId));
            if (isFolder) {
                const activeServerIds = new Set(serverShares.map((s) => s.shareId));
                const localForFolder = driveFolderShares.filter((b) => b.folderId === item.id);
                const localIdsForFolder = new Set(localForFolder.map((b) => b.shareId));
                shares = serverShares.filter((s) => localIdsForFolder.has(s.shareId));

                if (dropRes && dropRes.ok) {
                    const activeDropIds = new Set(serverDrops.map((d) => d.dropId));
                    const localStandalone = driveFolderDrops.filter(
                        (d) => d && d.folderId === item.id && !linkedDropIds.has(d.dropId)
                    );
                    const localDropMap = new Map(localStandalone.map((d) => [d.dropId, d]));
                    standaloneDrops = serverDrops
                        .filter((d) => localDropMap.has(d.dropId))
                        .map((d) => ({ ...d, local: localDropMap.get(d.dropId) }));

                    const prunedDrops = driveFolderDrops.filter(
                        (d) => !d || d.folderId !== item.id || linkedDropIds.has(d.dropId) || activeDropIds.has(d.dropId)
                    );
                    if (prunedDrops.length !== driveFolderDrops.length) {
                        driveFolderDrops = prunedDrops;
                    }
                }

                // Dọn liên kết cục bộ nếu đã hết hạn trên server
                const pruned = driveFolderShares.filter((b) => b.folderId !== item.id || activeServerIds.has(b.shareId));
                if (pruned.length !== driveFolderShares.length) {
                    driveFolderShares = pruned;
                    renderDriveWorkspace();
                }
            } else {
                const activeServerFileIds = new Set(serverShares.map((s) => s.shareId));
                const prunedFiles = driveFileShares.filter((s) => s.blobId !== item.blobId || activeServerFileIds.has(s.shareId));
                if (prunedFiles.length !== driveFileShares.length) {
                    driveFileShares = prunedFiles;
                    updateSidebarManageCounts();
                }
            }

            listEl.textContent = '';
            const totalCount = shares.length + standaloneDrops.length;
            if (countEl) countEl.textContent = totalCount > 0 ? (totalCount + ' liên kết') : '';

            if (totalCount === 0) {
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

                const isRw = isFolder && sh.mode === 'rw';
                const modePill = document.createElement('span');
                modePill.className = 'share-mode-pill' + (isRw ? ' is-rw' : (isFolder ? ' is-sync' : ''));
                modePill.textContent = isFolder
                    ? (isRw ? 'Đọc & gửi thêm · Đồng bộ' : 'Chỉ đọc · Đồng bộ')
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

                const binding = isFolder ? bindingById.get(sh.shareId) : fileBindingById.get(sh.shareId);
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

            for (const dr of standaloneDrops) {
                const row = document.createElement('div');
                row.className = 'share-active-row';
                row.dataset.dropId = dr.dropId;

                const left = document.createElement('div');
                left.className = 'share-active-info';

                const modePill = document.createElement('span');
                modePill.className = 'share-mode-pill is-drop';
                modePill.textContent = 'Chỉ nhận tệp';

                const idCode = document.createElement('code');
                idCode.className = 'share-id-code';
                idCode.textContent = '#' + dr.dropId.slice(0, 10) + '…';

                const meta = document.createElement('span');
                meta.className = 'share-active-meta';
                const expInfo = formatExpiryDisplay(dr.expiresAt);
                const pendingText = dr.itemCount > 0 ? (' · ' + dr.itemCount + ' tệp chờ') : '';
                meta.textContent = expInfo.text + pendingText;
                meta.title = expInfo.title;

                left.appendChild(modePill);
                left.appendChild(idCode);
                left.appendChild(meta);

                const rowActions = document.createElement('div');
                rowActions.className = 'share-active-actions';

                if (dr.local && dr.local.dropToken) {
                    const cpBtn = document.createElement('button');
                    cpBtn.type = 'button';
                    cpBtn.className = 'row-text-btn';
                    cpBtn.textContent = 'Copy link';
                    cpBtn.addEventListener('click', async () => {
                        await copyPlainText(window.location.origin + '/#d=' + dr.local.dropToken);
                        cpBtn.textContent = 'Đã copy';
                        setTimeout(() => { cpBtn.textContent = 'Copy link'; }, 1600);
                    });
                    rowActions.appendChild(cpBtn);
                }

                const revokeBtn = document.createElement('button');
                revokeBtn.type = 'button';
                revokeBtn.className = 'row-text-btn danger revoke-drop-btn';
                revokeBtn.textContent = 'Thu hồi';
                revokeBtn.addEventListener('click', async () => {
                    await revokeDropById(dr.dropId);
                    await refreshShareList(item);
                });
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

    function applyShareFolderPermUI(perm) {
        const nextPerm = (perm === 'drop' || perm === 'rw') ? perm : 'ro';
        shareModalFolderPerm = nextPerm;
        const buttons = [
            { el: $('sharePermRoBtn'), id: 'ro' },
            { el: $('sharePermDropBtn'), id: 'drop' },
            { el: $('sharePermRwBtn'), id: 'rw' }
        ];
        for (const b of buttons) {
            if (!b.el) continue;
            const active = b.id === nextPerm;
            b.el.classList.toggle('is-active', active);
            b.el.setAttribute('aria-pressed', active ? 'true' : 'false');
        }
        const hintEl = $('shareFolderPermHint');
        if (hintEl) {
            if (nextPerm === 'drop') {
                hintEl.textContent = 'Người gửi chỉ tải tệp lên (mã hoá một chiều), không xem được tệp trong thư mục.';
            } else if (nextPerm === 'rw') {
                hintEl.textContent = 'Người nhận xem/tải tệp hiện có và gửi thêm tệp mới vào thư mục (bạn duyệt trước khi nhập kho).';
            } else {
                hintEl.textContent = 'Người nhận chỉ xem và tải tệp trong thư mục này, tự động đồng bộ.';
            }
        }
        if ($('shareFolderDropNoteRow')) {
            $('shareFolderDropNoteRow').hidden = nextPerm === 'ro';
        }
        if ($('createShareLinkBtn')) {
            $('createShareLinkBtn').textContent = nextPerm === 'drop'
                ? 'Tạo liên kết nhận tệp'
                : (nextPerm === 'rw' ? 'Tạo liên kết đọc & gửi thêm' : 'Tạo liên kết chỉ đọc');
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

        if ($('shareFolderDropDescIn')) $('shareFolderDropDescIn').value = '';
        if (isFolder) {
            const subtree = ZKCrypto.buildFolderShareSubtree(driveNodes, item.id);
            const subFolders = subtree.nodes.filter((n) => n.type === 'folder').length;
            const subFiles = subtree.nodes.filter((n) => n.type === 'file').length;
            $('shareModalTitle').textContent = 'Chia sẻ thư mục "' + item.name + '"';
            $('shareModalMeta').textContent = subFolders + ' thư mục con · ' + subFiles + ' tệp · Tự động đồng bộ khi thay đổi';
            if ($('shareListHeading')) $('shareListHeading').textContent = 'Liên kết đang hoạt động của thư mục này';
            if ($('shareFolderPermBlock')) $('shareFolderPermBlock').hidden = false;
            applyShareFolderPermUI('ro');
        } else {
            const chunksLabel = item.totalChunks > 1 ? ' · ' + item.totalChunks + ' khối' : '';
            $('shareModalTitle').textContent = 'Chia sẻ "' + item.name + '"';
            $('shareModalMeta').textContent = (item.mime || 'application/octet-stream') + ' · ' + formatBytes(item.size) + chunksLabel;
            if ($('shareListHeading')) $('shareListHeading').textContent = 'Liên kết đang hoạt động của tệp này';
            if ($('shareFolderPermBlock')) $('shareFolderPermBlock').hidden = true;
            if ($('shareFolderDropNoteRow')) $('shareFolderDropNoteRow').hidden = true;
            if ($('createShareLinkBtn')) $('createShareLinkBtn').textContent = 'Tạo liên kết chỉ đọc';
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
        const perm = isFolder ? shareModalFolderPerm : 'ro';
        const dropDesc = ($('shareFolderDropDescIn') ? $('shareFolderDropDescIn').value : '').trim().slice(0, 500);
        const btn = $('createShareLinkBtn');
        btn.disabled = true;
        btn.textContent = 'Đang tạo liên kết…';

        try {
            if (isFolder && perm === 'drop') {
                const dropToken = ZKCrypto.randomKey();
                const kp = await ZKCrypto.generateDropKeyPair();
                const createdAt = Date.now();
                const title = ('Gửi tệp vào ' + item.name).slice(0, 120);
                const sealedDrop = await ZKCrypto.encryptDropInfo({
                    title,
                    description: dropDesc,
                    pubKey: kp.pubKeyB64,
                    createdAt
                }, dropToken);

                const dropRes = await fetch('/api/drop', {
                    method: 'POST',
                    headers: {
                        'Authorization': 'Bearer ' + activeAuthKeyB64,
                        'Content-Type': 'application/octet-stream',
                        'X-ZKV-Drop-Id': sealedDrop.dropId,
                        'X-ZKV-TTL': String(ttlChoice.ttlSeconds)
                    },
                    body: sealedDrop.container
                });
                if (!dropRes.ok) {
                    const info = await dropRes.json().catch(() => ({}));
                    throw new Error(info.message || ('Không tạo được liên kết nhận tệp (HTTP ' + dropRes.status + ').'));
                }

                const nextDrops = driveFolderDrops.concat([{
                    dropId: sealedDrop.dropId,
                    folderId: item.id,
                    dropToken: sealedDrop.dropTokenB64,
                    pubKey: kp.pubKeyB64,
                    privKey: kp.privKeyB64,
                    title,
                    description: dropDesc,
                    createdAt
                }]);
                const saved = await commitDriveNodes(driveNodes, null, {
                    folderDrops: nextDrops,
                    silent: true,
                    skipFolderShareSync: true
                });
                if (!saved) {
                    await fetch('/api/drop?dropId=' + encodeURIComponent(sealedDrop.dropId), {
                        method: 'DELETE',
                        headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                    }).catch(() => {});
                    throw new Error('Không thể lưu hòm nhận tệp vào bản đồ kho (hãy bấm Làm mới).');
                }

                const dropUrl = window.location.origin + '/#d=' + sealedDrop.dropTokenB64;
                lastCreatedShareId = '';
                $('shareLinkOutput').value = dropUrl;
                $('openShareLinkBtn').href = dropUrl;
                $('shareResultBox').hidden = false;
                $('copyShareLinkBtn').textContent = 'Copy link';
                await refreshShareList(item);
                return;
            }

            const shareKey = ZKCrypto.randomKey();
            let sealed;
            let linkedDropEntry = null;
            const shareMode = (isFolder && perm === 'rw') ? 'rw' : 'ro';
            const headers = {
                'Authorization': 'Bearer ' + activeAuthKeyB64,
                'Content-Type': FRAMED_MANIFEST_CONTENT_TYPE,
                'X-ZKV-Share-Mode': shareMode,
                'X-ZKV-TTL': String(ttlChoice.ttlSeconds)
            };

            if (isFolder && shareMode === 'rw') {
                const dropToken = ZKCrypto.randomKey();
                const kp = await ZKCrypto.generateDropKeyPair();
                const createdAt = Date.now();
                const title = ('Gửi thêm vào ' + item.name).slice(0, 120);
                const sealedDrop = await ZKCrypto.encryptDropInfo({
                    title,
                    description: dropDesc,
                    pubKey: kp.pubKeyB64,
                    createdAt
                }, dropToken);
                const dropRes = await fetch('/api/drop', {
                    method: 'POST',
                    headers: {
                        'Authorization': 'Bearer ' + activeAuthKeyB64,
                        'Content-Type': 'application/octet-stream',
                        'X-ZKV-Drop-Id': sealedDrop.dropId,
                        'X-ZKV-TTL': String(ttlChoice.ttlSeconds)
                    },
                    body: sealedDrop.container
                });
                if (!dropRes.ok) {
                    const info = await dropRes.json().catch(() => ({}));
                    throw new Error(info.message || ('Không tạo được kênh gửi thêm tệp (HTTP ' + dropRes.status + ').'));
                }
                linkedDropEntry = {
                    dropId: sealedDrop.dropId,
                    folderId: item.id,
                    dropToken: sealedDrop.dropTokenB64,
                    pubKey: kp.pubKeyB64,
                    privKey: kp.privKeyB64,
                    title,
                    description: dropDesc,
                    createdAt
                };
            }

            if (isFolder) {
                const subtree = ZKCrypto.buildFolderShareSubtree(driveNodes, item.id);
                const sharePayload = {
                    kind: 'folder',
                    mode: shareMode,
                    rootFolderId: subtree.rootFolderId,
                    name: subtree.name,
                    nodes: subtree.nodes,
                    updatedAt: Date.now()
                };
                if (linkedDropEntry) {
                    sharePayload.drop = {
                        dropId: linkedDropEntry.dropId,
                        dropToken: linkedDropEntry.dropToken,
                        pubKey: linkedDropEntry.pubKey,
                        description: linkedDropEntry.description
                    };
                }
                sealed = await ZKCrypto.encryptShareManifest(sharePayload, shareKey);
                headers['X-ZKV-Share-Id'] = sealed.shareId;
                headers['X-ZKV-Share-Kind'] = 'folder';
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
            }

            const res = await fetch('/api/share', {
                method: 'POST',
                headers,
                body: packFramedManifest(sealed.blobIds, sealed.container)
            });

            if (!res.ok) {
                if (linkedDropEntry) {
                    await fetch('/api/drop?dropId=' + encodeURIComponent(linkedDropEntry.dropId), {
                        method: 'DELETE',
                        headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                    }).catch(() => {});
                }
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Không tạo được liên kết chia sẻ (HTTP ' + res.status + ').'));
            }

            if (isFolder) {
                const newBinding = {
                    shareId: sealed.shareId,
                    folderId: item.id,
                    shareKey: sealed.shareKeyB64,
                    createdAt: Date.now()
                };
                if (linkedDropEntry) {
                    newBinding.mode = 'rw';
                    newBinding.dropId = linkedDropEntry.dropId;
                }
                const nextBindings = driveFolderShares.concat([newBinding]);
                const commitOpts = {
                    folderShares: nextBindings,
                    silent: true,
                    skipFolderShareSync: true
                };
                if (linkedDropEntry) {
                    commitOpts.folderDrops = driveFolderDrops.concat([linkedDropEntry]);
                }
                const saved = await commitDriveNodes(driveNodes, null, commitOpts);
                if (!saved) {
                    await fetch('/api/share?shareId=' + encodeURIComponent(sealed.shareId), {
                        method: 'DELETE',
                        headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                    }).catch(() => {});
                    if (linkedDropEntry) {
                        await fetch('/api/drop?dropId=' + encodeURIComponent(linkedDropEntry.dropId), {
                            method: 'DELETE',
                            headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                        }).catch(() => {});
                    }
                    throw new Error('Không thể lưu tham chiếu đồng bộ vào bản đồ kho (có thể kho vừa có thay đổi khác — hãy bấm Làm mới).');
                }
            } else {
                const nextFileShares = driveFileShares.concat([{
                    shareId: sealed.shareId,
                    blobId: item.blobId,
                    nodeId: item.id,
                    shareKey: sealed.shareKeyB64,
                    createdAt: Date.now()
                }]);
                const saved = await commitDriveNodes(driveNodes, null, {
                    fileShares: nextFileShares,
                    silent: true,
                    skipFolderShareSync: true
                });
                if (!saved) {
                    await fetch('/api/share?shareId=' + encodeURIComponent(sealed.shareId), {
                        method: 'DELETE',
                        headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                    }).catch(() => {});
                    throw new Error('Không thể lưu thông tin liên kết vào bản đồ kho (hãy bấm Làm mới).');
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
            if (isFolder) {
                applyShareFolderPermUI(shareModalFolderPerm);
            } else {
                btn.textContent = 'Tạo liên kết chỉ đọc';
            }
        }
    }

    async function revokeShareById(shareId, item) {
        if (!activeAuthKeyB64) return;
        setShareModalMsg('');
        try {
            const removedBinding = (item && item.type === 'folder')
                ? driveFolderShares.find((b) => b.shareId === shareId)
                : null;
            const res = await fetch('/api/share?shareId=' + encodeURIComponent(shareId), {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok && res.status !== 404) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Thu hồi liên kết thất bại (HTTP ' + res.status + ').'));
            }
            if (removedBinding && removedBinding.dropId) {
                await fetch('/api/drop?dropId=' + encodeURIComponent(removedBinding.dropId), {
                    method: 'DELETE',
                    headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                }).catch(() => {});
                pendingDropItems = pendingDropItems.filter((it) => it.dropId !== removedBinding.dropId);
                renderDropInbox();
            }
            if (item && item.type === 'folder') {
                const nextBindings = driveFolderShares.filter((b) => b.shareId !== shareId);
                const nextDrops = (removedBinding && removedBinding.dropId)
                    ? driveFolderDrops.filter((d) => d.dropId !== removedBinding.dropId)
                    : driveFolderDrops;
                if (nextBindings.length !== driveFolderShares.length || nextDrops.length !== driveFolderDrops.length) {
                    await commitDriveNodes(driveNodes, null, {
                        folderShares: nextBindings,
                        folderDrops: nextDrops,
                        silent: true,
                        skipFolderShareSync: true
                    });
                }
            } else {
                const nextFileShares = driveFileShares.filter((s) => s.shareId !== shareId);
                if (nextFileShares.length !== driveFileShares.length) {
                    await commitDriveNodes(driveNodes, null, {
                        fileShares: nextFileShares,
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

    if ($('sharePermRoBtn')) $('sharePermRoBtn').addEventListener('click', () => applyShareFolderPermUI('ro'));
    if ($('sharePermDropBtn')) $('sharePermDropBtn').addEventListener('click', () => applyShareFolderPermUI('drop'));
    if ($('sharePermRwBtn')) $('sharePermRwBtn').addEventListener('click', () => applyShareFolderPermUI('rw'));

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
            return;
        }
        if (e.key === 'Escape' && $('shareDashboardModal') && !$('shareDashboardModal').hidden) {
            e.preventDefault();
            closeShareDashboardModal();
            return;
        }
        if (e.key === 'Escape' && $('newVaultKeyModal') && !$('newVaultKeyModal').hidden) {
            e.preventDefault();
            closeNewVaultKeyModal();
            return;
        }
        if (e.key === 'Escape' && $('saveKeyringModal') && !$('saveKeyringModal').hidden) {
            e.preventDefault();
            closeSaveKeyringModal();
            return;
        }
        if (e.key === 'Escape' && $('versionModal') && !$('versionModal').hidden) {
            e.preventDefault();
            closeVersionModal();
            return;
        }
        if (e.key === 'Escape' && $('driveWorkspace') && $('driveWorkspace').classList.contains('is-drawer-open')) {
            e.preventDefault();
            closeMobileDrawer();
        }
    });

    /* ------------------------------------------------------------------ */
    /* Trung tâm quản lý liên kết chia sẻ (#shareDashboardModal)          */
    /* ------------------------------------------------------------------ */

    function setShareDashMsg(text) {
        const el = $('shareDashMsg');
        if (!el) return;
        if (!text) {
            el.hidden = true;
            el.textContent = '';
            return;
        }
        el.hidden = false;
        el.textContent = text;
    }

    async function refreshShareDashboard() {
        const listEl = $('shareDashList');
        const countEl = $('shareDashCount');
        const revokeAllBtn = $('shareDashRevokeAllBtn');
        if (!listEl || !activeAuthKeyB64) return;

        listEl.textContent = '';
        const loading = document.createElement('div');
        loading.className = 'share-active-empty';
        loading.textContent = 'Đang tải danh sách liên kết chia sẻ…';
        listEl.appendChild(loading);
        if (countEl) countEl.textContent = '';
        if (revokeAllBtn) revokeAllBtn.disabled = true;

        try {
            const res = await fetch('/api/shares', {
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || 'Không tải được danh sách liên kết chia sẻ.');
            }
            const info = await res.json();
            const serverShares = Array.isArray(info.shares) ? info.shares : [];

            const activeServerIds = new Set(serverShares.map((s) => s.shareId));
            const prunedFolders = driveFolderShares.filter((b) => activeServerIds.has(b.shareId));
            const prunedFiles = driveFileShares.filter((s) => activeServerIds.has(s.shareId));
            if (prunedFolders.length !== driveFolderShares.length || prunedFiles.length !== driveFileShares.length) {
                driveFolderShares = prunedFolders;
                driveFileShares = prunedFiles;
                updateSidebarManageCounts();
            }

            const folderBindingById = new Map(driveFolderShares.map((b) => [b.shareId, b]));
            const fileBindingById = new Map(driveFileShares.map((s) => [s.shareId, s]));
            const nodeById = buildNodeMap(driveNodes);

            const filtered = serverShares.filter((s) => {
                if (shareDashFilter === 'file') return s.kind !== 'folder';
                if (shareDashFilter === 'folder') return s.kind === 'folder';
                return true;
            });

            if (revokeAllBtn) revokeAllBtn.disabled = serverShares.length === 0;
            if (countEl) countEl.textContent = filtered.length > 0 ? (filtered.length + ' / ' + serverShares.length + ' liên kết') : '';

            listEl.textContent = '';
            if (filtered.length === 0) {
                const empty = document.createElement('div');
                empty.className = 'share-active-empty';
                empty.textContent = serverShares.length === 0
                    ? 'Kho hiện chưa có liên kết chia sẻ nào đang hoạt động.'
                    : 'Không có liên kết chia sẻ nào thuộc nhóm lọc này.';
                listEl.appendChild(empty);
                return;
            }

            for (const sh of filtered) {
                const isFolder = sh.kind === 'folder';
                const binding = isFolder ? folderBindingById.get(sh.shareId) : fileBindingById.get(sh.shareId);
                let targetNode = null;
                if (isFolder && binding) {
                    targetNode = nodeById.get(binding.folderId) || null;
                } else if (!isFolder) {
                    targetNode = (binding && binding.nodeId ? nodeById.get(binding.nodeId) : null) ||
                        driveNodes.find((n) => n.type === 'file' && n.blobId === sh.blobId) ||
                        null;
                }

                const titleText = targetNode
                    ? targetNode.name
                    : (isFolder ? 'Thư mục chia sẻ' : ('Tệp #' + String(sh.blobId || '').slice(0, 8)));
                const parentPath = targetNode
                    ? getFolderPathString(driveNodes, targetNode.parentId || ROOT_ID)
                    : 'Không rõ vị trí';

                const row = document.createElement('div');
                row.className = 'share-active-row';
                row.dataset.shareId = sh.shareId;

                const left = document.createElement('div');
                left.className = 'share-dash-row-main';

                const top = document.createElement('div');
                top.className = 'share-dash-row-top';

                const isRw = isFolder && sh.mode === 'rw';
                const modePill = document.createElement('span');
                modePill.className = 'share-mode-pill' + (isRw ? ' is-rw' : (isFolder ? ' is-sync' : ''));
                modePill.textContent = isFolder
                    ? (isRw ? 'Thư mục · Đọc & gửi thêm' : 'Thư mục · Đồng bộ')
                    : 'Tệp · Chỉ đọc';

                const titleEl = document.createElement('span');
                titleEl.className = 'share-dash-row-title';
                titleEl.textContent = titleText;

                top.appendChild(modePill);
                top.appendChild(titleEl);

                const sub = document.createElement('div');
                sub.className = 'share-dash-row-path';
                const expInfo = formatExpiryDisplay(sh.expiresAt);
                sub.textContent =
                    parentPath + ' · ' + expInfo.text +
                    (isFolder && sh.version > 1 ? ' · v' + sh.version : '');
                sub.title = expInfo.title;

                left.appendChild(top);
                left.appendChild(sub);

                const rowActions = document.createElement('div');
                rowActions.className = 'share-active-actions';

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
                revokeBtn.className = 'row-text-btn danger dash-revoke-share-btn';
                revokeBtn.textContent = 'Thu hồi';
                revokeBtn.addEventListener('click', async () => {
                    await revokeShareFromDashboard(sh.shareId, isFolder);
                });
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

    async function revokeShareFromDashboard(shareId, isFolder) {
        if (!activeAuthKeyB64 || busy) return;
        setShareDashMsg('');
        try {
            const removedBinding = isFolder
                ? driveFolderShares.find((b) => b.shareId === shareId)
                : null;
            const res = await fetch('/api/share?shareId=' + encodeURIComponent(shareId), {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok && res.status !== 404) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Thu hồi liên kết thất bại (HTTP ' + res.status + ').'));
            }
            if (removedBinding && removedBinding.dropId) {
                await fetch('/api/drop?dropId=' + encodeURIComponent(removedBinding.dropId), {
                    method: 'DELETE',
                    headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                }).catch(() => {});
                pendingDropItems = pendingDropItems.filter((it) => it.dropId !== removedBinding.dropId);
                renderDropInbox();
            }
            const nextFolderShares = isFolder ? driveFolderShares.filter((b) => b.shareId !== shareId) : driveFolderShares;
            const nextFileShares = !isFolder ? driveFileShares.filter((s) => s.shareId !== shareId) : driveFileShares;
            const nextDrops = (removedBinding && removedBinding.dropId)
                ? driveFolderDrops.filter((d) => d.dropId !== removedBinding.dropId)
                : driveFolderDrops;
            if (nextFolderShares.length !== driveFolderShares.length ||
                nextFileShares.length !== driveFileShares.length ||
                nextDrops.length !== driveFolderDrops.length) {
                await commitDriveNodes(driveNodes, null, {
                    folderShares: nextFolderShares,
                    fileShares: nextFileShares,
                    folderDrops: nextDrops,
                    silent: true,
                    skipFolderShareSync: true
                });
            }
            await refreshShareDashboard();
        } catch (err) {
            setShareDashMsg(err.message || 'Thu hồi liên kết thất bại.');
        }
    }

    async function revokeAllSharesFromDashboard() {
        if (!activeAuthKeyB64 || busy) return;
        const btn = $('shareDashRevokeAllBtn');
        if (!requireTwoStepConfirm(btn, 'Bấm lại để thu hồi hết', 'Thu hồi tất cả')) {
            setShareDashMsg('Bấm lại "Thu hồi tất cả" trong 5 giây để xác nhận vô hiệu hoá toàn bộ liên kết.');
            return;
        }
        setShareDashMsg('');
        if (btn) btn.disabled = true;

        try {
            const linkedDropIds = new Set(driveFolderShares.filter((b) => b && b.dropId).map((b) => b.dropId));
            const res = await fetch('/api/shares', {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Thu hồi tất cả thất bại (HTTP ' + res.status + ').'));
            }
            if (linkedDropIds.size > 0) {
                await Promise.allSettled(
                    Array.from(linkedDropIds).map((did) => fetch('/api/drop?dropId=' + encodeURIComponent(did), {
                        method: 'DELETE',
                        headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                    }))
                );
                pendingDropItems = pendingDropItems.filter((it) => !linkedDropIds.has(it.dropId));
                renderDropInbox();
            }
            if (driveFolderShares.length > 0 || driveFileShares.length > 0 || linkedDropIds.size > 0) {
                const nextDrops = driveFolderDrops.filter((d) => !d || !linkedDropIds.has(d.dropId));
                await commitDriveNodes(driveNodes, null, {
                    folderShares: [],
                    fileShares: [],
                    folderDrops: nextDrops,
                    silent: true,
                    skipFolderShareSync: true
                });
            }
            await refreshShareDashboard();
        } catch (err) {
            setShareDashMsg(err.message || 'Thu hồi tất cả liên kết thất bại.');
            if (btn) btn.disabled = false;
        }
    }

    function openShareDashboardModal() {
        if (!activeAuthKeyB64 || !activeRootKey || busy) return;
        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();
        closeShareModal();
        closeDropModal();
        closeVersionModal();

        const badgeEl = $('shareDashIconBadge');
        if (badgeEl) {
            badgeEl.textContent = '';
            badgeEl.appendChild(createSvgIcon('folder', 17));
        }

        shareDashFilter = 'all';
        document.querySelectorAll('.share-dash-tab').forEach((tab) => {
            tab.classList.toggle('is-active', tab.dataset.filter === 'all');
        });
        setShareDashMsg('');

        $('shareDashboardModal').hidden = false;
        syncBodyModalClass();
        refreshShareDashboard();
    }

    if ($('driveShareDashBtn')) {
        $('driveShareDashBtn').addEventListener('click', () => {
            closeMobileDrawer();
            openShareDashboardModal();
        });
    }
    if ($('shareDashCloseBtn')) $('shareDashCloseBtn').addEventListener('click', closeShareDashboardModal);
    if ($('shareDashBackdrop')) $('shareDashBackdrop').addEventListener('click', closeShareDashboardModal);
    if ($('shareDashRevokeAllBtn')) $('shareDashRevokeAllBtn').addEventListener('click', revokeAllSharesFromDashboard);
    document.querySelectorAll('.share-dash-tab').forEach((tab) => {
        tab.addEventListener('click', () => {
            shareDashFilter = tab.dataset.filter || 'all';
            document.querySelectorAll('.share-dash-tab').forEach((t) => {
                t.classList.toggle('is-active', t === tab);
            });
            refreshShareDashboard();
        });
    });

    /* ------------------------------------------------------------------ */
    /* Lịch sử phiên bản tệp & So sánh khác biệt LCS (Version & Diff)     */
    /* ------------------------------------------------------------------ */

    function buildVersionDownloadName(fileName, versionNum, isCurrent) {
        if (isCurrent) return fileName;
        const dot = fileName.lastIndexOf('.');
        if (dot > 0) {
            return fileName.slice(0, dot) + '-v' + versionNum + fileName.slice(dot);
        }
        return fileName + '-v' + versionNum;
    }

    function getVersionEntriesForNode(node) {
        if (!node || node.type !== 'file') return [];
        const currentVer = Number.isInteger(node.version) && node.version >= 1 ? node.version : 1;
        const currentEntry = {
            isCurrent: true,
            version: currentVer,
            name: node.name,
            mime: node.mime,
            size: Number(node.size) || 0,
            blobId: node.blobId,
            fileKey: node.fileKey,
            noncePrefix: node.noncePrefix,
            chunkSize: node.chunkSize,
            totalChunks: node.totalChunks,
            savedAt: node.updatedAt || node.createdAt
        };
        const history = Array.isArray(node.versions)
            ? node.versions.map((v) => ({ ...v, isCurrent: false }))
            : [];
        return [currentEntry].concat(history);
    }

    function formatSizeDeltaText(deltaBytes) {
        if (deltaBytes === 0) return 'Không đổi';
        const sign = deltaBytes > 0 ? '+' : '-';
        return sign + formatBytes(Math.abs(deltaBytes));
    }

    function renderDiffCodeCell(td, cell, rowKind, side) {
        td.textContent = '';
        if (!cell) {
            td.classList.add('diff-cell-empty');
            return;
        }
        if (rowKind === 'del' || (rowKind === 'replace' && side === 'left')) {
            td.classList.add('diff-cell-del');
        } else if (rowKind === 'add' || (rowKind === 'replace' && side === 'right')) {
            td.classList.add('diff-cell-add');
        }

        if (Array.isArray(cell.segments) && cell.segments.length > 0) {
            for (const seg of cell.segments) {
                if (seg.type === 'add' || seg.type === 'del') {
                    const span = document.createElement('span');
                    span.className = seg.type === 'add' ? 'diff-tok-add' : 'diff-tok-del';
                    span.textContent = seg.text;
                    td.appendChild(span);
                } else {
                    td.appendChild(document.createTextNode(seg.text));
                }
            }
        } else {
            td.textContent = cell.text;
        }
    }

    function renderDiffResultTable(diffResult, baseLabel, targetLabel) {
        const statsEl = $('versionDiffStats');
        const tableEl = $('versionDiffTable');
        statsEl.textContent = '';
        tableEl.textContent = '';

        const stats = diffResult.stats;
        const algoLabel = stats.algorithm === 'myers'
            ? 'Myers'
            : (stats.algorithm === 'lcs-dp' ? 'LCS DP' : 'Trivial');

        const pills = [
            { text: '+' + stats.added + ' thêm', cls: 'diff-stat-pill is-add' },
            { text: '-' + stats.removed + ' xoá', cls: 'diff-stat-pill is-del' },
            { text: stats.unchanged + ' giữ nguyên', cls: 'diff-stat-pill' },
            { text: 'Tương đồng ' + stats.similarityPercent + '%', cls: 'diff-stat-pill is-sim' },
            { text: 'Thuật toán: ' + algoLabel, cls: 'diff-stat-pill' }
        ];
        for (const p of pills) {
            const span = document.createElement('span');
            span.className = p.cls;
            span.textContent = p.text;
            statsEl.appendChild(span);
        }

        const thead = document.createElement('thead');
        const headRow = document.createElement('tr');
        const ths = [
            { text: '#', cls: 'diff-col-num' },
            { text: 'Bản A (' + baseLabel + ')', cls: 'diff-col-code' },
            { text: '#', cls: 'diff-col-num' },
            { text: 'Bản B (' + targetLabel + ')', cls: 'diff-col-code' }
        ];
        for (const h of ths) {
            const th = document.createElement('th');
            th.className = h.cls;
            th.textContent = h.text;
            headRow.appendChild(th);
        }
        thead.appendChild(headRow);
        tableEl.appendChild(thead);

        const tbody = document.createElement('tbody');
        if (diffResult.rows.length === 0) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 4;
            td.className = 'diff-empty-note';
            td.textContent = 'Cả hai phiên bản đều không có nội dung.';
            tr.appendChild(td);
            tbody.appendChild(tr);
            tableEl.appendChild(tbody);
            return;
        }

        for (const row of diffResult.rows) {
            const tr = document.createElement('tr');

            const tdNumL = document.createElement('td');
            tdNumL.className = 'diff-line-num';
            tdNumL.textContent = row.left ? String(row.left.line) : '';

            const tdCodeL = document.createElement('td');
            tdCodeL.className = 'diff-line-code is-left';
            renderDiffCodeCell(tdCodeL, row.left, row.kind, 'left');

            const tdNumR = document.createElement('td');
            tdNumR.className = 'diff-line-num';
            tdNumR.textContent = row.right ? String(row.right.line) : '';

            const tdCodeR = document.createElement('td');
            tdCodeR.className = 'diff-line-code';
            renderDiffCodeCell(tdCodeR, row.right, row.kind, 'right');

            tr.appendChild(tdNumL);
            tr.appendChild(tdCodeL);
            tr.appendChild(tdNumR);
            tr.appendChild(tdCodeR);
            tbody.appendChild(tr);
        }
        tableEl.appendChild(tbody);
    }

    async function loadVersionPlaintext(entry) {
        if (versionDiffCache.has(entry.blobId)) {
            return versionDiffCache.get(entry.blobId);
        }
        const blob = await downloadChunkedFileToBlob(entry, activeAuthKeyB64, null);
        const text = await blob.text();
        versionDiffCache.set(entry.blobId, text);
        return text;
    }

    async function runVersionDiff() {
        const node = driveNodes.find((n) => n.id === activeVersionNodeId && n.type === 'file');
        if (!node || !isEditableTextFile(node)) return;

        const entries = getVersionEntriesForNode(node);
        const baseBlobId = $('diffBaseSelect').value;
        const targetBlobId = $('diffTargetSelect').value;
        const baseEntry = entries.find((e) => e.blobId === baseBlobId);
        const targetEntry = entries.find((e) => e.blobId === targetBlobId);
        if (!baseEntry || !targetEntry) return;

        const statusEl = $('versionDiffStatus');
        const viewportEl = $('versionDiffViewport');

        if (baseEntry.blobId === targetEntry.blobId) {
            $('versionDiffStats').textContent = '';
            $('versionDiffTable').textContent = '';
            viewportEl.hidden = true;
            statusEl.hidden = false;
            statusEl.className = 'msg info';
            statusEl.textContent = 'Hãy chọn hai phiên bản khác nhau để so sánh.';
            return;
        }

        const seq = ++versionDiffReqSeq;
        viewportEl.hidden = false;
        statusEl.hidden = false;
        statusEl.className = 'msg info';
        statusEl.textContent = 'Đang giải mã hai phiên bản và chạy thuật toán so sánh LCS…';

        try {
            const [baseText, targetText] = await Promise.all([
                loadVersionPlaintext(baseEntry),
                loadVersionPlaintext(targetEntry)
            ]);
            if (seq !== versionDiffReqSeq || activeVersionNodeId !== node.id) return;

            const result = ZKDiff.diffLines(baseText, targetText);
            const baseLabel = 'v' + baseEntry.version + (baseEntry.isCurrent ? ' Hiện tại' : '');
            const targetLabel = 'v' + targetEntry.version + (targetEntry.isCurrent ? ' Hiện tại' : '');
            renderDiffResultTable(result, baseLabel, targetLabel);
            statusEl.hidden = true;
        } catch (err) {
            if (seq !== versionDiffReqSeq) return;
            statusEl.hidden = false;
            statusEl.className = 'msg err';
            statusEl.textContent = err.message || 'Không thể so sánh hai phiên bản.';
        }
    }

    function renderVersionModal(node) {
        if (!node || node.type !== 'file') return;
        const entries = getVersionEntriesForNode(node);
        const totalHistoryBytes = entries.reduce((sum, e) => sum + (Number(e.size) || 0), 0);

        const visual = fileVisualKind(node);
        const badgeEl = $('versionModalIconBadge');
        badgeEl.className = 'drive-icon ' + visual.badge;
        badgeEl.textContent = '';
        badgeEl.appendChild(createSvgIcon(visual.icon, 17));

        $('versionModalTitle').textContent = 'Lịch sử phiên bản — ' + node.name;
        $('versionModalMeta').textContent =
            entries.length + ' phiên bản · Tổng lưu trữ ' + formatBytes(totalHistoryBytes);
        $('versionUploadIn').disabled = versionModalBusy;

        const listEl = $('versionList');
        listEl.textContent = '';

        const canDiffText = isEditableTextFile(node);

        for (let idx = 0; idx < entries.length; idx++) {
            const entry = entries[idx];
            const prevOlder = entries[idx + 1] || null;

            const row = document.createElement('div');
            row.className = 'version-row' + (entry.isCurrent ? ' is-current' : '');
            row.dataset.blobId = entry.blobId;

            const info = document.createElement('div');
            info.className = 'version-info';

            const pill = document.createElement('span');
            pill.className = 'version-pill' + (entry.isCurrent ? ' is-current' : '');
            pill.textContent = 'v' + entry.version + (entry.isCurrent ? ' · Hiện tại' : '');
            info.appendChild(pill);

            const metaText = document.createElement('span');
            metaText.className = 'version-meta-text';
            const timeStr = entry.savedAt ? new Date(entry.savedAt).toLocaleString('vi-VN') : '—';
            const chunksStr = entry.totalChunks > 1 ? ' · ' + entry.totalChunks + ' khối' : '';
            metaText.textContent = timeStr + ' · ' + formatBytes(entry.size) + chunksStr;
            info.appendChild(metaText);

            if (prevOlder) {
                const deltaBytes = entry.size - prevOlder.size;
                const delta = document.createElement('span');
                delta.className = 'version-delta' + (deltaBytes > 0 ? ' is-up' : deltaBytes < 0 ? ' is-down' : '');
                delta.textContent = formatSizeDeltaText(deltaBytes);
                info.appendChild(delta);
            }

            const actions = document.createElement('div');
            actions.className = 'version-actions';

            if (canDiffText && !entry.isCurrent) {
                const diffBtn = document.createElement('button');
                diffBtn.type = 'button';
                diffBtn.className = 'btn btn-ghost btn-xs diff-version-btn';
                diffBtn.textContent = 'So sánh';
                diffBtn.addEventListener('click', () => {
                    $('diffBaseSelect').value = entry.blobId;
                    $('diffTargetSelect').value = entries[0].blobId;
                    runVersionDiff();
                });
                actions.appendChild(diffBtn);
            }

            const dlBtn = document.createElement('button');
            dlBtn.type = 'button';
            dlBtn.className = 'btn btn-ghost btn-xs download-version-btn';
            dlBtn.textContent = 'Tải về';
            dlBtn.disabled = versionModalBusy;
            dlBtn.addEventListener('click', () => {
                downloadFileMetaToDisk(
                    entry,
                    buildVersionDownloadName(node.name, entry.version, entry.isCurrent)
                );
            });
            actions.appendChild(dlBtn);

            if (!entry.isCurrent) {
                const restoreBtn = document.createElement('button');
                restoreBtn.type = 'button';
                restoreBtn.className = 'btn btn-primary btn-xs restore-version-btn';
                restoreBtn.textContent = 'Khôi phục';
                restoreBtn.disabled = versionModalBusy;
                restoreBtn.addEventListener('click', () => restoreVersionForFile(node.id, entry.blobId));
                actions.appendChild(restoreBtn);

                const delBtn = document.createElement('button');
                delBtn.type = 'button';
                delBtn.className = 'row-text-btn danger delete-version-btn';
                delBtn.textContent = 'Xoá bản';
                delBtn.disabled = versionModalBusy;
                delBtn.addEventListener('click', () => deleteVersionForFile(node.id, entry.blobId));
                actions.appendChild(delBtn);
            }

            row.appendChild(info);
            row.appendChild(actions);
            listEl.appendChild(row);
        }

        const diffSection = $('versionDiffSection');
        if (canDiffText && entries.length >= 2) {
            const prevBase = $('diffBaseSelect').value;
            const prevTarget = $('diffTargetSelect').value;
            const validIds = new Set(entries.map((e) => e.blobId));

            $('diffBaseSelect').textContent = '';
            $('diffTargetSelect').textContent = '';
            for (const e of entries) {
                const label = 'v' + e.version + (e.isCurrent ? ' (Hiện tại)' : '') + ' · ' + formatBytes(e.size);
                const optA = document.createElement('option');
                optA.value = e.blobId;
                optA.textContent = label;
                $('diffBaseSelect').appendChild(optA);

                const optB = document.createElement('option');
                optB.value = e.blobId;
                optB.textContent = label;
                $('diffTargetSelect').appendChild(optB);
            }

            $('diffBaseSelect').value = (prevBase && validIds.has(prevBase)) ? prevBase : entries[1].blobId;
            $('diffTargetSelect').value = (prevTarget && validIds.has(prevTarget)) ? prevTarget : entries[0].blobId;
            diffSection.hidden = false;
            runVersionDiff();
        } else {
            diffSection.hidden = true;
            $('versionDiffStats').textContent = '';
            $('versionDiffTable').textContent = '';
            $('versionDiffStatus').hidden = true;
        }
    }

    function openVersionModal(item) {
        if (!activeAuthKeyB64 || busy || !item || item.type !== 'file') return;
        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();
        closeShareModal();

        activeVersionNodeId = item.id;
        versionDiffCache.clear();
        setVersionModalMsg(null);
        setVersionModalProgress(null);

        $('versionModal').hidden = false;
        document.body.classList.add('modal-open');
        renderVersionModal(item);
    }

    async function uploadNewVersionForFile(file) {
        if (!file || !activeRootKey || !activeVersionNodeId || busy || versionModalBusy) return;
        const targetNode = driveNodes.find((n) => n.id === activeVersionNodeId && n.type === 'file');
        if (!targetNode) return;

        if (file.size > maxFileBytes) {
            return setVersionModalMsg('err', 'Tệp "' + file.name + '" vượt giới hạn ' + formatBytes(maxFileBytes) + '.');
        }
        const existingBytes = computeVaultTotalBytes(driveNodes, driveTrash);
        if (existingBytes + file.size > maxVaultBytes) {
            return setVersionModalMsg('err', 'Tổng dung lượng kho vượt giới hạn ' + formatBytes(maxVaultBytes) + '.');
        }

        versionModalBusy = true;
        busy = true;
        setVersionModalProgress(0);
        setVersionModalMsg('info', 'Đang mã hoá & tải lên phiên bản mới từ "' + file.name + '"…');

        try {
            let uploadedBytes = 0;
            const meta = await uploadBlobBytesInChunks(file, activeAuthKeyB64, (chunkBytes) => {
                uploadedBytes += chunkBytes;
                const pct = file.size > 0 ? Math.round((uploadedBytes / file.size) * 100) : 100;
                setVersionModalProgress(pct);
            });

            const updatedNode = ZKCrypto.pushFileVersionSnapshot(targetNode, {
                mime: file.type || targetNode.mime || 'application/octet-stream',
                size: file.size,
                blobId: meta.blobId,
                fileKey: meta.fileKey,
                noncePrefix: meta.noncePrefix,
                chunkSize: meta.chunkSize,
                totalChunks: meta.totalChunks,
                updatedAt: Date.now()
            });
            const nextNodes = driveNodes.map((n) => (n.id === targetNode.id ? updatedNode : n));

            busy = false;
            const ok = await commitDriveNodes(
                nextNodes,
                'Đã tải lên phiên bản v' + updatedNode.version + ' cho "' + targetNode.name + '".',
                { touchNodeIds: [targetNode.id] }
            );
            if (ok) {
                const fresh = driveNodes.find((n) => n.id === targetNode.id);
                if (fresh) {
                    setVersionModalMsg('ok', 'Đã lưu phiên bản v' + fresh.version + ' thành công.');
                }
            }
        } catch (err) {
            setVersionModalMsg('err', err.message || 'Tải lên phiên bản mới thất bại.');
        } finally {
            busy = false;
            versionModalBusy = false;
            setVersionModalProgress(null);
            const fresh = driveNodes.find((n) => n.id === activeVersionNodeId);
            if (fresh && !$('versionModal').hidden) renderVersionModal(fresh);
        }
    }

    async function restoreVersionForFile(nodeId, targetBlobId) {
        if (!activeRootKey || busy || versionModalBusy) return;
        const targetNode = driveNodes.find((n) => n.id === nodeId && n.type === 'file');
        if (!targetNode) return;

        versionModalBusy = true;
        setVersionModalMsg('info', 'Đang khôi phục phiên bản và lưu bản hiện tại vào lịch sử…');

        try {
            const restoredNode = ZKCrypto.restoreFileVersion(targetNode, targetBlobId, { now: Date.now() });
            const nextNodes = driveNodes.map((n) => (n.id === targetNode.id ? restoredNode : n));
            const ok = await commitDriveNodes(
                nextNodes,
                'Đã khôi phục phiên bản cho "' + targetNode.name + '" (v' + restoredNode.version + ').',
                { touchNodeIds: [targetNode.id] }
            );
            if (ok) {
                const fresh = driveNodes.find((n) => n.id === targetNode.id);
                if (fresh) {
                    setVersionModalMsg('ok', 'Đã khôi phục thành phiên bản v' + fresh.version + '.');
                }
            }
        } catch (err) {
            setVersionModalMsg('err', err.message || 'Không thể khôi phục phiên bản.');
        } finally {
            versionModalBusy = false;
            const fresh = driveNodes.find((n) => n.id === activeVersionNodeId);
            if (fresh && !$('versionModal').hidden) renderVersionModal(fresh);
        }
    }

    async function deleteVersionForFile(nodeId, targetBlobId) {
        if (!activeRootKey || busy || versionModalBusy) return;
        const targetNode = driveNodes.find((n) => n.id === nodeId && n.type === 'file');
        if (!targetNode) return;

        versionModalBusy = true;
        setVersionModalMsg('info', 'Đang xoá phiên bản lịch sử và giải phóng khối S3…');

        try {
            const cleanedNode = ZKCrypto.deleteFileVersion(targetNode, targetBlobId);
            const nextNodes = driveNodes.map((n) => (n.id === targetNode.id ? cleanedNode : n));
            const ok = await commitDriveNodes(
                nextNodes,
                'Đã xoá phiên bản lịch sử của "' + targetNode.name + '".'
            );
            if (ok) {
                versionDiffCache.delete(targetBlobId);
                const fresh = driveNodes.find((n) => n.id === targetNode.id);
                if (fresh) {
                    setVersionModalMsg('ok', 'Đã xoá phiên bản lịch sử và giải phóng dung lượng.');
                }
            }
        } catch (err) {
            setVersionModalMsg('err', err.message || 'Không thể xoá phiên bản.');
        } finally {
            versionModalBusy = false;
            const fresh = driveNodes.find((n) => n.id === activeVersionNodeId);
            if (fresh && !$('versionModal').hidden) renderVersionModal(fresh);
        }
    }

    $('versionModalCloseBtn').addEventListener('click', closeVersionModal);
    $('versionModalBackdrop').addEventListener('click', closeVersionModal);
    $('runDiffBtn').addEventListener('click', runVersionDiff);
    $('diffBaseSelect').addEventListener('change', runVersionDiff);
    $('diffTargetSelect').addEventListener('change', runVersionDiff);
    $('versionUploadIn').addEventListener('change', () => {
        const files = $('versionUploadIn').files;
        if (files && files[0]) uploadNewVersionForFile(files[0]);
        $('versionUploadIn').value = '';
    });

    /* ------------------------------------------------------------------ */
    /* Trang xem tệp chia sẻ cho người nhận (#s=<43-char-Base64URL>)       */
    /* ------------------------------------------------------------------ */

    function parseShareKeyFromHash() {
        const m = /^#s=(.+)$/.exec(window.location.hash || '');
        return m ? decodeURIComponent(m[1]).trim() : null;
    }

    function parseDropTokenFromHash() {
        const m = /^#(?:d|drop)=(.+)$/.exec(window.location.hash || '');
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
        shareFolderDropMeta = null;
        shareFolderUploading = false;
        if ($('shareFolderSearch')) $('shareFolderSearch').value = '';
        if ($('shareFolderUploadBox')) $('shareFolderUploadBox').hidden = true;
        if ($('shareFolderUploadDesc')) {
            $('shareFolderUploadDesc').hidden = true;
            $('shareFolderUploadDesc').textContent = '';
        }
        if ($('shareFolderUploadNoteIn')) $('shareFolderUploadNoteIn').value = '';
        if ($('shareFolderUploadProgress')) {
            $('shareFolderUploadProgress').hidden = true;
            $('shareFolderUploadProgress').value = 0;
        }
        if ($('shareFolderUploadMsg')) {
            $('shareFolderUploadMsg').hidden = true;
            $('shareFolderUploadMsg').textContent = '';
        }
        if ($('shareFolderSentList')) {
            $('shareFolderSentList').hidden = true;
            $('shareFolderSentList').textContent = '';
        }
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
                const verCount = Array.isArray(item.versions) ? item.versions.length + 1 : 1;
                const verTag = (item.version > 1 || verCount > 1) ? ' · v' + (item.version || 1) : '';
                sub.textContent = locPath ? (locPath + ' · ' + item.mime) : item.mime;
                metaCol.textContent = formatBytes(item.size) + chunksLabel + verTag;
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
        closeDropView();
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

                shareFolderDropMeta = null;
                if ($('shareFolderUploadBox')) $('shareFolderUploadBox').hidden = true;
                if ($('shareFolderUploadDesc')) {
                    $('shareFolderUploadDesc').hidden = true;
                    $('shareFolderUploadDesc').textContent = '';
                }
                if ($('shareFolderUploadMsg')) {
                    $('shareFolderUploadMsg').hidden = true;
                    $('shareFolderUploadMsg').textContent = '';
                }
                if ($('shareFolderUploadProgress')) $('shareFolderUploadProgress').hidden = true;

                const isRwFolder = meta.mode === 'rw' && meta.drop && meta.drop.dropToken && meta.drop.pubKey;
                if (isRwFolder) {
                    const dropDerived = await ZKCrypto.deriveDropKeys(meta.drop.dropToken);
                    if (reqId !== shareViewSeq) return;
                    shareFolderDropMeta = {
                        ...meta.drop,
                        authKeyB64: dropDerived.authKeyB64
                    };
                    $('shareViewModeBadge').textContent = 'Đọc & gửi thêm · Thư mục';
                    if ($('shareFolderUploadBox')) $('shareFolderUploadBox').hidden = false;
                    if ($('shareFolderUploadDesc') && meta.drop.description) {
                        $('shareFolderUploadDesc').textContent = meta.drop.description;
                        $('shareFolderUploadDesc').hidden = false;
                    }
                } else {
                    $('shareViewModeBadge').textContent = 'Chỉ đọc · Thư mục';
                }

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

    function setShareFolderUploadStatus(kind, text) {
        const el = $('shareFolderUploadMsg');
        if (!el) return;
        if (!kind || !text) {
            el.hidden = true;
            el.textContent = '';
            return;
        }
        el.hidden = false;
        el.className = 'msg ' + kind;
        el.textContent = text;
    }

    async function uploadFilesToSharedFolder(fileList) {
        const files = Array.from(fileList || []);
        if (files.length === 0 || !shareFolderDropMeta || shareFolderUploading) return;

        const reqId = shareViewSeq;
        const dropMeta = shareFolderDropMeta;
        const progEl = $('shareFolderUploadProgress');
        const userNote = ($('shareFolderUploadNoteIn') ? $('shareFolderUploadNoteIn').value : '').trim();
        const subPrefix = shareFolderCurrentId !== ROOT_ID
            ? ('[Thư mục con: ' + getFolderPathString(shareFolderNodes, shareFolderCurrentId) + '] ')
            : '';
        const finalNote = (subPrefix + userNote).trim().slice(0, 500);

        let batchTotalBytes = 0;
        for (const f of files) batchTotalBytes += f.size;

        shareFolderUploading = true;
        if (progEl) {
            progEl.hidden = false;
            progEl.value = 0;
        }
        setShareFolderUploadStatus('info', 'Đang mã hoá & gửi ' + files.length + ' tệp…');

        try {
            const planned = files.map((f, idx) => {
                let cleanName;
                try {
                    cleanName = ZKCrypto.sanitizeNodeName(f.name || ('tep-gui-len-' + (idx + 1)));
                } catch {
                    cleanName = 'tep-gui-len-' + (idx + 1);
                }
                return { file: f, safeName: cleanName };
            });

            const startedAt = performance.now();
            const metas = await uploadFilesBatchInChunks(
                planned,
                dropMeta.authKeyB64,
                (prog) => {
                    if (reqId !== shareViewSeq) return;
                    const pct = batchTotalBytes > 0 ? Math.round((prog.uploadedBytes / batchTotalBytes) * 100) : 100;
                    const speed = formatTransferSpeed(prog.uploadedBytes, performance.now() - startedAt);
                    if (progEl) progEl.value = Math.max(0, Math.min(100, pct));
                    setShareFolderUploadStatus(
                        'info',
                        'Đang mã hoá & gửi (' + prog.completedFiles + '/' + prog.totalFiles + ' tệp · ' + pct + '%' +
                        (speed ? ' · ' + speed : '') + ')…'
                    );
                },
                (blobId, index) => '/api/drop/chunk?blobId=' + encodeURIComponent(blobId) + '&index=' + index
            );

            if (reqId !== shareViewSeq) return;

            for (let i = 0; i < planned.length; i++) {
                const { file: f, safeName } = planned[i];
                const meta = metas[i];
                const sealedEnv = await ZKCrypto.encryptDropEnvelope({
                    name: safeName,
                    mime: f.type || 'application/octet-stream',
                    size: f.size,
                    blobId: meta.blobId,
                    fileKey: meta.fileKey,
                    noncePrefix: meta.noncePrefix,
                    chunkSize: meta.chunkSize,
                    totalChunks: meta.totalChunks,
                    note: finalNote,
                    submittedAt: Date.now()
                }, dropMeta.pubKey);

                const submitRes = await fetch('/api/drop/submit', {
                    method: 'POST',
                    headers: {
                        'Authorization': 'Bearer ' + dropMeta.authKeyB64,
                        'Content-Type': 'application/octet-stream',
                        'X-ZKV-Blob-Id': meta.blobId
                    },
                    body: sealedEnv.container
                });
                if (!submitRes.ok) {
                    const info = await submitRes.json().catch(() => ({}));
                    throw new Error(info.message || ('Gửi tệp "' + safeName + '" thất bại (HTTP ' + submitRes.status + ').'));
                }

                if ($('shareFolderSentList')) {
                    $('shareFolderSentList').hidden = false;
                    const row = document.createElement('div');
                    row.className = 'drop-sent-row';
                    const nameSpan = document.createElement('span');
                    nameSpan.className = 'drop-sent-name';
                    nameSpan.textContent = safeName;
                    const metaSpan = document.createElement('span');
                    metaSpan.className = 'drop-sent-meta';
                    metaSpan.textContent = formatBytes(f.size) + ' · Đã gửi chờ chủ kho duyệt';
                    row.appendChild(nameSpan);
                    row.appendChild(metaSpan);
                    $('shareFolderSentList').appendChild(row);
                }
            }

            setShareFolderUploadStatus('ok', 'Đã gửi ' + planned.length + ' tệp an toàn. Tệp sẽ xuất hiện sau khi chủ kho duyệt nhập.');
        } catch (err) {
            if (reqId === shareViewSeq) {
                setShareFolderUploadStatus('err', err.message || 'Gửi tệp vào thư mục thất bại.');
            }
        } finally {
            shareFolderUploading = false;
            if (progEl) progEl.hidden = true;
            if ($('shareFolderUploadIn')) $('shareFolderUploadIn').value = '';
        }
    }

    if ($('shareFolderUploadIn')) {
        $('shareFolderUploadIn').addEventListener('change', () => {
            if ($('shareFolderUploadIn').files && $('shareFolderUploadIn').files.length > 0) {
                uploadFilesToSharedFolder($('shareFolderUploadIn').files);
            }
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

    /* ------------------------------------------------------------------ */
    /* Hòm nhận tệp Zero-Knowledge — Chủ kho (#dropModal & Inbox)         */
    /* ------------------------------------------------------------------ */

    function setDropModalMsg(text) {
        const el = $('dropModalMsg');
        if (!el) return;
        if (!text) {
            el.hidden = true;
            el.textContent = '';
            return;
        }
        el.hidden = false;
        el.textContent = text;
    }

    function getDropTargetFolderLabel(folderId) {
        if (!folderId || folderId === ROOT_ID) return 'Kho gốc';
        const f = driveNodes.find((n) => n.id === folderId && n.type === 'folder');
        return f ? getFolderPathString(driveNodes, f.id) : 'Kho gốc';
    }

    function renderDropInbox() {
        const badge = $('driveDropBadge');
        const banner = $('dropInboxBanner');
        const summary = $('dropInboxSummary');
        const toggleBtn = $('dropInboxToggleBtn');
        const importAllBtn = $('dropInboxImportAllBtn');
        const panel = $('dropInboxPanel');
        const listEl = $('dropInboxList');

        const count = pendingDropItems.length;
        if (badge) {
            badge.hidden = count === 0;
            badge.textContent = String(count);
        }

        if (!banner || !panel || !listEl || count === 0 || !activeRootKey) {
            dropInboxExpanded = false;
            if (banner) banner.hidden = true;
            if (panel) panel.hidden = true;
            if (listEl) listEl.textContent = '';
            return;
        }

        const totalBytes = pendingDropItems.reduce((acc, it) => acc + it.size, 0);
        if (summary) {
            summary.textContent =
                'Có ' + count + ' tệp mới được gửi vào Hòm nhận tệp (' + formatBytes(totalBytes) + ') đang chờ nhập kho.';
        }
        if (toggleBtn) {
            toggleBtn.textContent = dropInboxExpanded ? 'Thu gọn' : 'Xem & duyệt';
        }
        if (importAllBtn) {
            importAllBtn.disabled = false;
        }

        banner.hidden = false;
        panel.hidden = !dropInboxExpanded;
        listEl.textContent = '';

        if (!dropInboxExpanded) return;

        for (const item of pendingDropItems) {
            const row = document.createElement('div');
            row.className = 'drop-inbox-row';
            row.dataset.itemId = item.itemId;

            const main = document.createElement('div');
            main.className = 'drop-inbox-row-main';

            const title = document.createElement('div');
            title.className = 'drop-inbox-row-title';
            title.textContent = item.name;

            const meta = document.createElement('div');
            meta.className = 'drop-inbox-row-meta';
            const chunksText = item.totalChunks > 1 ? (' · ' + item.totalChunks + ' khối') : '';
            meta.textContent =
                formatBytes(item.size) + chunksText +
                ' · vào "' + item.targetFolderName + '"' +
                (item.dropTitle ? ' · qua "' + item.dropTitle + '"' : '');

            main.appendChild(title);
            main.appendChild(meta);

            if (item.note) {
                const noteEl = document.createElement('div');
                noteEl.className = 'drop-inbox-row-note';
                noteEl.textContent = 'Ghi chú: ' + item.note;
                main.appendChild(noteEl);
            }

            const actions = document.createElement('div');
            actions.className = 'drop-inbox-row-actions';

            const importBtn = document.createElement('button');
            importBtn.type = 'button';
            importBtn.className = 'btn btn-primary btn-xs drop-import-one-btn';
            importBtn.textContent = 'Nhập vào kho';
            importBtn.addEventListener('click', () => importPendingDropItems([item]));

            const rejectBtn = document.createElement('button');
            rejectBtn.type = 'button';
            rejectBtn.className = 'btn btn-ghost btn-xs danger drop-reject-one-btn';
            rejectBtn.textContent = 'Từ chối';
            rejectBtn.addEventListener('click', () => rejectPendingDropItem(item));

            actions.appendChild(importBtn);
            actions.appendChild(rejectBtn);

            row.appendChild(main);
            row.appendChild(actions);
            listEl.appendChild(row);
        }
    }

    async function refreshPendingDropItems() {
        if (!activeAuthKeyB64 || !activeRootKey) {
            pendingDropItems = [];
            renderDropInbox();
            return;
        }
        if (driveFolderDrops.length === 0) {
            pendingDropItems = [];
            renderDropInbox();
            return;
        }

        const res = await fetch('/api/drop/items', {
            headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
        });
        if (!res.ok) {
            pendingDropItems = [];
            renderDropInbox();
            return;
        }

        const info = await res.json();
        const rawItems = Array.isArray(info.items) ? info.items : [];
        const dropMap = new Map(driveFolderDrops.map((d) => [d.dropId, d]));
        const existingBlobIds = new Set(driveNodes.filter((n) => n.type === 'file').map((n) => n.blobId));
        const decoded = [];

        for (const it of rawItems) {
            if (existingBlobIds.has(it.blobId)) {
                fetch('/api/drop/item?itemId=' + encodeURIComponent(it.itemId) + '&keepBlob=1', {
                    method: 'DELETE',
                    headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                }).catch(() => {});
                continue;
            }
            const binding = dropMap.get(it.dropId);
            if (!binding || !it.envelopeB64) continue;

            try {
                const envBytes = ZKCrypto.base64UrlToBytes(it.envelopeB64);
                const payload = await ZKCrypto.decryptDropEnvelope(envBytes, binding.privKey, binding.pubKey);
                if (payload.blobId !== it.blobId) continue;

                const folderExists = binding.folderId === ROOT_ID ||
                    driveNodes.some((n) => n.id === binding.folderId && n.type === 'folder');
                const resolvedFolderId = folderExists ? binding.folderId : ROOT_ID;

                decoded.push({
                    itemId: it.itemId,
                    dropId: it.dropId,
                    folderId: resolvedFolderId,
                    targetFolderName: getDropTargetFolderLabel(resolvedFolderId),
                    dropTitle: binding.title,
                    name: payload.name,
                    mime: payload.mime,
                    size: payload.size,
                    blobId: payload.blobId,
                    fileKey: payload.fileKey,
                    noncePrefix: payload.noncePrefix,
                    chunkSize: payload.chunkSize,
                    totalChunks: payload.totalChunks,
                    note: payload.note || '',
                    submittedAt: payload.submittedAt || it.createdAt || Date.now()
                });
            } catch {
                // Bỏ qua phong bì sai khoá hoặc hỏng thẻ xác thực
            }
        }

        pendingDropItems = decoded;
        renderDropInbox();
    }

    async function importPendingDropItems(itemsToImport) {
        if (!activeRootKey || !activeAuthKeyB64 || busy) return;
        const list = Array.isArray(itemsToImport) ? itemsToImport.slice() : [];
        if (list.length === 0) return;

        const existingBlobIds = new Set(driveNodes.filter((n) => n.type === 'file').map((n) => n.blobId));
        const pendingBytes = list.reduce(
            (sum, it) => sum + (existingBlobIds.has(it.blobId) ? 0 : (Number(it.size) || 0)),
            0
        );
        if (computeVaultTotalBytes(driveNodes, driveTrash) + pendingBytes > maxVaultBytes) {
            return setMsg('err', 'Tổng dung lượng kho vượt giới hạn ' + formatBytes(maxVaultBytes) + '.');
        }

        let workingNodes = driveNodes.slice();
        const now = Date.now();
        const importedIds = new Set();
        const addedNodeIds = [];

        for (const item of list) {
            if (workingNodes.some((n) => n.type === 'file' && n.blobId === item.blobId)) {
                importedIds.add(item.itemId);
                continue;
            }
            const folderExists = item.folderId === ROOT_ID ||
                workingNodes.some((n) => n.id === item.folderId && n.type === 'folder');
            const targetParentId = folderExists ? item.folderId : ROOT_ID;
            const safeName = deduplicateSiblingName(workingNodes, targetParentId, 'file', item.name);
            const newId = ZKCrypto.randomNodeId('n');

            workingNodes.push({
                id: newId,
                type: 'file',
                parentId: targetParentId,
                name: safeName,
                mime: item.mime || 'application/octet-stream',
                size: item.size,
                blobId: item.blobId,
                fileKey: item.fileKey,
                noncePrefix: item.noncePrefix,
                chunkSize: item.chunkSize,
                totalChunks: item.totalChunks,
                createdAt: now,
                updatedAt: now
            });
            addedNodeIds.push(newId);
            importedIds.add(item.itemId);
        }

        const label = list.length === 1
            ? 'Đã nhập tệp "' + list[0].name + '" từ Hòm nhận vào "' + list[0].targetFolderName + '".'
            : 'Đã nhập ' + list.length + ' tệp từ Hòm nhận vào kho.';

        const saved = await commitDriveNodes(workingNodes, label, { touchNodeIds: addedNodeIds });
        if (!saved) return;

        await Promise.allSettled(
            list.map((it) => fetch('/api/drop/item?itemId=' + encodeURIComponent(it.itemId) + '&keepBlob=1', {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            }))
        );

        pendingDropItems = pendingDropItems.filter((it) => !importedIds.has(it.itemId));
        renderDropInbox();
    }

    async function rejectPendingDropItem(item) {
        if (!activeAuthKeyB64 || !item || busy) return;
        try {
            const res = await fetch('/api/drop/item?itemId=' + encodeURIComponent(item.itemId), {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok && res.status !== 404) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Từ chối tệp thất bại (HTTP ' + res.status + ').'));
            }
            pendingDropItems = pendingDropItems.filter((it) => it.itemId !== item.itemId);
            renderDropInbox();
            setMsg('ok', 'Đã từ chối và xoá bỏ tệp "' + item.name + '" khỏi hàng đợi hòm nhận.');
        } catch (err) {
            setMsg('err', err.message);
        }
    }

    async function refreshDropList() {
        const listEl = $('dropActiveList');
        const countEl = $('dropListCount');
        if (!listEl || !activeAuthKeyB64) return;

        listEl.textContent = '';
        const loading = document.createElement('div');
        loading.className = 'share-active-empty';
        loading.textContent = 'Đang tải danh sách hòm nhận tệp…';
        listEl.appendChild(loading);
        if (countEl) countEl.textContent = '';

        try {
            const res = await fetch('/api/drops', {
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || 'Không tải được danh sách hòm nhận tệp.');
            }
            const info = await res.json();
            const serverDrops = Array.isArray(info.drops) ? info.drops : [];

            const activeServerIds = new Set(serverDrops.map((d) => d.dropId));
            const pruned = driveFolderDrops.filter((d) => activeServerIds.has(d.dropId));
            if (pruned.length !== driveFolderDrops.length) {
                driveFolderDrops = pruned;
                renderDriveWorkspace();
            }

            const bindingById = new Map(driveFolderDrops.map((d) => [d.dropId, d]));
            const visibleDrops = serverDrops.filter((d) => bindingById.has(d.dropId));

            listEl.textContent = '';
            if (countEl) countEl.textContent = visibleDrops.length > 0 ? (visibleDrops.length + ' hòm nhận') : '';

            if (visibleDrops.length === 0) {
                const empty = document.createElement('div');
                empty.className = 'share-active-empty';
                empty.textContent = 'Chưa có hòm nhận tệp nào đang hoạt động.';
                listEl.appendChild(empty);
                return;
            }

            for (const dr of visibleDrops) {
                const binding = bindingById.get(dr.dropId);
                const row = document.createElement('div');
                row.className = 'share-active-row';
                row.dataset.dropId = dr.dropId;

                const left = document.createElement('div');
                left.className = 'share-active-info';

                const modePill = document.createElement('span');
                modePill.className = 'share-mode-pill is-sync';
                modePill.textContent = 'Chỉ gửi lên';

                const titleSpan = document.createElement('strong');
                titleSpan.className = 'drop-inbox-row-title';
                titleSpan.textContent = binding.title;

                const meta = document.createElement('span');
                meta.className = 'share-active-meta';
                const expInfo = formatExpiryDisplay(dr.expiresAt);
                const folderLabel = getDropTargetFolderLabel(binding.folderId);
                meta.textContent =
                    'vào "' + folderLabel + '" · ' +
                    dr.pendingCount + ' tệp chờ · ' + expInfo.text;
                meta.title = expInfo.title;

                left.appendChild(modePill);
                left.appendChild(titleSpan);
                left.appendChild(meta);

                const rowActions = document.createElement('div');
                rowActions.className = 'share-active-actions';

                const cpBtn = document.createElement('button');
                cpBtn.type = 'button';
                cpBtn.className = 'row-text-btn';
                cpBtn.textContent = 'Copy link';
                cpBtn.addEventListener('click', async () => {
                    await copyPlainText(window.location.origin + '/#d=' + binding.dropToken);
                    cpBtn.textContent = 'Đã copy';
                    setTimeout(() => { cpBtn.textContent = 'Copy link'; }, 1600);
                });
                rowActions.appendChild(cpBtn);

                const revokeBtn = document.createElement('button');
                revokeBtn.type = 'button';
                revokeBtn.className = 'row-text-btn danger revoke-drop-btn';
                revokeBtn.textContent = 'Thu hồi';
                revokeBtn.addEventListener('click', () => revokeDropById(dr.dropId));
                rowActions.appendChild(revokeBtn);

                row.appendChild(left);
                row.appendChild(rowActions);
                listEl.appendChild(row);
            }
        } catch (err) {
            listEl.textContent = '';
            const empty = document.createElement('div');
            empty.className = 'share-active-empty';
            empty.textContent = err.message || 'Lỗi khi tải danh sách hòm nhận tệp.';
            listEl.appendChild(empty);
        }
    }

    function openDropModal() {
        if (!activeAuthKeyB64 || !activeRootKey || busy) return;
        closeInlineDriveAction();
        closeNoteEditor();
        closeExpiryPanel();
        closeShareModal();
        closeShareDashboardModal();
        closeVersionModal();

        lastCreatedDropId = '';
        const badgeEl = $('dropModalIconBadge');
        if (badgeEl) {
            badgeEl.textContent = '';
            badgeEl.appendChild(createSvgIcon('folder', 17));
        }

        const sel = $('dropTargetFolderSelect');
        if (sel) {
            sel.textContent = '';
            const candidates = [{ id: ROOT_ID, label: 'Kho gốc' }];
            for (const f of driveNodes) {
                if (f.type === 'folder') {
                    candidates.push({ id: f.id, label: getFolderPathString(driveNodes, f.id) });
                }
            }
            candidates.sort((a, b) => (a.id === ROOT_ID ? -1 : b.id === ROOT_ID ? 1 : a.label.localeCompare(b.label, 'vi')));
            for (const c of candidates) {
                const opt = document.createElement('option');
                opt.value = c.id;
                opt.textContent = c.label;
                if (c.id === driveFolderId) opt.selected = true;
                sel.appendChild(opt);
            }
        }

        const curFolderNode = driveFolderId === ROOT_ID
            ? null
            : driveNodes.find((n) => n.id === driveFolderId && n.type === 'folder');
        if ($('dropTitleInput')) {
            $('dropTitleInput').value = curFolderNode ? ('Gửi tệp vào ' + curFolderNode.name) : 'Gửi tệp vào kho';
        }
        if ($('dropDescInput')) $('dropDescInput').value = '';
        if ($('dropTtlSelect')) {
            $('dropTtlSelect').value = '0';
            syncCustomTtlVisibility($('dropTtlSelect'), $('dropTtlCustom'));
        }
        if ($('dropResultBox')) $('dropResultBox').hidden = true;
        if ($('dropLinkOutput')) $('dropLinkOutput').value = '';
        setDropModalMsg('');

        $('dropModal').hidden = false;
        syncBodyModalClass();
        refreshDropList();
    }

    async function createDropBoxLink() {
        if (!activeAuthKeyB64 || !activeRootKey || busy) return;
        setDropModalMsg('');

        const ttlChoice = readTtlPickerSeconds($('dropTtlSelect'), $('dropTtlValue'), $('dropTtlUnit'));
        if (!ttlChoice.ok) {
            return setDropModalMsg(ttlChoice.message);
        }

        const folderId = $('dropTargetFolderSelect') ? ($('dropTargetFolderSelect').value || ROOT_ID) : ROOT_ID;
        const folderLabel = getDropTargetFolderLabel(folderId);
        const rawTitle = ($('dropTitleInput') ? $('dropTitleInput').value : '').trim();
        const title = (rawTitle || ('Gửi tệp vào ' + folderLabel)).slice(0, 120);
        const description = ($('dropDescInput') ? $('dropDescInput').value : '').trim().slice(0, 500);

        const btn = $('createDropLinkBtn');
        btn.disabled = true;
        btn.textContent = 'Đang tạo hòm nhận…';

        try {
            const dropToken = ZKCrypto.randomKey();
            const kp = await ZKCrypto.generateDropKeyPair();
            const createdAt = Date.now();
            const sealed = await ZKCrypto.encryptDropInfo({
                title,
                description,
                pubKey: kp.pubKeyB64,
                createdAt
            }, dropToken);

            const res = await fetch('/api/drop', {
                method: 'POST',
                headers: {
                    'Authorization': 'Bearer ' + activeAuthKeyB64,
                    'Content-Type': 'application/octet-stream',
                    'X-ZKV-Drop-Id': sealed.dropId,
                    'X-ZKV-TTL': String(ttlChoice.ttlSeconds)
                },
                body: sealed.container
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Không tạo được hòm nhận tệp (HTTP ' + res.status + ').'));
            }

            const nextDrops = driveFolderDrops.concat([{
                dropId: sealed.dropId,
                folderId,
                dropToken: sealed.dropTokenB64,
                pubKey: kp.pubKeyB64,
                privKey: kp.privKeyB64,
                title,
                description,
                createdAt
            }]);

            const saved = await commitDriveNodes(driveNodes, null, {
                folderDrops: nextDrops,
                silent: true,
                skipFolderShareSync: true
            });
            if (!saved) {
                await fetch('/api/drop?dropId=' + encodeURIComponent(sealed.dropId), {
                    method: 'DELETE',
                    headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
                }).catch(() => {});
                throw new Error('Không thể lưu khoá giải mã hòm nhận vào Bản đồ Kho (hãy bấm Làm mới rồi thử lại).');
            }

            const dropUrl = window.location.origin + '/#d=' + sealed.dropTokenB64;
            lastCreatedDropId = sealed.dropId;
            $('dropLinkOutput').value = dropUrl;
            $('openDropLinkBtn').href = dropUrl;
            $('dropResultBox').hidden = false;
            $('copyDropLinkBtn').textContent = 'Copy link';
            await refreshDropList();
        } catch (err) {
            setDropModalMsg(err.message || 'Tạo hòm nhận tệp thất bại.');
        } finally {
            btn.disabled = false;
            btn.textContent = 'Tạo liên kết nhận tệp';
        }
    }

    async function revokeDropById(dropId) {
        if (!activeAuthKeyB64 || busy) return;
        setDropModalMsg('');
        try {
            const res = await fetch('/api/drop?dropId=' + encodeURIComponent(dropId), {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });
            if (!res.ok && res.status !== 404) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Thu hồi hòm nhận thất bại (HTTP ' + res.status + ').'));
            }
            const nextDrops = driveFolderDrops.filter((d) => d.dropId !== dropId);
            if (nextDrops.length !== driveFolderDrops.length) {
                await commitDriveNodes(driveNodes, null, {
                    folderDrops: nextDrops,
                    silent: true,
                    skipFolderShareSync: true
                });
            }
            if (dropId === lastCreatedDropId) {
                lastCreatedDropId = '';
                if ($('dropResultBox')) $('dropResultBox').hidden = true;
                if ($('dropLinkOutput')) $('dropLinkOutput').value = '';
            }
            pendingDropItems = pendingDropItems.filter((it) => it.dropId !== dropId);
            renderDropInbox();
            await refreshDropList();
        } catch (err) {
            setDropModalMsg(err.message || 'Thu hồi hòm nhận tệp thất bại.');
        }
    }

    if ($('dropInboxToggleBtn')) {
        $('dropInboxToggleBtn').addEventListener('click', () => {
            dropInboxExpanded = !dropInboxExpanded;
            renderDropInbox();
        });
    }
    if ($('dropInboxImportAllBtn')) {
        $('dropInboxImportAllBtn').addEventListener('click', () => {
            importPendingDropItems(pendingDropItems);
        });
    }
    if ($('dropTtlSelect')) {
        $('dropTtlSelect').addEventListener('change', () => {
            syncCustomTtlVisibility($('dropTtlSelect'), $('dropTtlCustom'));
            if ($('dropTtlSelect').value === 'custom') $('dropTtlValue').focus();
        });
    }
    if ($('createDropLinkBtn')) $('createDropLinkBtn').addEventListener('click', createDropBoxLink);
    if ($('dropModalCloseBtn')) $('dropModalCloseBtn').addEventListener('click', closeDropModal);
    if ($('dropModalBackdrop')) $('dropModalBackdrop').addEventListener('click', closeDropModal);
    if ($('copyDropLinkBtn')) {
        $('copyDropLinkBtn').addEventListener('click', async () => {
            const link = $('dropLinkOutput').value;
            if (!link) return;
            await copyPlainText(link);
            $('copyDropLinkBtn').textContent = 'Đã copy';
            setTimeout(() => { $('copyDropLinkBtn').textContent = 'Copy link'; }, 1600);
        });
    }
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && $('dropModal') && !$('dropModal').hidden) {
            e.preventDefault();
            closeDropModal();
        }
    });

    /* ------------------------------------------------------------------ */
    /* Trang gửi tệp vào Hòm nhận cho người ngoài (#d=<43-char-Base64URL>) */
    /* ------------------------------------------------------------------ */

    function setDropUploadStatus(kind, text) {
        const el = $('dropUploadStatus');
        if (!el) return;
        if (!kind || !text) {
            el.hidden = true;
            el.textContent = '';
            return;
        }
        el.hidden = false;
        el.className = 'msg ' + kind;
        el.textContent = text;
    }

    function updateDropHeaderMeta() {
        const metaEl = $('dropViewMeta');
        if (!metaEl) return;
        metaEl.textContent =
            'Tối đa ' + formatBytes(dropViewMaxFileBytes) + '/tệp · Còn nhận ' + dropViewRemainingItems + ' tệp';
    }

    function closeDropView() {
        dropViewSeq++;
        dropViewTokenB64 = '';
        dropViewAuthKeyB64 = '';
        dropViewPubKeyB64 = '';
        dropViewMaxFileBytes = maxFileBytes;
        dropViewRemainingItems = 0;
        dropViewUploading = false;
        if ($('dropSenderNoteInput')) $('dropSenderNoteInput').value = '';
        if ($('dropFileInput')) $('dropFileInput').value = '';
        if ($('dropSentList')) $('dropSentList').textContent = '';
        if ($('dropSentSection')) $('dropSentSection').hidden = true;
        if ($('dropUploadProgress')) $('dropUploadProgress').hidden = true;
        setDropUploadStatus('', '');
        if ($('dropStage')) $('dropStage').hidden = true;
    }

    function showDropViewError(message) {
        if ($('dropViewLoading')) $('dropViewLoading').hidden = true;
        if ($('dropViewForm')) $('dropViewForm').hidden = true;
        if ($('dropViewErrorText')) $('dropViewErrorText').textContent = message;
        if ($('dropViewError')) $('dropViewError').hidden = false;
    }

    async function openDropLinkFromHash(dropTokenB64) {
        const reqId = ++dropViewSeq;
        clearActiveVaultUI();
        closeSharedView();

        dropViewTokenB64 = dropTokenB64;
        dropViewAuthKeyB64 = '';
        dropViewPubKeyB64 = '';
        dropViewUploading = false;

        $('accessPanel').hidden = true;
        $('driveWorkspace').hidden = true;
        $('shareStage').hidden = true;
        $('dropStage').hidden = false;

        const badgeEl = $('dropViewIconBadge');
        if (badgeEl) {
            badgeEl.textContent = '';
            badgeEl.appendChild(createSvgIcon('folder', 17));
        }

        $('dropViewTitle').textContent = 'Đang mở hòm nhận tệp…';
        $('dropViewMeta').textContent = '';
        $('dropViewExpiryNote').textContent = '';
        if ($('dropViewDesc')) {
            $('dropViewDesc').textContent = '';
            $('dropViewDesc').hidden = true;
        }
        if ($('dropSentList')) $('dropSentList').textContent = '';
        if ($('dropSentSection')) $('dropSentSection').hidden = true;
        if ($('dropUploadProgress')) $('dropUploadProgress').hidden = true;
        setDropUploadStatus('', '');
        $('dropViewForm').hidden = true;
        $('dropViewError').hidden = true;
        $('dropViewLoadingText').textContent = 'Đang tải & xác thực hòm nhận tệp…';
        $('dropViewLoading').hidden = false;

        try {
            const derived = await ZKCrypto.deriveDropKeys(dropTokenB64);
            const res = await fetch('/api/drop', {
                headers: { 'Authorization': 'Bearer ' + derived.authKeyB64 }
            });
            if (reqId !== dropViewSeq) return;

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || 'Hòm nhận tệp không tồn tại, đã hết hạn hoặc bị thu hồi.');
            }

            const expHeader = Number(res.headers.get('X-ZKV-Drop-Expires') || '0');
            const maxBytesHeader = Number(res.headers.get('X-ZKV-Drop-Max-File-Bytes') || String(maxFileBytes));
            const remainingHeader = Number(res.headers.get('X-ZKV-Drop-Remaining-Items') || '0');
            const container = new Uint8Array(await res.arrayBuffer());
            if (reqId !== dropViewSeq) return;

            const info = await ZKCrypto.decryptDropInfo(container, dropTokenB64);
            if (reqId !== dropViewSeq) return;

            dropViewAuthKeyB64 = derived.authKeyB64;
            dropViewPubKeyB64 = info.pubKey;
            dropViewMaxFileBytes = Number.isFinite(maxBytesHeader) && maxBytesHeader > 0 ? maxBytesHeader : maxFileBytes;
            dropViewRemainingItems = Number.isFinite(remainingHeader) && remainingHeader >= 0 ? remainingHeader : 0;

            $('dropViewTitle').textContent = info.title;
            updateDropHeaderMeta();

            if (info.description) {
                $('dropViewDesc').textContent = info.description;
                $('dropViewDesc').hidden = false;
            }

            const expInfo = formatExpiryDisplay(expHeader);
            $('dropViewExpiryNote').textContent = expInfo.text;
            $('dropViewExpiryNote').title = expInfo.title;

            $('dropViewLoading').hidden = true;
            $('dropViewForm').hidden = false;

            if (dropViewRemainingItems <= 0) {
                setDropUploadStatus('err', 'Hòm nhận tệp này đã đầy, không thể nhận thêm tệp lúc này.');
            }
        } catch (err) {
            if (reqId !== dropViewSeq) return;
            $('dropViewTitle').textContent = 'Không thể mở hòm nhận tệp';
            showDropViewError(err.message || 'Liên kết hòm nhận tệp không hợp lệ hoặc đã hết hạn.');
        }
    }

    async function uploadFilesToDropBox(fileList) {
        const files = Array.from(fileList || []);
        if (files.length === 0 || !dropViewAuthKeyB64 || !dropViewPubKeyB64 || dropViewUploading) return;

        if (dropViewRemainingItems <= 0) {
            return setDropUploadStatus('err', 'Hòm nhận tệp đã đầy, không thể gửi thêm tệp.');
        }
        if (files.length > dropViewRemainingItems) {
            return setDropUploadStatus(
                'err',
                'Hòm nhận chỉ còn nhận tối đa ' + dropViewRemainingItems + ' tệp nữa.'
            );
        }

        let batchTotalBytes = 0;
        for (const f of files) {
            if (f.size > dropViewMaxFileBytes) {
                return setDropUploadStatus(
                    'err',
                    'Tệp "' + f.name + '" vượt giới hạn ' + formatBytes(dropViewMaxFileBytes) + '/tệp.'
                );
            }
            batchTotalBytes += f.size;
        }

        const reqId = dropViewSeq;
        const note = ($('dropSenderNoteInput') ? $('dropSenderNoteInput').value : '').trim().slice(0, 500);
        const progEl = $('dropUploadProgress');
        let uploadedBytes = 0;
        let sentCount = 0;

        dropViewUploading = true;
        if (progEl) {
            progEl.hidden = false;
            progEl.value = 0;
        }
        setDropUploadStatus('info', 'Đang mã hoá bằng khoá công khai và gửi tệp…');

        try {
            for (let i = 0; i < files.length; i++) {
                if (reqId !== dropViewSeq) return;
                const f = files[i];
                let cleanName;
                try {
                    cleanName = ZKCrypto.sanitizeNodeName(f.name || 'tep-gui-len');
                } catch {
                    cleanName = 'tep-gui-len-' + (i + 1);
                }

                const meta = await uploadBlobBytesInChunks(
                    f,
                    dropViewAuthKeyB64,
                    (chunkBytes) => {
                        uploadedBytes += chunkBytes;
                        const pct = batchTotalBytes > 0 ? Math.round((uploadedBytes / batchTotalBytes) * 100) : 100;
                        if (progEl) progEl.value = Math.max(0, Math.min(100, pct));
                        setDropUploadStatus(
                            'info',
                            'Đang mã hoá & gửi tệp ' + (i + 1) + '/' + files.length + ' (' + pct + '%)…'
                        );
                    },
                    (blobId, index) => '/api/drop/chunk?blobId=' + encodeURIComponent(blobId) + '&index=' + index
                );

                const sealedEnv = await ZKCrypto.encryptDropEnvelope({
                    name: cleanName,
                    mime: f.type || 'application/octet-stream',
                    size: f.size,
                    blobId: meta.blobId,
                    fileKey: meta.fileKey,
                    noncePrefix: meta.noncePrefix,
                    chunkSize: meta.chunkSize,
                    totalChunks: meta.totalChunks,
                    note,
                    submittedAt: Date.now()
                }, dropViewPubKeyB64);

                const submitRes = await fetch('/api/drop/submit', {
                    method: 'POST',
                    headers: {
                        'Authorization': 'Bearer ' + dropViewAuthKeyB64,
                        'Content-Type': 'application/octet-stream',
                        'X-ZKV-Blob-Id': meta.blobId
                    },
                    body: sealedEnv.container
                });
                if (!submitRes.ok) {
                    const info = await submitRes.json().catch(() => ({}));
                    throw new Error(info.message || ('Nộp tệp "' + cleanName + '" thất bại (HTTP ' + submitRes.status + ').'));
                }

                sentCount++;
                dropViewRemainingItems = Math.max(0, dropViewRemainingItems - 1);
                updateDropHeaderMeta();

                if ($('dropSentSection') && $('dropSentList')) {
                    $('dropSentSection').hidden = false;
                    const row = document.createElement('div');
                    row.className = 'drop-sent-row';
                    const nameSpan = document.createElement('span');
                    nameSpan.className = 'drop-sent-name';
                    nameSpan.textContent = cleanName;
                    const metaSpan = document.createElement('span');
                    metaSpan.className = 'drop-sent-meta';
                    metaSpan.textContent = formatBytes(f.size) + ' · Đã khoá gửi chủ kho';
                    row.appendChild(nameSpan);
                    row.appendChild(metaSpan);
                    $('dropSentList').appendChild(row);
                }
            }

            if (reqId === dropViewSeq) {
                setDropUploadStatus(
                    'ok',
                    'Đã mã hoá và gửi an toàn ' + sentCount + ' tệp vào hòm nhận. Chỉ chủ kho mới giải mã được.'
                );
            }
        } catch (err) {
            if (reqId === dropViewSeq) {
                setDropUploadStatus('err', err.message || 'Gửi tệp thất bại.');
            }
        } finally {
            dropViewUploading = false;
            if (progEl) progEl.hidden = true;
            if ($('dropFileInput')) $('dropFileInput').value = '';
        }
    }

    if ($('dropFileInput')) {
        $('dropFileInput').addEventListener('change', () => {
            if ($('dropFileInput').files && $('dropFileInput').files.length > 0) {
                uploadFilesToDropBox($('dropFileInput').files);
            }
        });
    }
    if ($('dropUploadZone')) {
        const zone = $('dropUploadZone');
        zone.addEventListener('click', (e) => {
            if (e.target && e.target.closest('label[for="dropFileInput"]')) return;
            if ($('dropFileInput')) $('dropFileInput').click();
        });
        zone.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                if ($('dropFileInput')) $('dropFileInput').click();
            }
        });
        zone.addEventListener('dragover', (e) => {
            e.preventDefault();
            zone.classList.add('is-dragover');
        });
        zone.addEventListener('dragleave', () => {
            zone.classList.remove('is-dragover');
        });
        zone.addEventListener('drop', (e) => {
            e.preventDefault();
            zone.classList.remove('is-dragover');
            if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                uploadFilesToDropBox(e.dataTransfer.files);
            }
        });
    }
    if ($('dropGoHomeBtn')) {
        $('dropGoHomeBtn').addEventListener('click', () => {
            closeDropView();
            history.replaceState(null, '', '/');
            $('accessPanel').hidden = false;
        });
    }

    window.addEventListener('hashchange', () => {
        const shareKey = parseShareKeyFromHash();
        const dropToken = parseDropTokenFromHash();
        if (shareKey) {
            openSharedLinkFromHash(shareKey);
        } else if (dropToken) {
            openDropLinkFromHash(dropToken);
        } else {
            if ($('shareStage') && !$('shareStage').hidden) closeSharedView();
            if ($('dropStage') && !$('dropStage').hidden) closeDropView();
            if ($('driveWorkspace') && $('driveWorkspace').hidden) {
                $('accessPanel').hidden = false;
            }
        }
    });

    window.addEventListener('pagehide', revokeShareViewResources);

    /* ------------------------------------------------------------------ */
    /* Khởi động                                                           */
    /* ------------------------------------------------------------------ */

    if (!window.ZKCrypto || !window.ZKKeycode) {
        setMsg('err', 'Không tải được thư viện mã hoá. Hãy tải lại trang hoặc kiểm tra kết nối HTTPS tới máy chủ.');
    } else {
        const initialShareKey = parseShareKeyFromHash();
        const initialDropToken = parseDropTokenFromHash();
        if (initialShareKey) {
            openSharedLinkFromHash(initialShareKey);
        } else if (initialDropToken) {
            openDropLinkFromHash(initialDropToken);
        } else {
            renderSavedVaultsPanel();
            const savedKey = loadSessionKey();
            if (savedKey && ZKKeycode.isValid(savedKey)) {
                lastKey = savedKey;
                $('accessPanel').hidden = true;
                openVaultByKey(savedKey, false, { restoreFolder: loadSessionFolder() });
            }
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
