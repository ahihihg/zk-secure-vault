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
    const MAX_EDITABLE_TEXT_BYTES = 2 * 1024 * 1024; // Cho phép mở xem/sửa trực tiếp tệp text ≤ 2 MB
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

    function isEditableTextFile(item) {
        if (!item || item.type !== 'file' || item.size > MAX_EDITABLE_TEXT_BYTES) return false;
        const m = String(item.mime || '').toLowerCase();
        const ext = String(item.name || '').split('.').pop().toLowerCase();
        return m.startsWith('text/') || /^(txt|md|json|csv|log|yml|yaml|xml|ini)$/.test(ext);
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
        const m = String(item.mime || '').toLowerCase();
        if (m.startsWith('image/')) return { icon: 'image', badge: 'is-file' };
        return { icon: 'file', badge: 'is-file' };
    }

    function triggerBrowserDownload(blob, filename) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename || 'file.bin';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
    }

    /* ------------------------------------------------------------------ */
    /* Tiện ích cây thư mục                                                */
    /* ------------------------------------------------------------------ */

    function buildNodeMap(nodes) {
        const map = new Map();
        for (const n of nodes) map.set(n.id, n);
        return map;
    }

    function getBreadcrumbChain(nodes, folderId) {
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
        chain.unshift({ id: ROOT_ID, name: 'Kho gốc' });
        return chain;
    }

    function getFolderPathString(nodes, folderId) {
        return getBreadcrumbChain(nodes, folderId).map((c) => c.name).join(' / ');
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

    function renderBreadcrumbDOM(navEl, nodes, activeFolderId, onNavigate) {
        navEl.textContent = '';
        const chain = getBreadcrumbChain(nodes, activeFolderId);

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
                btn.appendChild(createSvgIcon('home', 15));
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

    async function downloadChunkedFileToBlob(fileMeta, authKeyB64, onProgress) {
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
                    const url = '/api/secret/chunk?blobId=' + encodeURIComponent(fileMeta.blobId) + '&index=' + index;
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
    let driveFolderId = ROOT_ID;
    let driveSearchQuery = '';
    let pendingAction = null;     // { mode: 'mkdir'|'rename'|'move', targetId?: string }
    let editingNoteNodeId = null; // null khi tạo tệp .txt mới, hoặc id của node tệp đang sửa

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

    function clearActiveVaultUI() {
        closeInlineDriveAction();
        closeNoteEditor();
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
        driveFolderId = ROOT_ID;
        driveSearchQuery = '';
        lastKey = '';
    }

    function activateVaultSession(rootKey, authKeyB64, version, expiresAt, nodes) {
        activeRootKey = rootKey;
        activeAuthKeyB64 = authKeyB64;
        activeKeyString = ZKKeycode.encode(rootKey);
        activeManifestVersion = version || 1;
        activeExpiresAt = expiresAt || 0;
        driveNodes = nodes || [];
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
        setMsg('info', '<span class="spinner"></span>Đang sinh Master Key 256-bit và khởi tạo kho…');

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
                    'X-ZKV-Blob-Ids': sealed.blobIds.length > 0 ? sealed.blobIds.join(',') : 'none'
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
                'Đã khởi tạo kho mới thành công (' + formatBytes(info.size) + ' trên MinIO S3). ' +
                'Hãy copy và lưu giữ key bên dưới!'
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
        setProgress(null);
        setMsg('info', '<span class="spinner"></span>Đang tải bản đồ kho từ server…');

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
            activateVaultSession(rootKey, derived.authKeyB64, verHeader, expHeader, manifest.nodes);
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
        setMsg('info', 'Đã đóng kho và xoá khoá khỏi bộ nhớ tạm của trình duyệt.');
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

        if (activeExpiresAt > 0) {
            const daysLeft = Math.max(0, Math.ceil((activeExpiresAt - Date.now()) / 86400000));
            $('driveExpiry').textContent = 'Tự huỷ sau ~' + daysLeft + ' ngày không sửa';
        } else {
            $('driveExpiry').textContent = '';
        }

        if (driveFolderId !== ROOT_ID && !driveNodes.some((n) => n.id === driveFolderId && n.type === 'folder')) {
            driveFolderId = ROOT_ID;
        }

        const navigateToFolder = (id) => {
            driveFolderId = id;
            $('driveSearch').value = '';
            driveSearchQuery = '';
            closeInlineDriveAction();
            closeNoteEditor();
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
                openBtn.addEventListener('click', () => navigateToFolder(item.id));
                actions.appendChild(openBtn);
            } else {
                if (isEditableTextFile(item)) {
                    const viewBtn = document.createElement('button');
                    viewBtn.type = 'button';
                    viewBtn.className = 'ghost btn-xs';
                    viewBtn.textContent = 'Xem / Sửa';
                    viewBtn.addEventListener('click', () => openTextFileInEditor(item));
                    actions.appendChild(viewBtn);
                }

                const dlBtn = document.createElement('button');
                dlBtn.type = 'button';
                dlBtn.className = 'primary btn-xs download-item-btn';
                dlBtn.textContent = 'Tải';
                dlBtn.addEventListener('click', () => downloadFileItem(item));
                actions.appendChild(dlBtn);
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

    async function commitDriveNodes(nextNodes, okMessage) {
        if (busy || !activeRootKey) return false;
        busy = true;
        setMsg('info', '<span class="spinner"></span>Đang đồng bộ bản đồ kho mã hoá lên server…');

        try {
            const sealed = await ZKCrypto.encryptDriveManifest({ nodes: nextNodes }, activeRootKey);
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
            activeExpiresAt = info.expiresAt || activeExpiresAt;
            driveNodes = nextNodes;
            renderDriveWorkspace();
            setMsg('ok', okMessage || 'Đã cập nhật kho lưu trữ (key giữ nguyên).');
            return true;
        } catch (err) {
            setMsg('err', esc(err.message));
            return false;
        } finally {
            busy = false;
        }
    }

    async function downloadFileItem(item) {
        if (busy || !activeAuthKeyB64) return;
        busy = true;
        setProgress(0);
        setMsg('info', '<span class="spinner"></span>Đang tải &amp; giải mã "' + esc(item.name) + '"…');

        try {
            const blob = await downloadChunkedFileToBlob(
                item,
                activeAuthKeyB64,
                (done, total, bytesDone, bytesTotal) => {
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    setProgress(pct);
                    setMsg(
                        'info',
                        '<span class="spinner"></span>Đang tải &amp; giải mã "' + esc(item.name) + '" — khối ' +
                        done + '/' + total + ' (' + pct + '% · ' +
                        formatBytes(bytesDone) + ' / ' + formatBytes(bytesTotal) + ')…'
                    );
                }
            );
            triggerBrowserDownload(blob, item.name);
            setMsg('ok', 'Đã giải mã và xác thực toàn vẹn "' + esc(item.name) + '" (' + item.totalChunks + ' khối).');
        } catch (err) {
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
            setProgress(null);
        }
    }

    /* ---------------- Tạo / Xem / Sửa tệp văn bản (.txt) ngay trong Drive ---------------- */

    $('driveNewNoteBtn').addEventListener('click', () => {
        if (!activeRootKey || busy) return;
        closeInlineDriveAction();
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

    $('driveNewFolderBtn').addEventListener('click', () => {
        if (!activeRootKey || busy) return;
        closeNoteEditor();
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
        const removeIds = ZKCrypto.collectSubtreeIds(driveNodes, item.id);
        const nextNodes = driveNodes.filter((n) => !removeIds.has(n.id));
        const label = item.type === 'folder'
            ? 'Đã xoá thư mục "' + esc(item.name) + '" (' + removeIds.size + ' mục) và dọn sạch khối trên MinIO.'
            : 'Đã xoá tệp "' + esc(item.name) + '" khỏi kho.';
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
            await commitDriveNodes(workingNodes, 'Đã mã hoá và tải lên ' + files.length + ' tệp vào kho.');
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

    $('delVaultBtn').addEventListener('click', async () => {
        if (busy || !activeAuthKeyB64) return;
        busy = true;
        $('delVaultBtn').disabled = true;
        setMsg('info', '<span class="spinner"></span>Đang xoá toàn bộ kho và các khối dữ liệu khỏi server &amp; MinIO…');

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
            setMsg('ok', 'Đã xoá vĩnh viễn toàn bộ kho khỏi server và MinIO. Key này không còn mở được nữa.');
        } catch (err) {
            setMsg('err', esc(err.message));
        } finally {
            busy = false;
            $('delVaultBtn').disabled = false;
        }
    });

    /* ------------------------------------------------------------------ */
    /* Khởi động                                                           */
    /* ------------------------------------------------------------------ */

    if (!window.ZKCrypto || !window.ZKKeycode) {
        setMsg('err', 'Không tải được thư viện mã hoá. Hãy mở qua http://localhost.');
    } else {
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
            })
            .catch(() => {});
    }
})();
