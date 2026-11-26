/*
 * app.js — Giao diện ZK-Vault Drive (1 Key = 1 Kho lưu trữ đa tệp & cây thư mục lồng nhau).
 *
 * Toàn bộ khoá chỉ nằm trong biến RAM của trang này:
 * không localStorage, không cookie, không gửi key gốc hay fileKey lên server.
 *
 * Kiến trúc:
 *   - Cây thư mục & danh sách tệp nằm trong gói Drive Manifest v5 (0x05, mã hoá bằng encKey).
 *   - Mỗi tệp được cắt lát 4 MB bằng file.slice() và mã hoá riêng bằng (fileKey, blobId, noncePrefix).
 *   - Server & MinIO chỉ giữ các khối nhị phân phẳng (<id>/<blobId>/<i>.part), hoàn toàn mù cấu trúc kho.
 *   - Hỗ trợ khoá lạc quan (Optimistic Locking qua X-ZKV-Version / X-ZKV-If-Version) chống ghi đè.
 */
(function () {
    'use strict';

    const MAX_WORDS = 200;
    const ROOT_ID = ZKCrypto.DRIVE_ROOT_ID || 'root';
    let maxFileBytes = 2 * 1024 * 1024 * 1024;  // 2 GB / tệp
    let maxVaultBytes = 5 * 1024 * 1024 * 1024; // 5 GB / toàn bộ kho
    const UPLOAD_CONCURRENCY = 3;
    const DOWNLOAD_CONCURRENCY = 4;
    const MAX_CHUNK_RETRIES = 3;

    const $ = (id) => document.getElementById(id);

    /* ------------------------------------------------------------------ */
    /* Tiện ích chung                                                      */
    /* ------------------------------------------------------------------ */

    function countWords(text) {
        const t = text.trim();
        return t === '' ? 0 : t.split(/\s+/).length;
    }

    function formatBytes(bytes) {
        if (bytes < 1024) return bytes + ' byte';
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
        if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
        const gb = bytes / (1024 * 1024 * 1024);
        return (Number.isInteger(gb) ? gb : gb.toFixed(2)) + ' GB';
    }

    function setMsg(which, kind, html) {
        const el = $(which === 'send' ? 'sendMsg' : 'recvMsg');
        if (!kind) {
            el.hidden = true;
            el.innerHTML = '';
            return;
        }
        el.hidden = false;
        el.className = 'msg ' + kind;
        el.innerHTML = html;
    }

    function setProgress(which, percentOrNull) {
        const el = $(which === 'send' ? 'sendProgress' : 'recvProgress');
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

    function fileIcon(mime, name) {
        const m = String(mime || '').toLowerCase();
        const ext = String(name || '').split('.').pop().toLowerCase();
        if (m.startsWith('image/')) return '🖼️';
        if (m.startsWith('video/')) return '🎬';
        if (m.startsWith('audio/')) return '🎵';
        if (m === 'application/pdf' || ext === 'pdf') return '📕';
        if (/(zip|rar|7z|tar|gz)/.test(m) || /^(zip|rar|7z|tar|gz)$/.test(ext)) return '🗜️';
        return '📄';
    }

    function triggerBrowserDownload(blob, filename) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename || 'secret.bin';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
    }

    /* ------------------------------------------------------------------ */
    /* Tiện ích cây thư mục (dùng chung cho Cột 1 & Cột 2)                 */
    /* ------------------------------------------------------------------ */

    function buildNodeMap(nodes) {
        const map = new Map();
        for (const n of nodes) map.set(n.id, n);
        return map;
    }

    /** Trả về mảng đường dẫn từ gốc `[{ id: 'root', name: 'Kho gốc' }, ...]` tới `folderId`. */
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

    /** Chuỗi đường dẫn thư mục cha của một node (dùng khi hiển thị kết quả tìm kiếm). */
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

    /** Tránh trùng tên khi thêm nhiều tệp / thư mục tự động: tự gắn hậu tố `(1)`, `(2)` nếu trùng. */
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

    /** Đảm bảo chuỗi thư mục con theo đường dẫn tương đối (`webkitRelativePath`) tồn tại trong `nodes`. */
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
                sep.textContent = '›';
                navEl.appendChild(sep);
            }
            const btn = document.createElement('button');
            btn.type = 'button';
            const isLast = idx === chain.length - 1;
            btn.className = 'crumb-btn' + (isLast ? ' active' : '');
            btn.textContent = (idx === 0 ? '🏠 ' : '📁 ') + crumb.name;
            if (!isLast) {
                btn.addEventListener('click', () => onNavigate(crumb.id));
            }
            navEl.appendChild(btn);
        });
    }

    /* ------------------------------------------------------------------ */
    /* Truyền tải tệp lớn chia khối (Chunked Upload & Download)            */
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

    async function downloadChunkedFile(fileMeta, authKeyB64, onProgress) {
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

        return new Blob(partBlobs, { type: fileMeta.mime || fileMeta.type || 'application/octet-stream' });
    }

    /* ------------------------------------------------------------------ */
    /* CỘT 1: Tạo kho mới (Staging Drive — nhiều tệp & thư mục lồng nhau)  */
    /* ------------------------------------------------------------------ */

    let stageNodes = [];
    let stageFolderId = ROOT_ID;

    function getStageTotals() {
        let folderCount = 0;
        let fileCount = 0;
        let totalBytes = 0;
        for (const n of stageNodes) {
            if (n.type === 'folder') folderCount++;
            else {
                fileCount++;
                totalBytes += n.size;
            }
        }
        return { folderCount, fileCount, totalBytes };
    }

    function refreshCounter() {
        const words = countWords($('plain').value);
        const counter = $('counter');

        counter.textContent = words + '/' + MAX_WORDS + ' từ';
        counter.classList.toggle('over', words > MAX_WORDS);

        const hasValidContent = words > 0 || stageNodes.length > 0;
        $('send').disabled = !hasValidContent || words > MAX_WORDS;
    }

    function renderStageDrive() {
        // Nếu thư mục đang mở bị xoá, quay về gốc
        if (stageFolderId !== ROOT_ID && !stageNodes.some((n) => n.id === stageFolderId && n.type === 'folder')) {
            stageFolderId = ROOT_ID;
        }

        renderBreadcrumbDOM($('stageBreadcrumb'), stageNodes, stageFolderId, (id) => {
            stageFolderId = id;
            renderStageDrive();
        });

        const { folderCount, fileCount, totalBytes } = getStageTotals();
        if (stageNodes.length === 0) {
            $('fileMeta').hidden = true;
            $('clearFileBtn').hidden = true;
        } else {
            if (folderCount === 0 && fileCount === 1) {
                const onlyFile = stageNodes[0];
                const chunks = ZKCrypto.countChunksForSize(onlyFile.size, ZKCrypto.DEFAULT_CHUNK_BYTES);
                const chunkNote = chunks > 1 ? ' · ' + chunks + ' khối' : '';
                $('fileMeta').textContent = onlyFile.name + ' (' + formatBytes(onlyFile.size) + chunkNote + ')';
            } else {
                const parts = [];
                if (folderCount > 0) parts.push(folderCount + ' thư mục');
                if (fileCount > 0) parts.push(fileCount + ' tệp (' + formatBytes(totalBytes) + ')');
                $('fileMeta').textContent = parts.join(' · ');
            }
            $('fileMeta').hidden = false;
            $('clearFileBtn').hidden = false;
        }

        const listEl = $('stageList');
        listEl.textContent = '';

        const children = sortDriveItems(
            stageNodes.filter((n) => (n.parentId || ROOT_ID) === stageFolderId)
        );

        if (children.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'drive-empty';
            empty.textContent = stageFolderId === ROOT_ID
                ? 'Chưa có tệp hay thư mục nào (kéo-thả tệp vào đây, hoặc bấm "+ Thư mục" / "📎 Thêm tệp").'
                : 'Thư mục này đang trống — hãy thêm tệp hoặc tạo thêm thư mục con bên trong.';
            listEl.appendChild(empty);
        } else {
            for (const item of children) {
                const row = document.createElement('div');
                row.className = 'drive-row';

                const main = document.createElement('div');
                main.className = 'drive-main';

                const icon = document.createElement('span');
                icon.className = 'drive-icon';
                icon.textContent = item.type === 'folder' ? '📁' : fileIcon(item.mime, item.name);

                const titleGroup = document.createElement('div');
                titleGroup.className = 'drive-title-group';

                const nameBtn = document.createElement('button');
                nameBtn.type = 'button';
                nameBtn.className = 'drive-name-btn' + (item.type === 'folder' ? ' is-folder' : '');
                nameBtn.textContent = item.name;
                if (item.type === 'folder') {
                    nameBtn.addEventListener('click', () => {
                        stageFolderId = item.id;
                        renderStageDrive();
                    });
                }

                const sub = document.createElement('span');
                sub.className = 'drive-sub';
                if (item.type === 'folder') {
                    const directKids = stageNodes.filter((n) => n.parentId === item.id).length;
                    sub.textContent = directKids + ' mục bên trong';
                } else {
                    const chunks = ZKCrypto.countChunksForSize(item.size, ZKCrypto.DEFAULT_CHUNK_BYTES);
                    sub.textContent = formatBytes(item.size) + (chunks > 1 ? ' · ' + chunks + ' khối' : '');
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
                    openBtn.addEventListener('click', () => {
                        stageFolderId = item.id;
                        renderStageDrive();
                    });
                    actions.appendChild(openBtn);
                }

                const rmBtn = document.createElement('button');
                rmBtn.type = 'button';
                rmBtn.className = 'danger btn-xs';
                rmBtn.textContent = 'Bỏ';
                rmBtn.addEventListener('click', () => {
                    const toRemove = ZKCrypto.collectSubtreeIds(stageNodes, item.id);
                    stageNodes = stageNodes.filter((n) => !toRemove.has(n.id));
                    renderStageDrive();
                    refreshCounter();
                });
                actions.appendChild(rmBtn);

                row.appendChild(main);
                row.appendChild(actions);
                listEl.appendChild(row);
            }
        }

        refreshCounter();
    }

    function addFilesToStage(fileList, preserveRelativePath) {
        const files = Array.from(fileList || []);
        if (files.length === 0) return;

        let currentVaultBytes = getStageTotals().totalBytes;

        for (const f of files) {
            if (f.size > maxFileBytes) {
                setMsg(
                    'send',
                    'err',
                    'Tệp "' + esc(f.name) + '" vượt giới hạn ' + formatBytes(maxFileBytes) + '/tệp.'
                );
                return;
            }
            if (currentVaultBytes + f.size > maxVaultBytes) {
                setMsg(
                    'send',
                    'err',
                    'Tổng dung lượng kho vượt giới hạn ' + formatBytes(maxVaultBytes) + '.'
                );
                return;
            }
            currentVaultBytes += f.size;
        }

        const now = Date.now();
        for (const f of files) {
            let targetParent = stageFolderId;
            let rawFileName = f.name;

            if (preserveRelativePath && f.webkitRelativePath) {
                const segments = f.webkitRelativePath.split('/').filter(Boolean);
                if (segments.length > 1) {
                    targetParent = ensureRelativeFolderPath(stageNodes, stageFolderId, segments.slice(0, -1));
                    rawFileName = segments[segments.length - 1];
                }
            }

            const safeName = deduplicateSiblingName(stageNodes, targetParent, 'file', rawFileName);
            stageNodes.push({
                id: ZKCrypto.randomNodeId('n'),
                type: 'file',
                parentId: targetParent,
                name: safeName,
                mime: f.type || 'application/octet-stream',
                size: f.size,
                rawFile: f,
                createdAt: now,
                updatedAt: now
            });
        }

        setMsg('send', null);
        renderStageDrive();
    }

    $('plain').addEventListener('input', refreshCounter);

    $('stageNewFolderBtn').addEventListener('click', () => {
        $('stageFolderBar').hidden = false;
        $('stageFolderInput').value = '';
        $('stageFolderInput').focus();
    });

    $('stageFolderCancel').addEventListener('click', () => {
        $('stageFolderBar').hidden = true;
    });

    function confirmNewStageFolder() {
        try {
            const name = ZKCrypto.sanitizeNodeName($('stageFolderInput').value);
            if (hasSiblingWithSameName(stageNodes, stageFolderId, 'folder', name, null)) {
                setMsg('send', 'err', 'Thư mục "' + esc(name) + '" đã tồn tại ở cấp này.');
                return;
            }
            const now = Date.now();
            stageNodes.push({
                id: ZKCrypto.randomNodeId('f'),
                type: 'folder',
                parentId: stageFolderId,
                name,
                createdAt: now,
                updatedAt: now
            });
            $('stageFolderBar').hidden = true;
            setMsg('send', null);
            renderStageDrive();
        } catch (err) {
            setMsg('send', 'err', esc(err.message));
        }
    }

    $('stageFolderConfirm').addEventListener('click', confirmNewStageFolder);
    $('stageFolderInput').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') confirmNewStageFolder();
        if (e.key === 'Escape') $('stageFolderBar').hidden = true;
    });

    $('fileIn').addEventListener('change', () => {
        addFilesToStage($('fileIn').files, false);
        $('fileIn').value = '';
    });

    $('folderIn').addEventListener('change', () => {
        addFilesToStage($('folderIn').files, true);
        $('folderIn').value = '';
    });

    $('clearFileBtn').addEventListener('click', () => {
        stageNodes = [];
        stageFolderId = ROOT_ID;
        $('fileIn').value = '';
        $('folderIn').value = '';
        renderStageDrive();
    });

    // Kéo-thả tệp vào khung tạo kho Cột 1
    $('stageDropZone').addEventListener('dragover', (e) => {
        e.preventDefault();
        $('stageDropZone').classList.add('drag-over');
    });
    $('stageDropZone').addEventListener('dragleave', () => {
        $('stageDropZone').classList.remove('drag-over');
    });
    $('stageDropZone').addEventListener('drop', (e) => {
        e.preventDefault();
        $('stageDropZone').classList.remove('drag-over');
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            addFilesToStage(e.dataTransfer.files, false);
        }
    });

    async function createVaultFromStage(forceEmptyDrive) {
        const text = forceEmptyDrive ? '' : $('plain').value.trim();
        const words = countWords(text);

        if (!forceEmptyDrive && !text && stageNodes.length === 0) {
            return setMsg('send', 'err', 'Hãy nhập văn bản, tạo thư mục hoặc chọn tệp tin.');
        }
        if (words > MAX_WORDS) {
            return setMsg('send', 'err', 'Vượt quá ' + MAX_WORDS + ' từ.');
        }

        $('send').disabled = true;
        $('createEmptyBtn').disabled = true;
        $('keyBox').hidden = true;
        setProgress('send', null);
        setMsg('send', 'info', '<span class="spinner"></span>Đang khởi tạo khoá 256-bit trên máy bạn…');

        try {
            const rootKey = ZKCrypto.randomKey();
            let sealed;
            const postHeaders = { 'Content-Type': 'application/octet-stream' };

            if (!forceEmptyDrive && stageNodes.length === 0) {
                // Chỉ có văn bản thuần -> dùng gói v1 gọn nhẹ (tương thích ngược hoàn toàn)
                sealed = await ZKCrypto.encryptText(text, rootKey);
                postHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
                setMsg('send', 'info', '<span class="spinner"></span>Đang lưu ' +
                    formatBytes(sealed.container.length) + ' bản mã lên server…');
            } else {
                // Kho lưu trữ v5 (rỗng hoặc chứa nhiều thư mục + nhiều tệp lớn chia khối)
                const derived = await ZKCrypto.deriveKeys(rootKey);
                const nodesToSeal = forceEmptyDrive ? [] : stageNodes;
                const fileItems = nodesToSeal.filter((n) => n.type === 'file');
                const totalBytesAll = fileItems.reduce((acc, f) => acc + f.size, 0);
                let uploadedBytesAll = 0;

                if (fileItems.length > 0) setProgress('send', 0);

                const finalNodes = [];
                let fileDoneIdx = 0;

                for (const item of nodesToSeal) {
                    if (item.type === 'folder') {
                        finalNodes.push({ ...item });
                        continue;
                    }
                    fileDoneIdx++;
                    const meta = await uploadBlobBytesInChunks(
                        item.rawFile,
                        derived.authKeyB64,
                        (chunkBytes) => {
                            uploadedBytesAll += chunkBytes;
                            const pct = totalBytesAll > 0 ? Math.round((uploadedBytesAll / totalBytesAll) * 100) : 100;
                            setProgress('send', pct);
                            setMsg(
                                'send',
                                'info',
                                '<span class="spinner"></span>Đang mã hoá &amp; tải tệp ' +
                                fileDoneIdx + '/' + fileItems.length + ' (' + pct + '% · ' +
                                formatBytes(uploadedBytesAll) + ' / ' + formatBytes(totalBytesAll) + ')…'
                            );
                        }
                    );

                    finalNodes.push({
                        id: item.id,
                        type: 'file',
                        parentId: item.parentId,
                        name: item.name,
                        mime: item.mime,
                        size: item.size,
                        blobId: meta.blobId,
                        fileKey: meta.fileKey,
                        noncePrefix: meta.noncePrefix,
                        chunkSize: meta.chunkSize,
                        totalChunks: meta.totalChunks,
                        createdAt: item.createdAt,
                        updatedAt: item.updatedAt
                    });
                }

                setMsg('send', 'info', '<span class="spinner"></span>Đang niêm phong cây thư mục (Drive Manifest)…');
                sealed = await ZKCrypto.encryptDriveManifest({ text, nodes: finalNodes }, rootKey);
                postHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
                postHeaders['X-ZKV-Blob-Ids'] = sealed.blobIds.length > 0 ? sealed.blobIds.join(',') : 'none';
            }

            const res = await fetch('/api/secret', {
                method: 'POST',
                headers: postHeaders,
                body: sealed.container
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Lưu thất bại (HTTP ' + res.status + ').'));
            }

            const info = await res.json();
            const storageLabel = info.storage === 'minio-s3' ? ' (MinIO S3)' : '';

            $('keyOut').textContent = ZKKeycode.encode(rootKey);
            $('keyBox').hidden = false;
            setMsg('send', 'ok', 'Đã lưu ' + formatBytes(info.size) + ' bản mã' + storageLabel +
                '. Copy key để mở và quản lý kho — mất key là không thể khôi phục.');
        } catch (err) {
            setMsg('send', 'err', esc(err.message));
        } finally {
            setProgress('send', null);
            $('createEmptyBtn').disabled = false;
            refreshCounter();
        }
    }

    $('send').addEventListener('click', () => createVaultFromStage(false));
    $('createEmptyBtn').addEventListener('click', () => createVaultFromStage(true));
    $('plain').addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') createVaultFromStage(false);
    });

    /* ------------------------------------------------------------------ */
    /* Copy key & Mở thử ngay                                              */
    /* ------------------------------------------------------------------ */

    $('copyBtn').addEventListener('click', async () => {
        const key = $('keyOut').textContent;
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
        $('copyBtn').textContent = 'Đã copy ✓';
        setTimeout(() => { $('copyBtn').textContent = 'Copy key'; }, 1600);
    });

    $('tryBtn').addEventListener('click', () => {
        lastKey = '';
        $('keyIn').value = $('keyOut').textContent;
        $('keyIn').dispatchEvent(new Event('input'));
        $('keyIn').focus();
    });

    /* ------------------------------------------------------------------ */
    /* CỘT 2: Mở & Quản lý Kho trực tiếp bằng Key (Live Drive Explorer)    */
    /* ------------------------------------------------------------------ */

    let debounce = null;
    let busy = false;
    let downloading = false;
    let lastKey = '';

    let activeRawKey = '';
    let activeRootKey = null;
    let activeAuthKeyB64 = '';
    let activeManifestVersion = 1;

    let driveText = '';
    let driveNodes = [];
    let activeQuickFile = null; // dùng cho thẻ tải nhanh #fileResult khi có đúng 1 tệp hoặc gói v2/v3
    let legacyV2File = null;    // chỉ có khi mở gói v2 cực cũ (bytes nằm sẵn trong container)

    let driveFolderId = ROOT_ID;
    let driveSearchQuery = '';
    let pendingAction = null;   // { mode: 'mkdir'|'rename'|'move', targetId?: string }

    function closeInlineDriveAction() {
        pendingAction = null;
        $('driveActionPanel').hidden = true;
        $('driveActionInput').hidden = true;
        $('driveMoveSelect').hidden = true;
    }

    function closeEditMode() {
        $('editBox').hidden = true;
        $('resultActions').hidden = false;
    }

    async function downloadAnyFileNode(fileObj) {
        if (!fileObj || downloading) return;

        // Gói v2 cũ đã có sẵn bytes trên RAM
        if (!fileObj.chunked && fileObj.data) {
            const blob = new Blob([fileObj.data], { type: fileObj.type || 'application/octet-stream' });
            triggerBrowserDownload(blob, fileObj.name);
            return;
        }

        downloading = true;
        $('downloadFileBtn').disabled = true;
        setProgress('recv', 0);
        setMsg('recv', 'info', '<span class="spinner"></span>Đang tải &amp; giải mã "' + esc(fileObj.name) + '"…');

        try {
            const blob = await downloadChunkedFile(
                fileObj,
                activeAuthKeyB64,
                (done, total, bytesDone, bytesTotal) => {
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    setProgress('recv', pct);
                    setMsg(
                        'recv',
                        'info',
                        '<span class="spinner"></span>Đang tải &amp; giải mã "' + esc(fileObj.name) + '" — khối ' +
                        done + '/' + total + ' (' + pct + '% · ' +
                        formatBytes(bytesDone) + ' / ' + formatBytes(bytesTotal) + ')…'
                    );
                }
            );
            triggerBrowserDownload(blob, fileObj.name);
            setMsg('recv', 'ok', 'Đã giải mã và xác thực toàn vẹn "' + esc(fileObj.name) + '" (' +
                fileObj.totalChunks + ' khối).');
        } catch (err) {
            setMsg('recv', 'err', esc(err.message));
        } finally {
            downloading = false;
            $('downloadFileBtn').disabled = false;
            setProgress('recv', null);
        }
    }

    $('downloadFileBtn').addEventListener('click', () => {
        if (activeQuickFile) downloadAnyFileNode(activeQuickFile);
    });

    function renderLiveDrive() {
        // 1. Hiển thị ghi chú văn bản
        if (driveText) {
            $('textOut').textContent = driveText;
            $('textOut').hidden = false;
            $('textLabel').hidden = false;
        } else if (driveNodes.length > 0 || legacyV2File) {
            $('textOut').textContent = '';
            $('textOut').hidden = true;
            $('textLabel').hidden = true;
        } else {
            $('textOut').textContent = '';
            $('textOut').hidden = false;
            $('textLabel').hidden = false;
        }

        // 2. Thẻ tải nhanh khi kho có đúng 1 tệp (đảm bảo tiện lợi & tương thích 100% E2E cũ)
        const filesInDrive = driveNodes.filter((n) => n.type === 'file');
        const foldersInDrive = driveNodes.filter((n) => n.type === 'folder');

        if (legacyV2File) {
            activeQuickFile = legacyV2File;
        } else if (filesInDrive.length === 1 && foldersInDrive.length === 0) {
            const f = filesInDrive[0];
            activeQuickFile = {
                chunked: true,
                name: f.name,
                type: f.mime,
                mime: f.mime,
                size: f.size,
                blobId: f.blobId,
                fileKey: f.fileKey,
                noncePrefix: f.noncePrefix,
                chunkSize: f.chunkSize,
                totalChunks: f.totalChunks
            };
        } else {
            activeQuickFile = null;
        }

        if (activeQuickFile) {
            $('fileNameOut').textContent = activeQuickFile.name;
            const partsLabel = activeQuickFile.chunked && activeQuickFile.totalChunks > 1
                ? ' · ' + activeQuickFile.totalChunks + ' khối'
                : '';
            const mimeLabel = activeQuickFile.type ? ' · ' + activeQuickFile.type : '';
            $('fileSizeOut').textContent = formatBytes(activeQuickFile.size) + partsLabel + mimeLabel;
            $('fileResult').hidden = false;
        } else {
            $('fileResult').hidden = true;
        }

        // 3. Thống kê tổng quan Kho
        const totalSize = filesInDrive.reduce((acc, f) => acc + f.size, 0) +
            (legacyV2File ? legacyV2File.size : 0);
        const totalFileCount = filesInDrive.length + (legacyV2File ? 1 : 0);
        $('driveStats').textContent =
            '📁 ' + foldersInDrive.length + ' thư mục · ' + totalFileCount + ' tệp · ' +
            formatBytes(totalSize) + ' · v' + activeManifestVersion;

        // 4. Đảm bảo thư mục hiện tại vẫn tồn tại
        if (driveFolderId !== ROOT_ID && !driveNodes.some((n) => n.id === driveFolderId && n.type === 'folder')) {
            driveFolderId = ROOT_ID;
        }

        renderBreadcrumbDOM($('driveBreadcrumb'), driveNodes, driveFolderId, (id) => {
            driveFolderId = id;
            $('driveSearch').value = '';
            driveSearchQuery = '';
            closeInlineDriveAction();
            renderLiveDrive();
        });

        // 5. Render danh sách thư mục / tệp
        const listEl = $('driveList');
        listEl.textContent = '';

        const q = driveSearchQuery.trim().toLowerCase();
        const visibleItems = q
            ? sortDriveItems(driveNodes.filter((n) => n.name.toLowerCase().includes(q)))
            : sortDriveItems(driveNodes.filter((n) => (n.parentId || ROOT_ID) === driveFolderId));

        if (visibleItems.length === 0 && (!legacyV2File || driveFolderId !== ROOT_ID)) {
            const empty = document.createElement('div');
            empty.className = 'drive-empty';
            empty.textContent = q
                ? 'Không tìm thấy tệp hay thư mục nào khớp từ khoá "' + driveSearchQuery.trim() + '".'
                : 'Thư mục này đang trống — bấm "+ Thư mục mới", "+ Tải tệp lên" hoặc kéo-thả tệp vào đây.';
            listEl.appendChild(empty);
            return;
        }

        // Nếu đang ở bản ghi v2 cũ chưa nâng cấp lên v5
        if (legacyV2File && driveFolderId === ROOT_ID && (!q || legacyV2File.name.toLowerCase().includes(q))) {
            const row = document.createElement('div');
            row.className = 'drive-row';
            const main = document.createElement('div');
            main.className = 'drive-main';
            const icon = document.createElement('span');
            icon.className = 'drive-icon';
            icon.textContent = fileIcon(legacyV2File.type, legacyV2File.name);
            const tg = document.createElement('div');
            tg.className = 'drive-title-group';
            const nb = document.createElement('span');
            nb.className = 'drive-name-btn';
            nb.textContent = legacyV2File.name;
            const sb = document.createElement('span');
            sb.className = 'drive-sub';
            sb.textContent = formatBytes(legacyV2File.size) + ' · Gói v2';
            tg.appendChild(nb);
            tg.appendChild(sb);
            main.appendChild(icon);
            main.appendChild(tg);

            const acts = document.createElement('div');
            acts.className = 'drive-actions';
            const dl = document.createElement('button');
            dl.type = 'button';
            dl.className = 'primary btn-xs';
            dl.textContent = '⬇ Tải';
            dl.addEventListener('click', () => downloadAnyFileNode(legacyV2File));
            acts.appendChild(dl);

            row.appendChild(main);
            row.appendChild(acts);
            listEl.appendChild(row);
        }

        for (const item of visibleItems) {
            const row = document.createElement('div');
            row.className = 'drive-row';
            row.dataset.nodeId = item.id;

            const main = document.createElement('div');
            main.className = 'drive-main';

            const icon = document.createElement('span');
            icon.className = 'drive-icon';
            icon.textContent = item.type === 'folder' ? '📁' : fileIcon(item.mime, item.name);

            const titleGroup = document.createElement('div');
            titleGroup.className = 'drive-title-group';

            const nameBtn = document.createElement('button');
            nameBtn.type = 'button';
            nameBtn.className = 'drive-name-btn' + (item.type === 'folder' ? ' is-folder' : '');
            nameBtn.textContent = item.name;
            if (item.type === 'folder') {
                nameBtn.addEventListener('click', () => {
                    driveFolderId = item.id;
                    $('driveSearch').value = '';
                    driveSearchQuery = '';
                    closeInlineDriveAction();
                    renderLiveDrive();
                });
            } else {
                nameBtn.addEventListener('click', () => {
                    downloadAnyFileNode({ ...item, chunked: true, type: item.mime });
                });
            }

            const sub = document.createElement('span');
            sub.className = 'drive-sub';
            const locPrefix = q ? '📍 ' + getFolderPathString(driveNodes, item.parentId || ROOT_ID) + ' · ' : '';

            if (item.type === 'folder') {
                const subIds = ZKCrypto.collectSubtreeIds(driveNodes, item.id);
                const subCount = subIds.size - 1;
                sub.textContent = locPrefix + subCount + ' mục bên trong';
            } else {
                const chunksLabel = item.totalChunks > 1 ? ' · ' + item.totalChunks + ' khối' : '';
                sub.textContent = locPrefix + formatBytes(item.size) + chunksLabel;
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
                openBtn.addEventListener('click', () => {
                    driveFolderId = item.id;
                    $('driveSearch').value = '';
                    driveSearchQuery = '';
                    closeInlineDriveAction();
                    renderLiveDrive();
                });
                actions.appendChild(openBtn);
            } else {
                const dlBtn = document.createElement('button');
                dlBtn.type = 'button';
                dlBtn.className = 'primary btn-xs';
                dlBtn.textContent = '⬇ Tải';
                dlBtn.addEventListener('click', () => {
                    downloadAnyFileNode({ ...item, chunked: true, type: item.mime });
                });
                actions.appendChild(dlBtn);
            }

            const renBtn = document.createElement('button');
            renBtn.type = 'button';
            renBtn.className = 'ghost btn-xs';
            renBtn.textContent = 'Đổi tên';
            renBtn.addEventListener('click', () => openRenameAction(item));
            actions.appendChild(renBtn);

            const mvBtn = document.createElement('button');
            mvBtn.type = 'button';
            mvBtn.className = 'ghost btn-xs';
            mvBtn.textContent = 'Chuyển';
            mvBtn.addEventListener('click', () => openMoveAction(item));
            actions.appendChild(mvBtn);

            const rmBtn = document.createElement('button');
            rmBtn.type = 'button';
            rmBtn.className = 'danger btn-xs';
            rmBtn.textContent = 'Xoá';
            rmBtn.addEventListener('click', () => deleteDriveNode(item));
            actions.appendChild(rmBtn);

            row.appendChild(main);
            row.appendChild(actions);
            listEl.appendChild(row);
        }
    }

    /**
     * Nếu bản ghi đang mở là gói v2 cũ, chuyển tệp v2 trên RAM thành khối .part trên MinIO
     * trước khi ghi Drive Manifest v5 để không bao giờ mất tệp cũ!
     */
    async function ensureLegacyV2MigratedToNodes(baseNodes) {
        if (!legacyV2File) return baseNodes;
        const meta = await uploadBlobBytesInChunks(legacyV2File.data, activeAuthKeyB64, null);
        const now = Date.now();
        const migratedNode = {
            id: ZKCrypto.randomNodeId('n'),
            type: 'file',
            parentId: ROOT_ID,
            name: ZKCrypto.sanitizeNodeName(legacyV2File.name || 'file.bin'),
            mime: legacyV2File.type || 'application/octet-stream',
            size: legacyV2File.size,
            blobId: meta.blobId,
            fileKey: meta.fileKey,
            noncePrefix: meta.noncePrefix,
            chunkSize: meta.chunkSize,
            totalChunks: meta.totalChunks,
            createdAt: now,
            updatedAt: now
        };
        return [migratedNode, ...baseNodes];
    }

    /**
     * Mã hoá và lưu trạng thái Kho (`nextText`, `nextNodes`) lên server bằng `PUT /api/secret`
     * kèm kiểm tra `X-ZKV-If-Version` (Optimistic Locking) và danh sách `X-ZKV-Blob-Ids`.
     */
    async function commitDriveChanges(nextText, nextNodes, okMessage) {
        if (busy || !activeRootKey) return false;
        busy = true;
        setMsg('recv', 'info', '<span class="spinner"></span>Đang đồng bộ cây thư mục mã hoá lên server…');

        try {
            const migratedNodes = await ensureLegacyV2MigratedToNodes(nextNodes);
            let sealed;
            const putHeaders = {
                'Content-Type': 'application/octet-stream',
                'X-ZKV-If-Version': String(activeManifestVersion)
            };

            if (migratedNodes.length === 0 && nextText.length > 0 && !legacyV2File) {
                // Nếu chưa có tệp hay thư mục nào và có văn bản -> giữ gói v1 gọn nhẹ (hoặc v5 nếu kho trống)
                sealed = await ZKCrypto.encryptDriveManifest({ text: nextText, nodes: [] }, activeRootKey);
                putHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
                putHeaders['X-ZKV-Blob-Ids'] = 'none';
            } else {
                sealed = await ZKCrypto.encryptDriveManifest({ text: nextText, nodes: migratedNodes }, activeRootKey);
                putHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
                putHeaders['X-ZKV-Blob-Ids'] = sealed.blobIds.length > 0 ? sealed.blobIds.join(',') : 'none';
            }

            const res = await fetch('/api/secret', {
                method: 'PUT',
                headers: putHeaders,
                body: sealed.container
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Cập nhật kho thất bại (HTTP ' + res.status + ').'));
            }

            const info = await res.json();
            activeManifestVersion = info.version || (activeManifestVersion + 1);
            legacyV2File = null;
            driveText = nextText;
            driveNodes = migratedNodes;
            renderLiveDrive();
            setMsg('recv', 'ok', okMessage || 'Đã cập nhật kho lưu trữ (key giữ nguyên).');
            return true;
        } catch (err) {
            setMsg('recv', 'err', esc(err.message));
            return false;
        } finally {
            busy = false;
        }
    }

    /* ---------------- Các thao tác trên Live Drive Explorer ---------------- */

    $('driveSearch').addEventListener('input', () => {
        driveSearchQuery = $('driveSearch').value;
        renderLiveDrive();
    });

    $('driveReloadBtn').addEventListener('click', () => {
        if (activeRawKey && !busy) openText(activeRawKey, true);
    });

    $('driveNewFolderBtn').addEventListener('click', () => {
        if (!activeRootKey || busy) return;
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
        pendingAction = { mode: 'move', targetId: item.id };
        $('driveActionLabel').textContent = 'Chuyển "' + item.name + '" tới:';
        $('driveActionInput').hidden = true;

        const sel = $('driveMoveSelect');
        sel.textContent = '';

        // Loại bỏ chính thư mục đó và toàn bộ con cháu để không bao giờ tạo chu trình
        const forbidden = item.type === 'folder'
            ? ZKCrypto.collectSubtreeIds(driveNodes, item.id)
            : new Set();

        const candidates = [{ id: ROOT_ID, label: '🏠 Kho gốc' }];
        const allFolders = driveNodes.filter((n) => n.type === 'folder' && !forbidden.has(n.id));
        for (const f of allFolders) {
            candidates.push({
                id: f.id,
                label: '📁 ' + getFolderPathString(driveNodes, f.id)
            });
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
                    return setMsg('recv', 'err', 'Thư mục "' + esc(name) + '" đã tồn tại trong thư mục này.');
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
                await commitDriveChanges(driveText, nextNodes, 'Đã tạo thư mục "' + esc(name) + '".');
                return;
            }

            if (act.mode === 'rename') {
                const target = driveNodes.find((n) => n.id === act.targetId);
                if (!target) return closeInlineDriveAction();
                const newName = ZKCrypto.sanitizeNodeName($('driveActionInput').value);
                if (newName === target.name) return closeInlineDriveAction();

                if (hasSiblingWithSameName(driveNodes, target.parentId || ROOT_ID, target.type, newName, target.id)) {
                    return setMsg('recv', 'err', 'Đã có mục cùng tên "' + esc(newName) + '" ở thư mục này.');
                }
                const nextNodes = driveNodes.map((n) =>
                    n.id === target.id ? { ...n, name: newName, updatedAt: Date.now() } : n
                );
                closeInlineDriveAction();
                await commitDriveChanges(driveText, nextNodes, 'Đã đổi tên thành "' + esc(newName) + '".');
                return;
            }

            if (act.mode === 'move') {
                const target = driveNodes.find((n) => n.id === act.targetId);
                if (!target) return closeInlineDriveAction();
                const destFolderId = $('driveMoveSelect').value || ROOT_ID;
                if (destFolderId === (target.parentId || ROOT_ID)) return closeInlineDriveAction();

                if (hasSiblingWithSameName(driveNodes, destFolderId, target.type, target.name, target.id)) {
                    return setMsg('recv', 'err', 'Thư mục đích đã có mục trùng tên "' + esc(target.name) + '".');
                }
                const nextNodes = driveNodes.map((n) =>
                    n.id === target.id ? { ...n, parentId: destFolderId, updatedAt: Date.now() } : n
                );
                closeInlineDriveAction();
                await commitDriveChanges(driveText, nextNodes, 'Đã di chuyển "' + esc(target.name) + '".');
            }
        } catch (err) {
            setMsg('recv', 'err', esc(err.message));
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
        const removeIds = ZKCrypto.collectSubtreeIds(driveNodes, item.id);
        const nextNodes = driveNodes.filter((n) => !removeIds.has(n.id));
        const label = item.type === 'folder'
            ? 'Đã xoá thư mục "' + esc(item.name) + '" (' + removeIds.size + ' mục) và dọn sạch các khối trên MinIO.'
            : 'Đã xoá tệp "' + esc(item.name) + '" khỏi kho.';
        await commitDriveChanges(driveText, nextNodes, label);
    }

    async function uploadFilesIntoLiveDrive(fileList, preserveRelativePath) {
        const files = Array.from(fileList || []);
        if (files.length === 0 || !activeRootKey || busy) return;

        const existingVaultBytes = driveNodes
            .filter((n) => n.type === 'file')
            .reduce((acc, f) => acc + f.size, 0) + (legacyV2File ? legacyV2File.size : 0);

        let batchBytes = 0;
        for (const f of files) {
            if (f.size > maxFileBytes) {
                return setMsg('recv', 'err', 'Tệp "' + esc(f.name) + '" vượt giới hạn ' + formatBytes(maxFileBytes) + '.');
            }
            batchBytes += f.size;
        }
        if (existingVaultBytes + batchBytes > maxVaultBytes) {
            return setMsg(
                'recv',
                'err',
                'Tổng dung lượng kho sẽ vượt giới hạn ' + formatBytes(maxVaultBytes) + '.'
            );
        }

        busy = true;
        setProgress('recv', 0);

        try {
            const workingNodes = (await ensureLegacyV2MigratedToNodes(driveNodes)).map((n) => ({ ...n }));
            legacyV2File = null;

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
                    setProgress('recv', pct);
                    setMsg(
                        'recv',
                        'info',
                        '<span class="spinner"></span>Đang mã hoá &amp; tải lên "' + esc(safeName) + '" (' +
                        (i + 1) + '/' + files.length + ' · ' + pct + '%)…'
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
            await commitDriveChanges(
                driveText,
                workingNodes,
                'Đã tải lên và mã hoá thêm ' + files.length + ' tệp vào kho.'
            );
        } catch (err) {
            setMsg('recv', 'err', esc(err.message));
        } finally {
            busy = false;
            setProgress('recv', null);
        }
    }

    $('driveUploadIn').addEventListener('change', () => {
        uploadFilesIntoLiveDrive($('driveUploadIn').files, false);
        $('driveUploadIn').value = '';
    });

    $('driveUploadFolderIn').addEventListener('change', () => {
        uploadFilesIntoLiveDrive($('driveUploadFolderIn').files, true);
        $('driveUploadFolderIn').value = '';
    });

    // Kéo-thả trực tiếp vào danh sách kho ở Cột 2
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
            uploadFilesIntoLiveDrive(e.dataTransfer.files, false);
        }
    });

    /* ---------------- Mở kho từ Key / Sửa ghi chú / Xoá kho ---------------- */

    async function openText(rawKey, keepCurrentFolder) {
        if (busy) return;
        busy = true;

        closeEditMode();
        closeInlineDriveAction();
        if (!keepCurrentFolder) {
            $('result').hidden = true;
            driveFolderId = ROOT_ID;
            $('driveSearch').value = '';
            driveSearchQuery = '';
        }
        setProgress('recv', null);
        setMsg('recv', 'info', '<span class="spinner"></span>Đang tìm và mở kho lưu trữ từ server…');

        try {
            const rootKey = ZKKeycode.decode(rawKey);
            const derived = await ZKCrypto.deriveKeys(rootKey);

            const res = await fetch('/api/secret', {
                headers: { 'Authorization': 'Bearer ' + derived.authKeyB64 }
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || 'Không tìm thấy văn bản với key này.');
            }

            const verHeader = Number(res.headers.get('X-ZKV-Version') || '1');
            const container = new Uint8Array(await res.arrayBuffer());

            setMsg('recv', 'info', '<span class="spinner"></span>Đang giải mã cây thư mục trên máy bạn…');
            const payload = await ZKCrypto.decryptPayload(container, rootKey);

            activeRawKey = rawKey;
            activeRootKey = rootKey;
            activeAuthKeyB64 = derived.authKeyB64;
            activeManifestVersion = Number.isFinite(verHeader) && verHeader > 0 ? verHeader : 1;

            driveText = payload.text || '';
            legacyV2File = null;

            if (payload.isDrive && Array.isArray(payload.nodes)) {
                driveNodes = payload.nodes;
            } else if (payload.file && payload.file.chunked) {
                // Tương thích ngược: gói v3 đơn tệp hiển thị tự nhiên như 1 tệp trong Kho gốc
                const now = Date.now();
                driveNodes = [{
                    id: ZKCrypto.randomNodeId('n'),
                    type: 'file',
                    parentId: ROOT_ID,
                    name: payload.file.name,
                    mime: payload.file.type || 'application/octet-stream',
                    size: payload.file.size,
                    blobId: payload.file.blobId,
                    fileKey: payload.file.fileKey,
                    noncePrefix: payload.file.noncePrefix,
                    chunkSize: payload.file.chunkSize,
                    totalChunks: payload.file.totalChunks,
                    createdAt: now,
                    updatedAt: now
                }];
            } else {
                driveNodes = [];
                if (payload.file && payload.file.data) {
                    legacyV2File = payload.file;
                }
            }

            renderLiveDrive();
            $('result').hidden = false;
            setMsg('recv', null);
        } catch (err) {
            $('result').hidden = true;
            activeRootKey = null;
            activeAuthKeyB64 = '';
            setMsg('recv', 'err', esc(err.message));
        } finally {
            busy = false;
        }
    }

    function refreshEditCounter() {
        const words = countWords($('editPlain').value);
        const counter = $('editCounter');

        counter.textContent = words + '/' + MAX_WORDS + ' từ';
        counter.classList.toggle('over', words > MAX_WORDS);

        const canSave = (words > 0 || driveNodes.length > 0 || legacyV2File != null) && words <= MAX_WORDS;
        $('saveEditBtn').disabled = !canSave;
    }

    $('editPlain').addEventListener('input', refreshEditCounter);

    $('editBtn').addEventListener('click', () => {
        if (!activeRootKey) return;
        $('editPlain').value = driveText;
        refreshEditCounter();
        $('resultActions').hidden = true;
        $('editBox').hidden = false;
        setMsg('recv', null);
        $('editPlain').focus();
    });

    $('cancelEditBtn').addEventListener('click', () => {
        closeEditMode();
        setMsg('recv', null);
    });

    async function saveEditedText() {
        if (busy || !activeRootKey) return;

        const text = $('editPlain').value.trim();
        const words = countWords(text);

        if (!text && driveNodes.length === 0 && !legacyV2File) {
            return setMsg('recv', 'err', 'Kho chưa có tệp nào nên cần ít nhất một đoạn văn bản.');
        }
        if (words > MAX_WORDS) {
            return setMsg('recv', 'err', 'Vượt quá ' + MAX_WORDS + ' từ.');
        }

        // Nếu chỉ là văn bản thuần (chưa tạo tệp/thư mục nào), lưu gói v1 gọn nhẹ
        if (driveNodes.length === 0 && !legacyV2File) {
            busy = true;
            $('saveEditBtn').disabled = true;
            $('cancelEditBtn').disabled = true;
            setMsg('recv', 'info', '<span class="spinner"></span>Đang mã hoá lại và cập nhật lên server…');
            try {
                const sealed = await ZKCrypto.encryptText(text, activeRootKey);
                const res = await fetch('/api/secret', {
                    method: 'PUT',
                    headers: {
                        'Authorization': 'Bearer ' + sealed.authKeyB64,
                        'Content-Type': 'application/octet-stream',
                        'X-ZKV-If-Version': String(activeManifestVersion)
                    },
                    body: sealed.container
                });
                if (!res.ok) {
                    const info = await res.json().catch(() => ({}));
                    throw new Error(info.message || ('Cập nhật thất bại (HTTP ' + res.status + ').'));
                }
                const info = await res.json();
                activeManifestVersion = info.version || (activeManifestVersion + 1);
                driveText = text;
                renderLiveDrive();
                closeEditMode();
                setMsg('recv', 'ok', 'Đã cập nhật nội dung văn bản (key giữ nguyên).');
            } catch (err) {
                setMsg('recv', 'err', esc(err.message));
            } finally {
                busy = false;
                $('cancelEditBtn').disabled = false;
                refreshEditCounter();
            }
            return;
        }

        const ok = await commitDriveChanges(text, driveNodes, 'Đã cập nhật nội dung văn bản (key giữ nguyên).');
        if (ok) closeEditMode();
    }

    $('saveEditBtn').addEventListener('click', saveEditedText);
    $('editPlain').addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') saveEditedText();
    });

    $('delBtn').addEventListener('click', async () => {
        if (busy || !activeAuthKeyB64) return;

        busy = true;
        $('delBtn').disabled = true;
        $('editBtn').disabled = true;
        setMsg('recv', 'info', '<span class="spinner"></span>Đang xoá toàn bộ kho khỏi server &amp; MinIO…');

        try {
            const res = await fetch('/api/secret', {
                method: 'DELETE',
                headers: { 'Authorization': 'Bearer ' + activeAuthKeyB64 }
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Xoá thất bại (HTTP ' + res.status + ').'));
            }

            closeEditMode();
            closeInlineDriveAction();
            $('result').hidden = true;
            activeRawKey = '';
            activeRootKey = null;
            activeAuthKeyB64 = '';
            driveText = '';
            driveNodes = [];
            legacyV2File = null;
            lastKey = '';
            setMsg('recv', 'ok', 'Đã xoá văn bản và toàn bộ kho khỏi server. Key này không còn mở được nữa.');
        } catch (err) {
            setMsg('recv', 'err', esc(err.message));
        } finally {
            busy = false;
            $('delBtn').disabled = false;
            $('editBtn').disabled = false;
        }
    });

    $('keyIn').addEventListener('input', () => {
        clearTimeout(debounce);

        const value = $('keyIn').value;

        if (!ZKKeycode.isValid(value)) {
            closeEditMode();
            closeInlineDriveAction();
            $('result').hidden = true;
            activeRawKey = '';
            activeRootKey = null;
            activeAuthKeyB64 = '';
            driveNodes = [];
            legacyV2File = null;
            lastKey = '';

            if (value.trim() === '') {
                setMsg('recv', null);
            } else {
                try {
                    ZKKeycode.decode(value);
                } catch (err) {
                    setMsg('recv', 'err', esc(err.message));
                }
            }
            return;
        }

        if (value === lastKey) return;
        lastKey = value;

        debounce = setTimeout(() => openText(value, false), 250);
    });

    /* ------------------------------------------------------------------ */
    /* Khởi động                                                           */
    /* ------------------------------------------------------------------ */

    renderStageDrive();

    if (!window.ZKCrypto || !window.ZKKeycode) {
        setMsg('send', 'err', 'Không tải được thư viện mã hoá. Hãy mở qua http://localhost.');
    } else {
        fetch('/api/health')
            .then((r) => (r.ok ? r.json() : null))
            .then((info) => {
                if (!info) return;
                if (Number.isFinite(info.maxFileBytes) && info.maxFileBytes > 0) {
                    maxFileBytes = info.maxFileBytes;
                    if ($('maxLimitHero')) $('maxLimitHero').textContent = formatBytes(maxFileBytes);
                }
                if (Number.isFinite(info.maxVaultBytes) && info.maxVaultBytes > 0) {
                    maxVaultBytes = info.maxVaultBytes;
                    if ($('maxVaultHero')) $('maxVaultHero').textContent = formatBytes(maxVaultBytes);
                }
            })
            .catch(() => {});
    }
})();
