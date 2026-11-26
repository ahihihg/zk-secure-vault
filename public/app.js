/*
 * app.js — phần giao diện. Toàn bộ khoá chỉ nằm trong biến của trang này:
 * không localStorage, không cookie, không gửi key lên server.
 *
 * Luồng gửi tệp lớn (chia khối 4 MB — STREAM AEAD v3/v4):
 *   1. Cắt tệp bằng file.slice() theo từng khối 4 MB (không nạp cả tệp vào RAM)
 *   2. Mã hoá từng khối bằng fileKey riêng + AAD(blobId, index, isLast) → PUT /api/secret/chunk
 *   3. Mã hoá Manifest (tên tệp, size, blobId, fileKey, noncePrefix…) bằng encKey → POST /api/secret
 *
 * Luồng nhận / tải tệp / sửa / xoá:
 *   1. Dán key → GET /api/secret (chỉ tải Manifest vài trăm byte) → hiện ngay văn bản & thông tin tệp
 *   2. Bấm "Tải tệp xuống" → tải và giải mã từng khối 4 MB kèm thanh tiến trình → ghép Blob tải về
 */
(function () {
    'use strict';

    const MAX_WORDS = 200;
    let maxFileBytes = 2 * 1024 * 1024 * 1024; // Mặc định 2 GB (tự đồng bộ thêm từ /api/health)
    const UPLOAD_CONCURRENCY = 3;
    const DOWNLOAD_CONCURRENCY = 4;
    const MAX_CHUNK_RETRIES = 3;

    const $ = (id) => document.getElementById(id);

    /* ------------------------------------------------------------------ */
    /* Tiện ích                                                            */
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
                // Không thử lại với lỗi dữ liệu / vượt hạn mức dung lượng / sai quyền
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

    /**
     * Cắt `fileObj` (File trên đĩa máy khách) thành từng khối 4 MB bằng `file.slice()`,
     * mã hoá riêng từng khối và đẩy song song lên MinIO qua `/api/secret/chunk`.
     */
    async function uploadFileInChunks(fileObj, authKeyB64, onProgress) {
        const chunkSize = ZKCrypto.DEFAULT_CHUNK_BYTES;
        const cipher = await ZKCrypto.createFileCipher({ chunkSize });
        const totalChunks = ZKCrypto.countChunksForSize(fileObj.size, chunkSize);

        let nextIndex = 0;
        let completedChunks = 0;
        let uploadedPlainBytes = 0;
        let abortError = null;

        async function worker() {
            while (!abortError) {
                const index = nextIndex++;
                if (index >= totalChunks) return;

                const start = index * chunkSize;
                const end = Math.min(start + chunkSize, fileObj.size);
                const plainSlice = new Uint8Array(await fileObj.slice(start, end).arrayBuffer());
                const isLast = index === totalChunks - 1;

                const encryptedPart = await ZKCrypto.encryptChunk(plainSlice, cipher, index, isLast);
                const url = '/api/secret/chunk?blobId=' + encodeURIComponent(cipher.blobId) + '&index=' + index;

                try {
                    await putSingleChunkWithRetry(url, authKeyB64, encryptedPart);
                } catch (err) {
                    abortError = abortError || err;
                    return;
                }

                completedChunks++;
                uploadedPlainBytes += plainSlice.byteLength;
                if (onProgress) {
                    onProgress(completedChunks, totalChunks, uploadedPlainBytes, fileObj.size);
                }
            }
        }

        const workerCount = Math.min(UPLOAD_CONCURRENCY, totalChunks);
        await Promise.all(Array.from({ length: workerCount }, () => worker()));

        if (abortError) throw abortError;

        return {
            chunked: true,
            name: fileObj.name,
            type: fileObj.type || 'application/octet-stream',
            size: fileObj.size,
            blobId: cipher.blobId,
            fileKey: cipher.fileKey,
            noncePrefix: cipher.noncePrefix,
            chunkSize,
            totalChunks
        };
    }

    /**
     * Tải xuống và giải mã từng khối của tệp lớn theo cửa sổ trượt,
     * bọc mỗi khối đã giải mã thành `Blob` con để không dồn `ArrayBuffer` trên V8 Heap.
     */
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
                    // Chuyển ngay sang Browser Blob Storage để giải phóng Uint8Array khỏi JS Heap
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

        return new Blob(partBlobs, { type: fileMeta.type || 'application/octet-stream' });
    }

    /* ------------------------------------------------------------------ */
    /* Chọn tệp & Bộ đếm từ (Cột Gửi)                                      */
    /* ------------------------------------------------------------------ */

    let selectedSendFile = null;

    function refreshCounter() {
        const words = countWords($('plain').value);
        const counter = $('counter');

        counter.textContent = words + '/' + MAX_WORDS + ' từ';
        counter.classList.toggle('over', words > MAX_WORDS);

        const hasValidContent = words > 0 || selectedSendFile != null;
        $('send').disabled = !hasValidContent || words > MAX_WORDS;
    }

    $('plain').addEventListener('input', refreshCounter);

    $('fileIn').addEventListener('change', () => {
        const f = $('fileIn').files && $('fileIn').files[0];
        if (!f) return;

        if (f.size > maxFileBytes) {
            $('fileIn').value = '';
            selectedSendFile = null;
            $('fileMeta').hidden = true;
            $('clearFileBtn').hidden = true;
            setMsg(
                'send',
                'err',
                'Tệp vượt quá giới hạn ' + formatBytes(maxFileBytes) + ' (' + formatBytes(f.size) + ').'
            );
            refreshCounter();
            return;
        }

        selectedSendFile = f;
        const chunks = ZKCrypto.countChunksForSize(f.size, ZKCrypto.DEFAULT_CHUNK_BYTES);
        const chunkNote = chunks > 1 ? ' · ' + chunks + ' khối' : '';
        $('fileMeta').textContent = f.name + ' (' + formatBytes(f.size) + chunkNote + ')';
        $('fileMeta').hidden = false;
        $('clearFileBtn').hidden = false;
        setMsg('send', null);
        refreshCounter();
    });

    $('clearFileBtn').addEventListener('click', () => {
        $('fileIn').value = '';
        selectedSendFile = null;
        $('fileMeta').hidden = true;
        $('clearFileBtn').hidden = true;
        refreshCounter();
    });

    /* ------------------------------------------------------------------ */
    /* Gửi                                                                 */
    /* ------------------------------------------------------------------ */

    async function sendText() {
        const text = $('plain').value.trim();
        const words = countWords(text);

        if (!text && !selectedSendFile) {
            return setMsg('send', 'err', 'Hãy nhập văn bản hoặc chọn tệp đính kèm.');
        }
        if (words > MAX_WORDS) {
            return setMsg('send', 'err', 'Vượt quá ' + MAX_WORDS + ' từ.');
        }

        $('send').disabled = true;
        $('keyBox').hidden = true;
        setProgress('send', null);
        setMsg('send', 'info', '<span class="spinner"></span>Đang khởi tạo khoá trên máy bạn…');

        try {
            const rootKey = ZKCrypto.randomKey();
            let sealed;
            const postHeaders = {
                'Content-Type': 'application/octet-stream'
            };

            if (selectedSendFile) {
                const derived = await ZKCrypto.deriveKeys(rootKey);
                setProgress('send', 0);

                const uploadedMeta = await uploadFileInChunks(
                    selectedSendFile,
                    derived.authKeyB64,
                    (done, total, bytesDone, bytesTotal) => {
                        const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                        setProgress('send', pct);
                        setMsg(
                            'send',
                            'info',
                            '<span class="spinner"></span>Đang mã hoá &amp; tải lên khối ' +
                            done + '/' + total + ' (' + pct + '% · ' +
                            formatBytes(bytesDone) + ' / ' + formatBytes(bytesTotal) + ')…'
                        );
                    }
                );

                setMsg('send', 'info', '<span class="spinner"></span>Đang niêm phong Manifest cây dữ liệu…');
                sealed = await ZKCrypto.encryptManifest({ text, file: uploadedMeta }, rootKey);
                postHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
                postHeaders['X-ZKV-Blob-Id'] = uploadedMeta.blobId;
            } else {
                sealed = await ZKCrypto.encryptText(text, rootKey);
                postHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
                setMsg('send', 'info', '<span class="spinner"></span>Đang lưu ' +
                    formatBytes(sealed.container.length) + ' bản mã lên server…');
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
                '. Copy key và gửi cho người nhận — server không có key này nên không có cách nào khôi phục hộ.');
        } catch (err) {
            setMsg('send', 'err', esc(err.message));
        } finally {
            setProgress('send', null);
            refreshCounter();
        }
    }

    $('send').addEventListener('click', sendText);
    $('plain').addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') sendText();
    });

    /* ------------------------------------------------------------------ */
    /* Copy key                                                            */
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
    /* Nhận — tự động mở khi key hợp lệ, tải file, sửa & xoá theo key      */
    /* ------------------------------------------------------------------ */

    let debounce = null;
    let busy = false;
    let downloading = false;
    let lastKey = '';
    let activeRootKey = null;
    let activeAuthKeyB64 = '';
    let activeFile = null;       // gói v2 { name, type, size, data } hoặc gói v3 { chunked: true, ... } | null
    let pendingEditFile = null;  // file đang giữ trong chế độ Sửa

    function renderDecryptedResult(text, file) {
        activeFile = file || null;

        if (text) {
            $('textOut').textContent = text;
            $('textOut').hidden = false;
            $('textLabel').hidden = false;
        } else if (file) {
            $('textOut').textContent = '';
            $('textOut').hidden = true;
            $('textLabel').hidden = true;
        } else {
            $('textOut').textContent = '';
            $('textOut').hidden = false;
            $('textLabel').hidden = false;
        }

        if (file) {
            $('fileNameOut').textContent = file.name;
            const partsLabel = file.chunked && file.totalChunks > 1 ? ' · ' + file.totalChunks + ' khối' : '';
            const mimeLabel = file.type ? ' · ' + file.type : '';
            $('fileSizeOut').textContent = formatBytes(file.size) + partsLabel + mimeLabel;
            $('fileResult').hidden = false;
        } else {
            $('fileResult').hidden = true;
        }
    }

    $('downloadFileBtn').addEventListener('click', async () => {
        if (!activeFile || downloading) return;

        // Gói tin v2 cũ: dữ liệu tệp nhỏ đã giải mã sẵn trên RAM
        if (!activeFile.chunked && activeFile.data) {
            const blob = new Blob([activeFile.data], { type: activeFile.type || 'application/octet-stream' });
            triggerBrowserDownload(blob, activeFile.name);
            return;
        }

        // Gói tin v3: tải và giải mã từng khối 4 MB theo yêu cầu
        downloading = true;
        $('downloadFileBtn').disabled = true;
        setProgress('recv', 0);
        setMsg('recv', 'info', '<span class="spinner"></span>Đang tải &amp; giải mã tệp trên trình duyệt…');

        try {
            const blob = await downloadChunkedFile(
                activeFile,
                activeAuthKeyB64,
                (done, total, bytesDone, bytesTotal) => {
                    const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                    setProgress('recv', pct);
                    setMsg(
                        'recv',
                        'info',
                        '<span class="spinner"></span>Đang tải &amp; giải mã khối ' +
                        done + '/' + total + ' (' + pct + '% · ' +
                        formatBytes(bytesDone) + ' / ' + formatBytes(bytesTotal) + ')…'
                    );
                }
            );
            triggerBrowserDownload(blob, activeFile.name);
            setMsg('recv', 'ok', 'Đã giải mã và xác thực toàn vẹn ' + activeFile.totalChunks + ' khối dữ liệu.');
        } catch (err) {
            setMsg('recv', 'err', esc(err.message));
        } finally {
            downloading = false;
            $('downloadFileBtn').disabled = false;
            setProgress('recv', null);
        }
    });

    function closeEditMode() {
        $('editBox').hidden = true;
        $('resultActions').hidden = false;
    }

    function refreshEditCounter() {
        const words = countWords($('editPlain').value);
        const counter = $('editCounter');

        counter.textContent = words + '/' + MAX_WORDS + ' từ';
        counter.classList.toggle('over', words > MAX_WORDS);

        const hasValidContent = words > 0 || pendingEditFile != null;
        $('saveEditBtn').disabled = !hasValidContent || words > MAX_WORDS;
    }

    $('editPlain').addEventListener('input', refreshEditCounter);

    function syncEditFileUI() {
        if (pendingEditFile) {
            $('editFileMeta').textContent = pendingEditFile.name + ' (' + formatBytes(pendingEditFile.size) + ')';
            $('editFileMeta').hidden = false;
            $('removeEditFileBtn').hidden = false;
        } else {
            $('editFileMeta').hidden = true;
            $('removeEditFileBtn').hidden = true;
        }
        refreshEditCounter();
    }

    $('editFileIn').addEventListener('change', () => {
        const f = $('editFileIn').files && $('editFileIn').files[0];
        if (!f) return;

        if (f.size > maxFileBytes) {
            $('editFileIn').value = '';
            setMsg(
                'recv',
                'err',
                'Tệp vượt quá giới hạn ' + formatBytes(maxFileBytes) + ' (' + formatBytes(f.size) + ').'
            );
            return;
        }

        // Chỉ giữ tham chiếu File để cắt khối khi bấm Lưu, không nạp cả tệp lớn vào RAM
        pendingEditFile = {
            isNewLocalFile: true,
            rawFile: f,
            name: f.name,
            type: f.type || 'application/octet-stream',
            size: f.size
        };
        setMsg('recv', null);
        syncEditFileUI();
    });

    $('removeEditFileBtn').addEventListener('click', () => {
        $('editFileIn').value = '';
        pendingEditFile = null;
        syncEditFileUI();
    });

    async function openText(rawKey) {
        if (busy) return;
        busy = true;

        closeEditMode();
        $('result').hidden = true;
        activeRootKey = null;
        activeAuthKeyB64 = '';
        activeFile = null;
        setProgress('recv', null);
        setMsg('recv', 'info', '<span class="spinner"></span>Đang tìm văn bản / tệp trên server…');

        try {
            // Bước 1: key -> authKey (và id) bằng HKDF
            const rootKey = ZKKeycode.decode(rawKey);
            const derived = await ZKCrypto.deriveKeys(rootKey);

            // Bước 2: server tra cứu theo id suy ra từ authKey (với tệp chia khối, chỉ tải Manifest vài trăm byte)
            const res = await fetch('/api/secret', {
                headers: { 'Authorization': 'Bearer ' + derived.authKeyB64 }
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || 'Không tìm thấy văn bản với key này.');
            }

            const container = new Uint8Array(await res.arrayBuffer());

            // Bước 3: giải mã tại máy (hỗ trợ cả v1 chỉ text, v2 tệp nhỏ, và v3 manifest tệp lớn chia khối)
            setMsg('recv', 'info', '<span class="spinner"></span>Đang giải mã trên máy bạn…');
            const payload = await ZKCrypto.decryptPayload(container, rootKey);

            activeRootKey = rootKey;
            activeAuthKeyB64 = derived.authKeyB64;
            renderDecryptedResult(payload.text, payload.file);
            $('result').hidden = false;
            setMsg('recv', null);
        } catch (err) {
            $('result').hidden = true;
            setMsg('recv', 'err', esc(err.message));
        } finally {
            busy = false;
        }
    }

    $('editBtn').addEventListener('click', () => {
        if (!activeRootKey) return;
        $('editPlain').value = $('textOut').textContent;
        $('editFileIn').value = '';
        pendingEditFile = activeFile ? { ...activeFile } : null;
        syncEditFileUI();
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

        if (!text && !pendingEditFile) {
            return setMsg('recv', 'err', 'Hãy nhập văn bản hoặc đính kèm tệp.');
        }
        if (words > MAX_WORDS) {
            return setMsg('recv', 'err', 'Vượt quá ' + MAX_WORDS + ' từ.');
        }

        busy = true;
        $('saveEditBtn').disabled = true;
        $('cancelEditBtn').disabled = true;
        setProgress('recv', null);
        setMsg('recv', 'info', '<span class="spinner"></span>Đang mã hoá lại và cập nhật lên server…');

        try {
            let sealed;
            let nextActiveFile = null;
            const putHeaders = {
                'Content-Type': 'application/octet-stream'
            };

            if (!pendingEditFile) {
                // Chỉ còn văn bản -> gói v1 (server sẽ tự xoá các khối tệp cũ nếu có)
                sealed = await ZKCrypto.encryptText(text, activeRootKey);
                putHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
            } else if (pendingEditFile.isNewLocalFile) {
                // Đổi sang tệp mới từ máy -> cắt khối 4 MB và đẩy lên blobId mới
                setProgress('recv', 0);
                const uploadedMeta = await uploadFileInChunks(
                    pendingEditFile.rawFile,
                    activeAuthKeyB64,
                    (done, total, bytesDone, bytesTotal) => {
                        const pct = bytesTotal > 0 ? Math.round((bytesDone / bytesTotal) * 100) : 100;
                        setProgress('recv', pct);
                        setMsg(
                            'recv',
                            'info',
                            '<span class="spinner"></span>Đang mã hoá &amp; tải tệp mới (khối ' +
                            done + '/' + total + ' · ' + pct + '%)…'
                        );
                    }
                );
                sealed = await ZKCrypto.encryptManifest({ text, file: uploadedMeta }, activeRootKey);
                putHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
                putHeaders['X-ZKV-Blob-Id'] = uploadedMeta.blobId;
                nextActiveFile = uploadedMeta;
            } else if (pendingEditFile.chunked) {
                // Giữ nguyên tệp chia khối hiện có, chỉ sửa văn bản -> KHÔNG cần upload lại các khối 4 MB!
                sealed = await ZKCrypto.encryptManifest({ text, file: pendingEditFile }, activeRootKey);
                putHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
                putHeaders['X-ZKV-Blob-Id'] = pendingEditFile.blobId;
                nextActiveFile = pendingEditFile;
            } else {
                // Gói v2 cũ có sẵn bytes trên RAM
                sealed = await ZKCrypto.encryptPayload({ text, file: pendingEditFile }, activeRootKey);
                putHeaders['Authorization'] = 'Bearer ' + sealed.authKeyB64;
                nextActiveFile = pendingEditFile;
            }

            const res = await fetch('/api/secret', {
                method: 'PUT',
                headers: putHeaders,
                body: sealed.container
            });

            if (!res.ok) {
                const info = await res.json().catch(() => ({}));
                throw new Error(info.message || ('Cập nhật thất bại (HTTP ' + res.status + ').'));
            }

            renderDecryptedResult(text, nextActiveFile);
            closeEditMode();
            setMsg('recv', 'ok', 'Đã cập nhật nội dung văn bản (key giữ nguyên).');
        } catch (err) {
            setMsg('recv', 'err', esc(err.message));
        } finally {
            busy = false;
            setProgress('recv', null);
            $('cancelEditBtn').disabled = false;
            refreshEditCounter();
        }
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
        setMsg('recv', 'info', '<span class="spinner"></span>Đang xoá văn bản khỏi server…');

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
            $('result').hidden = true;
            activeRootKey = null;
            activeAuthKeyB64 = '';
            activeFile = null;
            lastKey = '';
            setMsg('recv', 'ok', 'Đã xoá văn bản khỏi server. Key này không còn mở được nữa.');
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
            $('result').hidden = true;
            activeRootKey = null;
            activeAuthKeyB64 = '';
            activeFile = null;
            lastKey = '';

            if (value.trim() === '') {
                setMsg('recv', null);
            } else {
                // Hiện đúng lý do: thiếu ký tự, sai bảng chữ cái, hay bit đệm khác 0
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

        // Chờ một nhịp cho người dùng dán xong rồi tự động mở
        debounce = setTimeout(() => openText(value), 250);
    });

    /* ------------------------------------------------------------------ */
    /* Khởi động                                                           */
    /* ------------------------------------------------------------------ */

    refreshCounter();

    if (!window.ZKCrypto || !window.ZKKeycode) {
        setMsg('send', 'err', 'Không tải được thư viện mã hoá. Hãy mở qua http://localhost.');
    } else {
        // Đồng bộ hạn mức tệp thực tế từ cấu hình server (nếu đặt MAX_FILE_MB khác 2 GB)
        fetch('/api/health')
            .then((r) => (r.ok ? r.json() : null))
            .then((info) => {
                if (info && Number.isFinite(info.maxFileBytes) && info.maxFileBytes > 0) {
                    maxFileBytes = info.maxFileBytes;
                    const labelText = formatBytes(maxFileBytes);
                    if ($('maxLimitHero')) $('maxLimitHero').textContent = labelText;
                    if ($('fileInLabel')) $('fileInLabel').textContent = '📎 Đính kèm tệp (tuỳ chọn, ≤ ' + labelText + ')';
                }
            })
            .catch(() => {});
    }
})();
