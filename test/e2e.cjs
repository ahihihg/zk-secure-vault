/**
 * Kiểm thử End-to-End bằng Chrome headless cho ZK-Vault Drive:
 *   - Tạo kho mới 1 click, kiểm tra key ZKV1-…
 *   - Tạo cây thư mục lồng 2 cấp ("Công việc" -> "Dự án 2026")
 *   - Tạo, xem và sửa trực tiếp tệp văn bản .txt ngay trong thư mục con
 *   - Tải lên tệp lớn 9 MB (chia 3 khối 4 MB)
 *   - Mở kho trên tab thứ 2 chỉ bằng key, tìm kiếm theo đường dẫn, tải tệp 9 MB về máy
 *   - Đổi tên, xoá đệ quy nhánh thư mục và xoá toàn bộ kho
 *
 *   node test/e2e.cjs
 */
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const { createServer } = require('../src/server.js');

const CHROME = process.env.CHROME || [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'
].find((p) => fs.existsSync(p));

if (!CHROME) {
    console.log('Bỏ qua e2e: không tìm thấy Chrome/Edge. Đặt biến môi trường CHROME.');
    process.exit(0);
}

const DOCS = path.join(__dirname, '..', 'docs');
const PORT_DEBUG = 9336;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class CDP {
    constructor(ws) {
        this.ws = ws;
        this.id = 0;
        this.pending = new Map();
        this.errors = [];

        ws.addEventListener('message', (ev) => {
            const m = JSON.parse(ev.data);
            if (m.id && this.pending.has(m.id)) {
                const { resolve, reject } = this.pending.get(m.id);
                this.pending.delete(m.id);
                m.error ? reject(new Error(JSON.stringify(m.error))) : resolve(m.result);
            } else if (m.method === 'Runtime.exceptionThrown') {
                this.errors.push(m.params.exceptionDetails.text);
            }
        });
    }

    send(method, params = {}) {
        const id = ++this.id;
        return new Promise((resolve, reject) => {
            this.pending.set(id, { resolve, reject });
            this.ws.send(JSON.stringify({ id, method, params }));
        });
    }

    async eval(expr) {
        const r = await this.send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
        if (r.exceptionDetails) {
            throw new Error(r.exceptionDetails.text + ' ' + (r.exceptionDetails.exception?.description || ''));
        }
        return r.result.value;
    }

    async waitFor(expr, timeoutMs = 10000) {
        const end = Date.now() + timeoutMs;
        while (Date.now() < end) {
            if (await this.eval(expr)) return true;
            await sleep(80);
        }
        return false;
    }
}

async function openTab(url) {
    const res = await fetch('http://127.0.0.1:' + PORT_DEBUG + '/json/new?' + encodeURIComponent(url), { method: 'PUT' });
    const target = await res.json();

    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
        ws.addEventListener('open', resolve, { once: true });
        ws.addEventListener('error', reject, { once: true });
    });

    const cdp = new CDP(ws);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1120, height: 860, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url });
    await sleep(900);

    return { cdp, ws };
}

async function shot(cdp, file) {
    const png = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
    fs.mkdirSync(DOCS, { recursive: true });
    fs.writeFileSync(file, Buffer.from(png.data, 'base64'));
}

function createMemoryS3() {
    const objects = new Map();
    return {
        async putObject(key, data) { objects.set(key, Buffer.from(data)); return true; },
        async getObject(key) { return objects.has(key) ? Buffer.from(objects.get(key)) : null; },
        async deleteObject(key) { objects.delete(key); return true; }
    };
}

(async () => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkv-e2e-'));
    const vault = createServer({ dataDir, s3: createMemoryS3(), rateMaxPost: 400 });
    await new Promise((r) => vault.server.listen(0, '127.0.0.1', r));
    const origin = 'http://127.0.0.1:' + vault.server.address().port;

    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkv-chrome-'));
    const chrome = spawn(CHROME, [
        '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
        '--hide-scrollbars', '--remote-debugging-port=' + PORT_DEBUG, '--user-data-dir=' + userDataDir, 'about:blank'
    ], { stdio: 'ignore' });

    let fails = 0;
    const check = (cond, label, extra = '') => {
        console.log((cond ? '  ok   ' : '  FAIL ') + label + (extra ? '  -> ' + extra : ''));
        if (!cond) fails++;
    };

    const tabs = [];

    try {
        for (let i = 0; i < 60; i++) {
            try { await fetch('http://127.0.0.1:' + PORT_DEBUG + '/json/version'); break; }
            catch { await sleep(250); }
        }

        /* -------- Tab 1: Tạo kho & dựng cây thư mục + tệp -------- */
        const tab1 = await openTab(origin + '/');
        tabs.push(tab1.ws);
        const cdp = tab1.cdp;
        await cdp.eval(`(function(){
            window.__cspViolations = [];
            document.addEventListener('securitypolicyviolation', (e) => {
                window.__cspViolations.push(e.violatedDirective + ' -> ' + e.blockedURI);
            });
        })()`);

        check(await cdp.eval('!!window.ZKCrypto && !!window.ZKKeycode'), 'trang nạp được thư viện mã hoá');
        check((await cdp.eval(`getComputedStyle(document.getElementById('keyIn')).textTransform`)) === 'none',
            'ô nhập key không bị CSS đổi hoa/thường');

        // 1. Kiểm tra mặc định Không tự huỷ và tạo kho mới chỉ bằng 1 click
        check((await cdp.eval(`document.getElementById('createTtlSelect').value`)) === '0',
            'mặc định thời gian tự huỷ khi tạo kho là Không tự huỷ (0)');
        check((await cdp.eval(`document.title`)) === 'ZK-Vault', 'tiêu đề trang gọn đúng chuẩn ZK-Vault');
        await cdp.eval(`document.getElementById('createVaultBtn').click()`);
        check(await cdp.waitFor(`!document.getElementById('driveWorkspace').hidden && !document.getElementById('keyBox').hidden`),
            'bấm Tạo kho mới mở ngay không gian Drive và hiện key');
        check(await cdp.waitFor(`!document.getElementById('newVaultKeyModal').hidden && document.getElementById('newVaultKeyCode').textContent === document.getElementById('keyOut').textContent`),
            'hiển thị popup nhắc copy key ngay sau khi tạo kho mới');
        await cdp.eval(`document.getElementById('newVaultKeyCloseBtn').click()`);
        check(await cdp.waitFor(`document.getElementById('newVaultKeyModal').hidden`),
            'đóng popup nhắc copy key để thao tác kho');
        check((await cdp.eval(`document.getElementById('driveExpiry').textContent`)) === 'Không tự huỷ',
            'kho mới tạo hiển thị đúng trạng thái Không tự huỷ');

        // Đổi cấu hình tự huỷ của kho sang tuỳ chỉnh 2 giờ
        await cdp.eval(`(function(){
            document.getElementById('editExpiryBtn').click();
            const sel = document.getElementById('vaultTtlSelect');
            sel.value = 'custom';
            sel.dispatchEvent(new Event('change'));
            document.getElementById('vaultTtlValue').value = '2';
            document.getElementById('vaultTtlUnit').value = '3600';
            document.getElementById('expirySaveBtn').click();
        })()`);
        check(await cdp.waitFor(`document.getElementById('expiryConfigPanel').hidden && /Tự huỷ sau ~2 giờ/.test(document.getElementById('driveExpiry').textContent)`),
            'cấu hình hẹn giờ tự huỷ tuỳ chỉnh (2 giờ) ngay trong kho thành công');

        const keyText = await cdp.eval(`document.getElementById('keyOut').textContent`);
        check(/^ZKV1-[A-Za-z0-9_-]{43}$/.test(keyText), 'key đúng định dạng 48 ký tự', keyText.slice(0, 22) + '…');

        // 2. Tạo thư mục cấp 1: "Công việc"
        await cdp.eval(`(function(){
            document.getElementById('driveNewFolderBtn').click();
            document.getElementById('driveActionInput').value = 'Công việc';
            document.getElementById('driveActionConfirm').click();
        })()`);
        check(await cdp.waitFor(`/1 thư mục · 0 tệp · .* · v2/.test(document.getElementById('driveStats').textContent)`),
            'tạo thư mục cấp 1 "Công việc" thành công (v2)');

        // 3. Đi vào "Công việc" và tạo thư mục con cấp 2: "Dự án 2026"
        await cdp.eval(`document.querySelector('#driveList .drive-name-btn.is-folder').click()`);
        await cdp.eval(`(function(){
            document.getElementById('driveNewFolderBtn').click();
            document.getElementById('driveActionInput').value = 'Dự án 2026';
            document.getElementById('driveActionConfirm').click();
        })()`);
        check(await cdp.waitFor(`/2 thư mục · 0 tệp · .* · v3/.test(document.getElementById('driveStats').textContent)`),
            'tạo thư mục con cấp 2 "Dự án 2026" lồng bên trong (v3)');

        // 4. Mở "Dự án 2026" và tạo tệp văn bản .txt trực tiếp trên trình duyệt
        await cdp.eval(`document.querySelector('#driveList .drive-name-btn.is-folder').click()`);
        await cdp.eval(`(function(){
            document.getElementById('driveNewNoteBtn').click();
            document.getElementById('noteNameInput').value = 'ke-hoach.txt';
            document.getElementById('noteContentInput').value = 'Mục tiêu quý 4: hoàn thành ổ đĩa đám mây Zero-Knowledge.';
            document.getElementById('noteSaveBtn').click();
        })()`);
        check(await cdp.waitFor(`document.getElementById('noteEditorPanel').hidden && /2 thư mục · 1 tệp · .* · v4/.test(document.getElementById('driveStats').textContent)`),
            'tạo và mã hoá tệp văn bản ke-hoach.txt ngay trong thư mục cấp 2 (v4)');

        // 5. Xem & sửa lại tệp ke-hoach.txt trực tiếp
        await cdp.eval(`document.querySelector('#driveList .drive-name-btn').click()`);
        check(await cdp.waitFor(`!document.getElementById('noteEditorPanel').hidden`), 'mở lại tệp .txt để xem/sửa trực tiếp');
        check((await cdp.eval(`document.getElementById('noteContentInput').value`)).includes('ổ đĩa đám mây Zero-Knowledge'),
            'giải mã đúng nội dung tệp ke-hoach.txt');
        await cdp.eval(`(function(){
            document.getElementById('noteContentInput').value = 'Nội dung kế hoạch đã cập nhật phiên bản mới.';
            document.getElementById('noteSaveBtn').click();
        })()`);
        check(await cdp.waitFor(`document.getElementById('noteEditorPanel').hidden && /v5/.test(document.getElementById('driveStats').textContent)`),
            'cập nhật tệp .txt thành công và nâng lên v5');

        // 6. Quay ra Kho gốc và tải lên tệp lớn 9 MB (chia 3 khối 4 MB)
        await cdp.eval(`document.querySelector('#driveBreadcrumb .crumb-btn').click()`);
        await cdp.eval(`(function(){
            const size = 9 * 1024 * 1024;
            const buf = new Uint8Array(size);
            for (let i = 0; i < size; i += 4096) buf[i] = (i >> 12) & 0xff;
            const dt = new DataTransfer();
            dt.items.add(new File([buf], 'du-lieu-lon-9mb.bin', { type: 'application/octet-stream' }));
            const up = document.getElementById('driveUploadIn');
            up.files = dt.files;
            up.dispatchEvent(new Event('change'));
        })()`);
        check(await cdp.waitFor(`/2 thư mục · 2 tệp · .* · v6/.test(document.getElementById('driveStats').textContent)`, 15000),
            'tải lên tệp lớn 9 MB (3 khối 4 MB) thành công (v6)');
        check(/3 khối/.test(await cdp.eval(`document.getElementById('driveList').textContent`)),
            'danh sách kho hiển thị rõ 3 khối cho tệp 9 MB');

        await shot(cdp, path.join(DOCS, 'screenshot-send.png'));

        // Kiểm tra F5 / Reload trang vẫn giữ nguyên phiên kho đang mở (không văng ra màn hình tạo kho)
        await cdp.send('Page.reload', { ignoreCache: true });
        check(await cdp.waitFor(`!document.getElementById('driveWorkspace').hidden && document.getElementById('accessPanel').hidden && document.getElementById('keyOut').textContent === ${JSON.stringify(keyText)} && /2 thư mục · 2 tệp/.test(document.getElementById('driveStats').textContent)`),
            'reload lại trang vẫn tự khôi phục đúng kho đang mở');

        /* -------- Tab 2: Mở lại kho bằng key, tìm kiếm, tải tệp 9 MB & xoá -------- */
        const tab2 = await openTab(origin + '/');
        tabs.push(tab2.ws);

        await tab2.cdp.eval(`(function(){
            window.__cspViolations = [];
            document.addEventListener('securitypolicyviolation', (e) => {
                window.__cspViolations.push(e.violatedDirective + ' -> ' + e.blockedURI);
            });
            window.__downloadedBytes = -1;
            window.__savedFilename = '';
            window.__savedWriteCalls = 0;
            window.__savedClosed = false;
            window.__revokedUrls = [];
            window.showSaveFilePicker = async function(opts) {
                window.__savedFilename = (opts && opts.suggestedName) || '';
                window.__downloadedBytes = 0;
                window.__savedWriteCalls = 0;
                window.__savedClosed = false;
                return {
                    async createWritable() {
                        return {
                            async write(data) {
                                window.__savedWriteCalls++;
                                window.__downloadedBytes += data.byteLength != null ? data.byteLength : data.size;
                            },
                            async close() {
                                window.__savedClosed = true;
                            },
                            async abort() {
                                window.__savedClosed = false;
                            }
                        };
                    }
                };
            };
            const origRevoke = URL.revokeObjectURL.bind(URL);
            URL.revokeObjectURL = function(url) {
                window.__revokedUrls.push(url);
                return origRevoke(url);
            };
            const el = document.getElementById('keyIn');
            el.value = ${JSON.stringify(keyText)};
            el.dispatchEvent(new Event('input'));
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('driveWorkspace').hidden`),
            'dán key ở máy khác là tự động giải mã mở kho');
        check(/Tự huỷ sau ~2 giờ/.test(await tab2.cdp.eval(`document.getElementById('driveExpiry').textContent`)),
            'mở kho trên máy khác giữ nguyên cấu hình hẹn giờ tự huỷ 2 giờ');

        // Chuyển cấu hình kho về lại Không tự huỷ
        await tab2.cdp.eval(`(function(){
            document.getElementById('editExpiryBtn').click();
            const sel = document.getElementById('vaultTtlSelect');
            sel.value = '0';
            sel.dispatchEvent(new Event('change'));
            document.getElementById('expirySaveBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('expiryConfigPanel').hidden && document.getElementById('driveExpiry').textContent === 'Không tự huỷ'`),
            'chuyển cấu hình kho về Không tự huỷ thành công');

        // Tải xuống tệp 9 MB từ 3 khối (ghi trực tiếp từng khối qua showSaveFilePicker)
        await tab2.cdp.eval(`document.querySelector('#driveList .download-item-btn').click()`);
        check(await tab2.cdp.waitFor(
            `window.__savedClosed === true && window.__savedWriteCalls === 3 && window.__downloadedBytes === ${9 * 1024 * 1024} && window.__savedFilename === 'du-lieu-lon-9mb.bin'`,
            15000
        ), 'tải xuống & ghi trực tiếp 3 khối (9 MB) ra đĩa qua showSaveFilePicker');

        // Tìm kiếm "ke-hoach" từ thư mục gốc & kiểm tra Fuzzy Search (gõ sai lỗi chính tả) + Block View + Mở gần đây
        check(await tab2.cdp.eval(`document.getElementById('driveList').classList.contains('is-grid-view') && document.querySelectorAll('#driveList .drive-card.is-folder-card').length === 1 && document.querySelectorAll('#driveList .drive-card.is-file-card').length === 1`),
            'mặc định hiển thị thư mục và tệp dưới dạng các Block/Card kiểu Google Drive');
        check(await tab2.cdp.eval(`!document.getElementById('recentSection').hidden && document.querySelectorAll('#recentList .recent-card').length >= 1 && /du-lieu-lon-9mb\\.bin/.test(document.getElementById('recentList').textContent)`),
            'khu vực Đề xuất mở gần đây hiển thị tệp vừa thao tác');

        await tab2.cdp.eval(`document.getElementById('viewListBtn').click()`);
        check(await tab2.cdp.eval(`document.getElementById('driveList').classList.contains('is-list-view') && !document.getElementById('driveListHead').hidden`),
            'chuyển sang chế độ Danh sách hoạt động chính xác');
        await tab2.cdp.eval(`document.getElementById('viewGridBtn').click()`);
        check(await tab2.cdp.eval(`document.getElementById('driveList').classList.contains('is-grid-view') && document.getElementById('driveListHead').hidden`),
            'chuyển lại chế độ Block/Lưới hoạt động chính xác');

        // Kiểm tra tìm kiếm chịu lỗi gõ sai (kehocah -> ke-hoach.txt) & lọc theo loại
        await tab2.cdp.eval(`(function(){
            const s = document.getElementById('driveSearch');
            s.value = 'kehocah';
            s.dispatchEvent(new Event('input'));
        })()`);
        check(await tab2.cdp.eval(`/ke-hoach\\.txt/.test(document.getElementById('driveList').textContent) && /Gợi ý sửa lỗi gõ/.test(document.getElementById('driveList').textContent)`),
            'thuật toán Damerau-Levenshtein tìm ra ke-hoach.txt ngay cả khi gõ sai thành "kehocah"');

        await tab2.cdp.eval(`(function(){
            const s = document.getElementById('driveSearch');
            s.value = 'ke-hoach';
            s.dispatchEvent(new Event('input'));
        })()`);
        check(await tab2.cdp.eval(`/Công việc \\/ Dự án 2026/.test(document.getElementById('driveList').textContent) && document.querySelectorAll('#driveList mark.search-hit').length > 0`),
            'tìm kiếm client-side hiện đúng tệp kèm đường dẫn thư mục lồng nhau và highlight khớp');

        await tab2.cdp.eval(`document.querySelector('#driveFilterBar .filter-chip[data-filter="image"]').click()`);
        check(await tab2.cdp.eval(`!/ke-hoach\\.txt/.test(document.getElementById('driveList').textContent)`),
            'bộ lọc loại Ảnh lọc bỏ tệp văn bản khi tìm kiếm');
        await tab2.cdp.eval(`document.querySelector('#driveFilterBar .filter-chip[data-filter="all"]').click()`);

        await shot(tab2.cdp, path.join(DOCS, 'screenshot-open.png'));

        // Xoá từ khoá tìm kiếm bằng nút Clear, xoá thư mục "Công việc" -> xoá đệ quy nhánh con nhưng giữ nguyên tệp 9 MB ở gốc!
        await tab2.cdp.eval(`document.getElementById('driveSearchClearBtn').click()`);
        await tab2.cdp.eval(`document.querySelector('#driveList .drive-row button.danger').click()`);
        check(await tab2.cdp.waitFor(`/0 thư mục · 1 tệp · .* · v7/.test(document.getElementById('driveStats').textContent)`),
            'xoá thư mục cha tự động xoá đệ quy nhánh con và giữ nguyên tệp ở gốc (v7)');

        // Kiểm thử trình xem trước an toàn (Ảnh PNG, PDF hợp lệ & chặn PDF giả mạo HTML)
        await tab2.cdp.eval(`(async function(){
            const canvas = document.createElement('canvas');
            canvas.width = 48;
            canvas.height = 32;
            const ctx = canvas.getContext('2d');
            ctx.fillStyle = '#0f766e';
            ctx.fillRect(0, 0, 48, 32);
            const pngBlob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));

            const pdfText = [
                '%PDF-1.4',
                '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
                '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
                '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >> endobj',
                'xref',
                '0 4',
                '0000000000 65535 f ',
                '0000000009 00000 n ',
                '0000000058 00000 n ',
                '0000000115 00000 n ',
                'trailer << /Size 4 /Root 1 0 R >>',
                'startxref',
                '184',
                '%%EOF'
            ].join('\\n');
            const fakePdfHtml = '<!doctype html><html><body><script>window.__xssPreview = true;</script></body></html>';

            const dt = new DataTransfer();
            dt.items.add(new File([pngBlob], 'anh-mau.png', { type: 'image/png' }));
            dt.items.add(new File([pdfText], 'tai-lieu.pdf', { type: 'application/pdf' }));
            dt.items.add(new File([fakePdfHtml], 'gia-mao.pdf', { type: 'application/pdf' }));

            const up = document.getElementById('driveUploadIn');
            up.files = dt.files;
            up.dispatchEvent(new Event('change'));
        })()`);
        check(await tab2.cdp.waitFor(`/0 thư mục · 4 tệp · .* · v8/.test(document.getElementById('driveStats').textContent)`, 15000),
            'tải lên ảnh PNG, PDF hợp lệ và PDF giả mạo để test xem trước (v8)');

        // 1. Mở xem trước ảnh PNG (anh-mau.png)
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const imgRow = rows.find((r) => r.textContent.includes('anh-mau.png'));
            imgRow.querySelector('.preview-item-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('previewModal').hidden && !document.getElementById('previewImageViewport').hidden && document.getElementById('previewImg').naturalWidth === 48`),
            'xem trước ảnh PNG giải mã cục bộ hiển thị đúng kích thước (48×32 px)');
        check(await tab2.cdp.eval(`document.getElementById('previewImg').src.startsWith('blob:') && /48 × 32 px/.test(document.getElementById('previewMeta').textContent)`),
            'ảnh xem trước dùng Blob URL và hiển thị metadata kích thước ảnh');

        // Phóng to & xoay ảnh hoàn toàn qua CSS class (tuân thủ CSP style-src self)
        await tab2.cdp.eval(`(function(){
            document.getElementById('previewZoomInBtn').click();
            document.getElementById('previewRotateBtn').click();
        })()`);
        check(await tab2.cdp.eval(`document.getElementById('previewImg').classList.contains('preview-zoom-100') && document.getElementById('previewImg').classList.contains('preview-rot-90')`),
            'phóng to và xoay ảnh hoạt động qua CSS class không dùng inline style');

        // 2. Bấm mũi tên chuyển sang tệp tiếp theo (gia-mao.pdf — sắp xếp theo tên: anh-mau.png -> gia-mao.pdf -> tai-lieu.pdf)
        await tab2.cdp.eval(`document.getElementById('previewNextBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('previewError').hidden && document.getElementById('previewPdfFrame').hidden`),
            'chặn hiển thị PDF giả mạo HTML nhờ kiểm chứng chữ ký %PDF- sau giải mã');
        check(await tab2.cdp.eval(`!window.__xssPreview`),
            'không thực thi bất kỳ script nào từ tệp giả mạo PDF');

        // 3. Chuyển tiếp sang PDF hợp lệ (tai-lieu.pdf)
        await tab2.cdp.eval(`document.getElementById('previewNextBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('previewPdfFrame').hidden && document.getElementById('previewPdfFrame').src.startsWith('blob:')`),
            'xem trước PDF hợp lệ trong iframe bằng Blob URL an toàn');
        await sleep(350);

        // 4. Đóng trình xem trước -> tự huỷ Blob URL khỏi bộ nhớ
        const revokedBefore = await tab2.cdp.eval(`window.__revokedUrls.length`);
        await tab2.cdp.eval(`document.getElementById('previewCloseBtn').click()`);
        check(await tab2.cdp.eval(`document.getElementById('previewModal').hidden && window.__revokedUrls.length > ${revokedBefore}`),
            'đóng trình xem trước tự động revoke Blob URL khỏi bộ nhớ trình duyệt');

        // 5. Chia sẻ riêng lẻ 1 tệp (Read-Only Share Link) & mở trên Tab 3 hoàn toàn không có key kho
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const imgRow = rows.find((r) => r.textContent.includes('anh-mau.png'));
            imgRow.querySelector('.share-item-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareModal').hidden`),
            'mở hộp thoại Chia sẻ riêng lẻ cho tệp anh-mau.png');

        await tab2.cdp.eval(`document.getElementById('createShareLinkBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareResultBox').hidden && /\\/#s=[A-Za-z0-9_-]{43}$/.test(document.getElementById('shareLinkOutput').value)`),
            'tạo liên kết chia sẻ chỉ đọc chứa shareKey trong URL fragment (#s=...)');
        const shareUrl = await tab2.cdp.eval(`document.getElementById('shareLinkOutput').value`);

        const tab3 = await openTab(shareUrl);
        tabs.push(tab3.ws);
        await tab3.cdp.eval(`(function(){
            window.__cspViolations = [];
            document.addEventListener('securitypolicyviolation', (e) => {
                window.__cspViolations.push(e.violatedDirective + ' -> ' + e.blockedURI);
            });
            window.__shareSavedBytes = 0;
            window.__shareSavedFilename = '';
            window.__shareSavedClosed = false;
            window.showSaveFilePicker = async function(opts) {
                window.__shareSavedFilename = (opts && opts.suggestedName) || '';
                window.__shareSavedBytes = 0;
                window.__shareSavedClosed = false;
                return {
                    async createWritable() {
                        return {
                            async write(data) {
                                window.__shareSavedBytes += data.byteLength != null ? data.byteLength : data.size;
                            },
                            async close() {
                                window.__shareSavedClosed = true;
                            },
                            async abort() {
                                window.__shareSavedClosed = false;
                            }
                        };
                    }
                };
            };
        })()`);
        check(await tab3.cdp.waitFor(`!document.getElementById('shareStage').hidden && !document.getElementById('shareViewImageWrap').hidden && document.getElementById('shareViewImg').naturalWidth === 48`),
            'người nhận mở liên kết #s=... xem được đúng ảnh anh-mau.png (48×32 px) ở chế độ Chỉ đọc');
        check(await tab3.cdp.eval(`document.getElementById('driveWorkspace').hidden && document.getElementById('shareViewModeBadge').textContent === 'Chỉ đọc'`),
            'trang chia sẻ cách ly hoàn toàn, không hiển thị không gian kho hay tệp khác');

        await tab3.cdp.eval(`document.getElementById('shareViewDownloadBtn').click()`);
        check(await tab3.cdp.waitFor(
            `window.__shareSavedClosed === true && window.__shareSavedBytes > 0 && window.__shareSavedFilename === 'anh-mau.png'`,
            10000
        ), 'người nhận tải tệp chia sẻ anh-mau.png ra đĩa qua showSaveFilePicker');

        // Chủ kho bấm Thu hồi liên kết trong hộp thoại chia sẻ -> Tab 3 tải lại bị chặn
        await tab2.cdp.eval(`document.querySelector('#shareActiveList .revoke-share-btn').click()`);
        check(await tab2.cdp.waitFor(`/Chưa có liên kết chia sẻ nào/.test(document.getElementById('shareActiveList').textContent)`),
            'chủ kho thu hồi liên kết chia sẻ thành công');
        await tab2.cdp.eval(`document.getElementById('shareModalCloseBtn').click()`);

        const tab4 = await openTab(shareUrl);
        tabs.push(tab4.ws);
        check(await tab4.cdp.waitFor(`!document.getElementById('shareViewError').hidden && /thu hồi|không tồn tại/i.test(document.getElementById('shareViewErrorText').textContent)`),
            'liên kết đã thu hồi không còn truy cập được nữa');

        // 6. Chia sẻ THƯ MỤC chỉ đọc + Tự động đồng bộ khi tải thêm tệp (Live Sync)
        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewFolderBtn').click();
            document.getElementById('driveActionInput').value = 'Tài liệu chia sẻ';
            document.getElementById('driveActionConfirm').click();
        })()`);
        check(await tab2.cdp.waitFor(`/Tài liệu chia sẻ/.test(document.getElementById('driveList').textContent)`),
            'tạo thư mục "Tài liệu chia sẻ" ở gốc');

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('Tài liệu chia sẻ'));
            row.querySelector('.drive-name-btn.is-folder').click();
        })()`);
        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewFolderBtn').click();
            document.getElementById('driveActionInput').value = 'Báo cáo';
            document.getElementById('driveActionConfirm').click();
        })()`);
        check(await tab2.cdp.waitFor(`/Báo cáo/.test(document.getElementById('driveList').textContent)`),
            'tạo thư mục con "Báo cáo" bên trong thư mục sắp chia sẻ');

        await tab2.cdp.eval(`document.querySelector('#driveList .drive-name-btn.is-folder').click()`);
        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewNoteBtn').click();
            document.getElementById('noteNameInput').value = 'ban-dau.txt';
            document.getElementById('noteContentInput').value = 'Tệp có sẵn trước khi chia sẻ thư mục.';
            document.getElementById('noteSaveBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('noteEditorPanel').hidden && /ban-dau\\.txt/.test(document.getElementById('driveList').textContent)`),
            'tạo tệp ban-dau.txt bên trong thư mục con Báo cáo');

        await tab2.cdp.eval(`document.querySelector('#driveBreadcrumb .crumb-btn').click()`);
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('Tài liệu chia sẻ'));
            row.querySelector('.share-item-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareModal').hidden && /Chia sẻ thư mục/.test(document.getElementById('shareModalTitle').textContent)`),
            'mở hộp thoại chia sẻ thư mục "Tài liệu chia sẻ"');

        await tab2.cdp.eval(`document.getElementById('createShareLinkBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareResultBox').hidden && /\\/#s=[A-Za-z0-9_-]{43}$/.test(document.getElementById('shareLinkOutput').value)`),
            'tạo liên kết chia sẻ thư mục chỉ đọc (#s=...)');
        const folderShareUrl = await tab2.cdp.eval(`document.getElementById('shareLinkOutput').value`);
        await tab2.cdp.eval(`document.getElementById('shareModalCloseBtn').click()`);
        check(await tab2.cdp.waitFor(`/Đang chia sẻ/.test(document.getElementById('driveList').textContent)`),
            'thư mục hiển thị trạng thái "Đang chia sẻ" trong Drive chủ kho');

        const tab5 = await openTab(folderShareUrl);
        tabs.push(tab5.ws);
        await tab5.cdp.eval(`(function(){
            window.__cspViolations = [];
            document.addEventListener('securitypolicyviolation', (e) => {
                window.__cspViolations.push(e.violatedDirective + ' -> ' + e.blockedURI);
            });
            window.__folderSavedBytes = 0;
            window.__folderSavedFilename = '';
            window.__folderSavedClosed = false;
            window.showSaveFilePicker = async function(opts) {
                window.__folderSavedFilename = (opts && opts.suggestedName) || '';
                window.__folderSavedBytes = 0;
                window.__folderSavedClosed = false;
                return {
                    async createWritable() {
                        return {
                            async write(data) {
                                window.__folderSavedBytes += data.byteLength != null ? data.byteLength : data.size;
                            },
                            async close() {
                                window.__folderSavedClosed = true;
                            },
                            async abort() {
                                window.__folderSavedClosed = false;
                            }
                        };
                    }
                };
            };
        })()`);

        check(await tab5.cdp.waitFor(`!document.getElementById('shareStage').hidden && !document.getElementById('shareViewFolderWrap').hidden && /Báo cáo/.test(document.getElementById('shareFolderList').textContent)`),
            'người nhận mở link thư mục thấy giao diện duyệt thư mục chỉ đọc');
        check(await tab5.cdp.eval(`document.querySelectorAll('#shareFolderList .row-text-btn.danger').length === 0 && !document.body.textContent.includes('ngoai-thu-muc')`),
            'trang thư mục chia sẻ không có nút sửa/xoá và cách ly hoàn toàn');

        await tab5.cdp.eval(`document.querySelector('#shareFolderList .drive-name-btn.is-folder').click()`);
        check(await tab5.cdp.waitFor(`/ban-dau\\.txt/.test(document.getElementById('shareFolderList').textContent)`),
            'người nhận điều hướng vào thư mục con "Báo cáo" thấy ban-dau.txt');

        await tab5.cdp.eval(`document.querySelector('#shareFolderList .share-folder-view-btn').click()`);
        check(await tab5.cdp.waitFor(`!document.getElementById('shareViewTextWrap').hidden && /Tệp có sẵn trước khi chia sẻ thư mục/.test(document.getElementById('shareViewText').textContent)`),
            'người nhận mở xem nội dung ban-dau.txt trong thư mục chia sẻ');

        await tab5.cdp.eval(`document.getElementById('shareViewBackToFolderBtn').click()`);
        check(await tab5.cdp.waitFor(`!document.getElementById('shareViewFolderWrap').hidden`),
            'bấm Quay lại thư mục đưa về đúng danh sách thư mục chia sẻ');

        await tab5.cdp.eval(`document.querySelector('#shareFolderList .share-folder-download-btn').click()`);
        check(await tab5.cdp.waitFor(
            `window.__folderSavedClosed === true && window.__folderSavedBytes > 0 && window.__folderSavedFilename === 'ban-dau.txt'`,
            10000
        ), 'người nhận tải ban-dau.txt từ thư mục chia sẻ ra đĩa qua showSaveFilePicker');

        // Chủ kho tải thêm tệp moi-them.txt vào thư mục con Báo cáo -> tự đồng bộ sang link chia sẻ cũ
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('Tài liệu chia sẻ'));
            row.querySelector('.drive-name-btn.is-folder').click();
        })()`);
        await tab2.cdp.eval(`document.querySelector('#driveList .drive-name-btn.is-folder').click()`);
        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewNoteBtn').click();
            document.getElementById('noteNameInput').value = 'moi-them.txt';
            document.getElementById('noteContentInput').value = 'Nội dung mới đồng bộ tự động sau khi tạo link!';
            document.getElementById('noteSaveBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('noteEditorPanel').hidden && /moi-them\\.txt/.test(document.getElementById('driveList').textContent)`),
            'chủ kho tạo thêm moi-them.txt trong thư mục đã chia sẻ');
        await sleep(300);

        // Người nhận bấm Làm mới trên đúng URL #s=... cũ -> thấy ngay moi-them.txt!
        await tab5.cdp.eval(`document.getElementById('shareViewRefreshBtn').click()`);
        check(await tab5.cdp.waitFor(`/moi-them\\.txt/.test(document.getElementById('shareFolderList').textContent)`, 10000),
            'người nhận bấm Làm mới thấy ngay tệp moi-them.txt vừa đồng bộ trên cùng URL cũ');

        await tab5.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#shareFolderList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('moi-them.txt'));
            row.querySelector('.share-folder-view-btn').click();
        })()`);
        check(await tab5.cdp.waitFor(`!document.getElementById('shareViewTextWrap').hidden && /đồng bộ tự động sau khi tạo link/.test(document.getElementById('shareViewText').textContent)`),
            'người nhận giải mã đọc được tệp moi-them.txt vừa đồng bộ');
        await tab5.cdp.eval(`document.getElementById('shareViewBackToFolderBtn').click()`);

        // 7. Tải cả thư mục thành tệp .zip (cả phía Chủ kho lẫn Người nhận thư mục chia sẻ)
        await tab5.cdp.eval(`document.querySelector('#shareFolderBreadcrumb .crumb-btn').click()`);
        await tab5.cdp.eval(`(function(){
            window.__zipChunks = [];
            window.showSaveFilePicker = async function(opts) {
                window.__folderSavedFilename = (opts && opts.suggestedName) || '';
                window.__folderSavedBytes = 0;
                window.__folderSavedClosed = false;
                window.__zipChunks = [];
                return {
                    async createWritable() {
                        return {
                            async write(data) {
                                const u8 = data instanceof Uint8Array ? data : new Uint8Array(data);
                                window.__zipChunks.push(u8.slice());
                                window.__folderSavedBytes += u8.byteLength;
                            },
                            async close() { window.__folderSavedClosed = true; },
                            async abort() { window.__folderSavedClosed = false; }
                        };
                    }
                };
            };
            document.getElementById('shareViewDownloadFolderBtn').click();
        })()`);
        check(await tab5.cdp.waitFor(
            `window.__folderSavedClosed === true && window.__folderSavedFilename === 'Tài liệu chia sẻ.zip' && window.__folderSavedBytes > 100`,
            10000
        ), 'người nhận tải cả thư mục chia sẻ thành tệp .zip qua showSaveFilePicker');

        const tab5ZipCheck = await tab5.cdp.eval(`(function(){
            const total = window.__zipChunks.reduce((s, c) => s + c.byteLength, 0);
            const all = new Uint8Array(total);
            let p = 0;
            for (const c of window.__zipChunks) { all.set(c, p); p += c.byteLength; }
            const text = new TextDecoder('utf-8', { fatal: false }).decode(all);
            const sigOk = all[0] === 0x50 && all[1] === 0x4b && all[2] === 0x03 && all[3] === 0x04;
            const eocdOk = all[total - 22] === 0x50 && all[total - 21] === 0x4b && all[total - 20] === 0x05 && all[total - 19] === 0x06;
            return sigOk && eocdOk && text.includes('ban-dau.txt') && text.includes('moi-them.txt') && text.includes('đồng bộ tự động sau khi tạo link');
        })()`);
        check(tab5ZipCheck, 'tệp .zip người nhận tải về đúng chuẩn PKZIP và chứa đủ các tệp đã giải mã');

        await tab2.cdp.eval(`document.querySelector('#driveBreadcrumb .crumb-btn').click()`);
        await tab2.cdp.eval(`(function(){
            window.__ownerZipChunks = [];
            window.showSaveFilePicker = async function(opts) {
                window.__savedFilename = (opts && opts.suggestedName) || '';
                window.__downloadedBytes = 0;
                window.__savedClosed = false;
                window.__ownerZipChunks = [];
                return {
                    async createWritable() {
                        return {
                            async write(data) {
                                const u8 = data instanceof Uint8Array ? data : new Uint8Array(data);
                                window.__ownerZipChunks.push(u8.slice());
                                window.__downloadedBytes += u8.byteLength;
                            },
                            async close() { window.__savedClosed = true; },
                            async abort() { window.__savedClosed = false; }
                        };
                    }
                };
            };
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('Tài liệu chia sẻ'));
            row.querySelector('.download-folder-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(
            `window.__savedClosed === true && window.__savedFilename === 'Tài liệu chia sẻ.zip' && window.__downloadedBytes > 100`,
            10000
        ), 'chủ kho tải cả thư mục thành tệp .zip qua nút Tải trên dòng thư mục');

        const tab2ZipCheck = await tab2.cdp.eval(`(function(){
            const total = window.__ownerZipChunks.reduce((s, c) => s + c.byteLength, 0);
            const all = new Uint8Array(total);
            let p = 0;
            for (const c of window.__ownerZipChunks) { all.set(c, p); p += c.byteLength; }
            const text = new TextDecoder('utf-8', { fatal: false }).decode(all);
            const sigOk = all[0] === 0x50 && all[1] === 0x4b && all[2] === 0x03 && all[3] === 0x04;
            const eocdOk = all[total - 22] === 0x50 && all[total - 21] === 0x4b && all[total - 20] === 0x05 && all[total - 19] === 0x06;
            return sigOk && eocdOk && text.includes('ban-dau.txt') && text.includes('moi-them.txt');
        })()`);
        check(tab2ZipCheck, 'tệp .zip chủ kho tải về đúng chuẩn PKZIP và chứa đủ cây thư mục con');

        // Chủ kho xoá thư mục "Tài liệu chia sẻ" -> tự động thu hồi liên kết chia sẻ thư mục
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('Tài liệu chia sẻ'));
            row.querySelector('button.danger').click();
        })()`);
        check(await tab2.cdp.waitFor(`!/Tài liệu chia sẻ/.test(document.getElementById('driveList').textContent)`),
            'chủ kho xoá thư mục "Tài liệu chia sẻ" thành công');
        await sleep(300);

        await tab5.cdp.eval(`document.getElementById('shareViewRefreshBtn').click()`);
        check(await tab5.cdp.waitFor(`!document.getElementById('shareViewError').hidden && /thu hồi|không tồn tại/i.test(document.getElementById('shareViewErrorText').textContent)`),
            'xoá thư mục tự động thu hồi liên kết chia sẻ thư mục (tab người nhận bị chặn)');

        /* -------- Lịch sử phiên bản tệp & So sánh khác biệt LCS -------- */
        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewNoteBtn').click();
            document.getElementById('noteNameInput').value = 'lich-su-test.txt';
            document.getElementById('noteContentInput').value = 'Dòng 1: Khởi tạo\\nDòng 2: Nội dung ban đầu\\nDòng 3: Kết thúc';
            document.getElementById('noteSaveBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('noteEditorPanel').hidden && /lich-su-test\\.txt/.test(document.getElementById('driveList').textContent)`),
            'tạo tệp lich-su-test.txt (v1) để kiểm tra lịch sử phiên bản');

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('lich-su-test.txt'));
            row.querySelector('.drive-name-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('noteEditorPanel').hidden`),
            'mở lại lich-su-test.txt để cập nhật lên v2');

        await tab2.cdp.eval(`(function(){
            document.getElementById('noteContentInput').value = 'Dòng 1: Khởi tạo\\nDòng 2: Nội dung đã chỉnh sửa\\nDòng 3: Kết thúc\\nDòng 4: Bổ sung mới';
            document.getElementById('noteSaveBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('noteEditorPanel').hidden && /Lịch sử \\(2\\)/.test(document.getElementById('driveList').textContent)`),
            'lưu phiên bản v2 và nút Lịch sử hiển thị số lượng (2)');

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('lich-su-test.txt'));
            row.querySelector('.history-item-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('versionModal').hidden && document.querySelectorAll('#versionList .version-row').length === 2`),
            'mở hộp thoại Lịch sử phiên bản hiển thị đủ v2 (Hiện tại) và v1');

        check(await tab2.cdp.waitFor(`document.querySelectorAll('#versionDiffTable tbody tr').length >= 4 && /%/.test(document.getElementById('versionDiffStats').textContent)`),
            'tự động chạy thuật toán LCS Diff và hiển thị bảng so sánh + tỷ lệ tương đồng');

        const diffTokensOk = await tab2.cdp.eval(`(function(){
            const stats = document.getElementById('versionDiffStats').textContent;
            const hasDelTok = document.querySelectorAll('#versionDiffTable .diff-tok-del').length > 0;
            const hasAddTok = document.querySelectorAll('#versionDiffTable .diff-tok-add').length > 0;
            const hasNewLine = /Bổ sung mới/.test(document.getElementById('versionDiffTable').textContent);
            return /\\+2 thêm/.test(stats) && /-1 xoá/.test(stats) && /LCS DP/.test(stats) && hasDelTok && hasAddTok && hasNewLine;
        })()`);
        check(diffTokensOk, 'highlight đúng token thay đổi trong dòng và thống kê thêm/xoá bằng LCS DP');

        // Tải lên phiên bản v3 từ modal lịch sử
        await tab2.cdp.eval(`(function(){
            const dt = new DataTransfer();
            dt.items.add(new File(['Dòng 1: Khởi tạo\\nPhiên bản thứ ba từ upload'], 'lich-su-test.txt', { type: 'text/plain' }));
            const up = document.getElementById('versionUploadIn');
            up.files = dt.files;
            up.dispatchEvent(new Event('change'));
        })()`);
        check(await tab2.cdp.waitFor(`document.querySelectorAll('#versionList .version-row').length === 3 && /v3/.test(document.getElementById('versionList').textContent)`),
            'tải lên phiên bản v3 trực tiếp trong hộp thoại Lịch sử thành công');

        // Khôi phục bản v1 (dòng cuối cùng) -> tạo v4
        await tab2.cdp.eval(`(function(){
            const rows = document.querySelectorAll('#versionList .version-row');
            const v1Row = rows[rows.length - 1];
            v1Row.querySelector('.restore-version-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.querySelectorAll('#versionList .version-row').length === 3 && /v4/.test(document.getElementById('versionList').textContent) && /v3/.test(document.getElementById('versionList').textContent)`),
            'khôi phục bản v1 thành v4 mà vẫn giữ nguyên v3 và v2 trong lịch sử');

        await tab2.cdp.eval(`document.getElementById('versionModalCloseBtn').click()`);
        check(await tab2.cdp.waitFor(`document.getElementById('versionModal').hidden`),
            'đóng hộp thoại Lịch sử phiên bản');

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('lich-su-test.txt'));
            row.querySelector('.drive-name-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('noteEditorPanel').hidden`),
            'mở lại tệp sau khi khôi phục để kiểm chứng nội dung');
        check((await tab2.cdp.eval(`document.getElementById('noteContentInput').value`)) === 'Dòng 1: Khởi tạo\nDòng 2: Nội dung ban đầu\nDòng 3: Kết thúc',
            'nội dung tệp đã khôi phục khớp 100% với bản v1');
        await tab2.cdp.eval(`document.getElementById('noteCancelBtn').click()`);

        // Mở lại lịch sử và xoá 1 bản cũ
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('lich-su-test.txt'));
            row.querySelector('.history-item-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('versionModal').hidden && document.querySelectorAll('#versionList .version-row').length === 3`),
            'mở lại Lịch sử phiên bản có 3 bản (v4, v3, v2)');
        await tab2.cdp.eval(`document.querySelector('#versionList .delete-version-btn').click()`);
        check(await tab2.cdp.waitFor(`document.querySelectorAll('#versionList .version-row').length === 2`),
            'xoá 1 phiên bản lịch sử thành công (còn 2 bản)');
        await tab2.cdp.eval(`document.getElementById('versionModalCloseBtn').click()`);

        // Kiểm chứng Đề xuất mở gần đây hiển thị lich-su-test.txt với nhãn "Vừa mở" & mở thẳng từ thẻ đề xuất
        check(await tab2.cdp.waitFor(`!document.getElementById('recentSection').hidden && /lich-su-test\\.txt/.test(document.getElementById('recentList').textContent) && /Vừa mở/.test(document.getElementById('recentList').textContent)`),
            'Đề xuất mở gần đây cập nhật tệp vừa thao tác kèm nhãn "Vừa mở"');
        await tab2.cdp.eval(`(function(){
            const cards = Array.from(document.querySelectorAll('#recentList .recent-card'));
            const c = cards.find((el) => el.textContent.includes('lich-su-test.txt'));
            c.click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('noteEditorPanel').hidden && document.getElementById('noteNameInput').value === 'lich-su-test.txt'`),
            'bấm vào thẻ trong Mở gần đây mở trực tiếp tệp đó');
        await tab2.cdp.eval(`document.getElementById('noteCancelBtn').click()`);

        // Đóng kho -> xác minh 0 byte localStorage -> mở lại bằng key và kiểm chứng Mở gần đây được đồng bộ từ Drive Manifest 0x05
        await tab2.cdp.eval(`document.getElementById('lockVaultBtn').click()`);
        check(await tab2.cdp.waitFor(`document.getElementById('driveWorkspace').hidden && !document.getElementById('accessPanel').hidden`),
            'đóng kho và đồng bộ recentAccess vào Drive Manifest 0x05');
        check(await tab2.cdp.eval(`window.localStorage.length === 0 && window.sessionStorage.length === 0`),
            'Zero-Knowledge: không lưu localStorage và dọn sạch sessionStorage khi đóng kho');

        await tab2.cdp.eval(`(function(){
            const el = document.getElementById('keyIn');
            el.value = ${JSON.stringify(keyText)};
            el.dispatchEvent(new Event('input'));
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('driveWorkspace').hidden`),
            'mở lại kho bằng key sau khi đóng kho');
        check(await tab2.cdp.waitFor(`!document.getElementById('recentSection').hidden && /lich-su-test\\.txt/.test(document.getElementById('recentList').textContent) && /Vừa mở/.test(document.getElementById('recentList').textContent)`),
            'Mở gần đây tự động khôi phục từ Drive Manifest 0x05 theo đúng key');

        // Hòm nhận tệp Zero-Knowledge (ECDH P-256 ECIES #d=...)
        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewFolderBtn').click();
            document.getElementById('driveActionInput').value = 'Hòm nộp hồ sơ';
            document.getElementById('driveActionConfirm').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('driveActionPanel').hidden && /Hòm nộp hồ sơ/.test(document.getElementById('driveList').textContent)`),
            'tạo thư mục đích "Hòm nộp hồ sơ" cho Hòm nhận tệp');

        await tab2.cdp.eval(`(function(){
            document.getElementById('driveDropBoxBtn').click();
            const sel = document.getElementById('dropTargetFolderSelect');
            const opt = Array.from(sel.options).find((o) => o.textContent.includes('Hòm nộp hồ sơ'));
            if (opt) sel.value = opt.value;
            document.getElementById('dropTitleInput').value = 'Hòm nhận CV';
            document.getElementById('dropDescInput').value = 'Gửi tệp qua kênh mã hoá một chiều';
            document.getElementById('createDropLinkBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('dropResultBox').hidden && /^https?:\\/\\/.*#d=[A-Za-z0-9_-]{43}$/.test(document.getElementById('dropLinkOutput').value)`),
            'chủ kho tạo liên kết Hòm nhận tệp (#d=...) thành công');

        const dropLink = await tab2.cdp.eval(`document.getElementById('dropLinkOutput').value`);
        await tab2.cdp.eval(`document.getElementById('dropModalCloseBtn').click()`);

        const tab6 = await openTab(dropLink);
        tabs.push(tab6.ws);
        await tab6.cdp.eval(`window.__cspViolations = []; window.addEventListener('securitypolicyviolation', e => window.__cspViolations.push(e.violatedDirective));`);

        check(await tab6.cdp.waitFor(`!document.getElementById('dropStage').hidden && !document.getElementById('dropViewForm').hidden && document.getElementById('driveWorkspace').hidden`),
            'người gửi mở link #d=... thấy giao diện Hòm nhận tệp cách ly hoàn toàn');
        check(await tab6.cdp.eval(`document.getElementById('dropViewTitle').textContent === 'Hòm nhận CV' && document.getElementById('dropViewDesc').textContent === 'Gửi tệp qua kênh mã hoá một chiều'`),
            'giải mã đúng tiêu đề và hướng dẫn của Hòm nhận tệp');

        await tab6.cdp.eval(`(function(){
            document.getElementById('dropSenderNoteInput').value = 'Ứng viên Trần Văn B';
            const dt = new DataTransfer();
            dt.items.add(new File(['Nội dung CV bí mật gửi qua Hòm nhận tệp Zero-Knowledge!'], 'cv-ung-vien.txt', { type: 'text/plain' }));
            const input = document.getElementById('dropFileInput');
            input.files = dt.files;
            input.dispatchEvent(new Event('change'));
        })()`);
        check(await tab6.cdp.waitFor(`!document.getElementById('dropSentSection').hidden && /cv-ung-vien\\.txt/.test(document.getElementById('dropSentList').textContent)`, 10000),
            'người gửi mã hoá và nộp tệp cv-ung-vien.txt vào hòm nhận thành công');

        await tab2.cdp.eval(`document.getElementById('driveReloadBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('dropInboxBanner').hidden && /1 tệp mới/.test(document.getElementById('dropInboxSummary').textContent)`, 10000),
            'chủ kho mở lại kho tự động phát hiện tệp chờ trong Hòm nhận tệp');

        await tab2.cdp.eval(`document.getElementById('dropInboxToggleBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('dropInboxPanel').hidden && /cv-ung-vien\\.txt/.test(document.getElementById('dropInboxList').textContent) && /Ứng viên Trần Văn B/.test(document.getElementById('dropInboxList').textContent)`),
            'chủ kho giải mã phong bì 0x07 thấy đúng tên tệp và ghi chú người gửi');

        await tab2.cdp.eval(`document.querySelector('#dropInboxList .drop-import-one-btn').click()`);
        check(await tab2.cdp.waitFor(`document.getElementById('dropInboxBanner').hidden`),
            'chủ kho bấm Nhập vào kho thành công');

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('Hòm nộp hồ sơ'));
            row.querySelector('.drive-name-btn.is-folder').click();
        })()`);
        check(await tab2.cdp.waitFor(`/cv-ung-vien\\.txt/.test(document.getElementById('driveList').textContent)`),
            'tệp đã nhập nằm đúng trong thư mục đích "Hòm nộp hồ sơ"');

        await tab2.cdp.eval(`document.querySelector('#driveList .drive-name-btn:not(.is-folder)').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('noteEditorPanel').hidden && /Hòm nhận tệp Zero-Knowledge/.test(document.getElementById('noteContentInput').value)`),
            'chủ kho giải mã đọc nguyên vẹn nội dung cv-ung-vien.txt');
        await tab2.cdp.eval(`document.getElementById('noteCancelBtn').click()`);

        await tab6.cdp.eval(`(function(){
            document.getElementById('dropSenderNoteInput').value = '';
            const dt = new DataTransfer();
            dt.items.add(new File(['Tệp spam'], 'spam.txt', { type: 'text/plain' }));
            const input = document.getElementById('dropFileInput');
            input.files = dt.files;
            input.dispatchEvent(new Event('change'));
        })()`);
        check(await tab6.cdp.waitFor(`/spam\\.txt/.test(document.getElementById('dropSentList').textContent)`, 10000),
            'người gửi nộp thêm tệp thứ 2 (spam.txt) để kiểm thử từ chối');

        await tab2.cdp.eval(`document.getElementById('driveReloadBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('dropInboxBanner').hidden`, 10000),
            'chủ kho nhận được thông báo tệp spam.txt đang chờ duyệt');
        await tab2.cdp.eval(`document.getElementById('dropInboxToggleBtn').click()`);
        await tab2.cdp.eval(`document.querySelector('#dropInboxList .drop-reject-one-btn').click()`);
        check(await tab2.cdp.waitFor(`document.getElementById('dropInboxBanner').hidden && !/spam\\.txt/.test(document.getElementById('driveList').textContent)`),
            'chủ kho bấm Từ chối xoá sạch tệp chờ và không thêm vào kho');

        await tab2.cdp.eval(`document.getElementById('driveDropBoxBtn').click()`);
        check(await tab2.cdp.waitFor(`document.querySelector('#dropActiveList .revoke-drop-btn') !== null`),
            'hộp thoại quản lý hiển thị liên kết hòm nhận tệp đang hoạt động');
        await tab2.cdp.eval(`document.querySelector('#dropActiveList .revoke-drop-btn').click()`);
        check(await tab2.cdp.waitFor(`document.querySelector('#dropActiveList .revoke-drop-btn') === null`),
            'chủ kho thu hồi liên kết Hòm nhận tệp thành công');
        await tab2.cdp.eval(`document.getElementById('dropModalCloseBtn').click()`);

        await tab6.cdp.send('Page.reload', { ignoreCache: true });
        await sleep(900);
        check(await tab6.cdp.waitFor(`!document.getElementById('dropViewError').hidden && /thu hồi|không tồn tại/i.test(document.getElementById('dropViewErrorText').textContent)`),
            'liên kết Hòm nhận tệp sau khi thu hồi bị chặn mở lại');

        // Thùng rác (Trash / Soft Delete) & Khôi phục
        await tab2.cdp.eval(`document.querySelector('#driveBreadcrumb .crumb-btn').click()`);
        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewNoteBtn').click();
            document.getElementById('noteNameInput').value = 'xoa-thu.txt';
            document.getElementById('noteContentInput').value = 'Dữ liệu cần khôi phục từ thùng rác!';
            document.getElementById('noteSaveBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('noteEditorPanel').hidden && /xoa-thu\\.txt/.test(document.getElementById('driveList').textContent)`),
            'tạo tệp xoa-thu.txt để kiểm thử Thùng rác');

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('xoa-thu.txt'));
            row.querySelector('button.danger').click();
        })()`);
        check(await tab2.cdp.waitFor(`!/xoa-thu\\.txt/.test(document.getElementById('driveList').textContent) && !document.getElementById('driveTrashCount').hidden`),
            'chuyển xoa-thu.txt vào Thùng rác (mềm)');

        await tab2.cdp.eval(`document.getElementById('driveTrashNavBtn').click()`);
        check(await tab2.cdp.waitFor(`/Thùng rác/.test(document.getElementById('driveBreadcrumb').textContent) && /xoa-thu\\.txt/.test(document.getElementById('driveList').textContent)`),
            'mở Thùng rác hiển thị đúng tệp đã xoá mềm');

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('xoa-thu.txt'));
            row.querySelector('.trash-restore-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!/xoa-thu\\.txt/.test(document.getElementById('driveList').textContent)`),
            'bấm Khôi phục tệp xoa-thu.txt khỏi Thùng rác');

        await tab2.cdp.eval(`document.querySelector('#driveBreadcrumb .crumb-btn').click()`);
        check(await tab2.cdp.waitFor(`/xoa-thu\\.txt/.test(document.getElementById('driveList').textContent)`),
            'tệp xoa-thu.txt xuất hiện trở lại trong Drive sau khi khôi phục');

        await tab2.cdp.eval(`document.getElementById('driveTrashNavBtn').click()`);
        await tab2.cdp.eval(`document.getElementById('trashEmptyBtn').click()`);
        check(await tab2.cdp.eval(`document.getElementById('trashEmptyBtn').classList.contains('is-confirm-armed') && !document.getElementById('driveTrashCount').hidden`),
            'bấm Dọn thùng rác lần 1 bật xác nhận 2 bước, chưa xoá ngay');
        await tab2.cdp.eval(`document.getElementById('trashEmptyBtn').click()`);
        check(await tab2.cdp.waitFor(`document.getElementById('driveTrashCount').hidden && /Thùng rác đang trống/.test(document.getElementById('driveList').textContent)`),
            'dọn sạch Thùng rác sau lần bấm xác nhận thứ 2');
        await tab2.cdp.eval(`document.querySelector('#driveBreadcrumb .crumb-btn').click()`);

        // Chọn nhiều mục (Multi-Select) & Thao tác hàng loạt
        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewFolderBtn').click();
            document.getElementById('driveActionInput').value = 'Đích hàng loạt';
            document.getElementById('driveActionConfirm').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('driveActionPanel').hidden && /Đích hàng loạt/.test(document.getElementById('driveList').textContent)`),
            'tạo thư mục "Đích hàng loạt" cho kiểm thử multi-select');

        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewNoteBtn').click();
            document.getElementById('noteNameInput').value = 'chon-1.txt';
            document.getElementById('noteContentInput').value = 'Tệp chọn 1';
            document.getElementById('noteSaveBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('noteEditorPanel').hidden && /chon-1\\.txt/.test(document.getElementById('driveList').textContent)`),
            'tạo chon-1.txt cho multi-select');

        await tab2.cdp.eval(`(function(){
            document.getElementById('driveNewNoteBtn').click();
            document.getElementById('noteNameInput').value = 'chon-2.txt';
            document.getElementById('noteContentInput').value = 'Tệp chọn 2';
            document.getElementById('noteSaveBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('noteEditorPanel').hidden && /chon-2\\.txt/.test(document.getElementById('driveList').textContent)`),
            'tạo chon-2.txt cho multi-select');

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            for (const name of ['chon-1.txt', 'chon-2.txt']) {
                const row = rows.find((r) => r.textContent.includes(name));
                const cb = row.querySelector('.drive-row-cb');
                cb.checked = true;
                cb.dispatchEvent(new Event('change'));
            }
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('batchActionBar').hidden && /Đã chọn 2 mục/.test(document.getElementById('batchSelectedCount').textContent)`),
            'tick chọn 2 tệp hiện thanh thao tác hàng loạt');

        await tab2.cdp.eval(`(function(){
            window.__batchZipChunks = [];
            window.showSaveFilePicker = async function(opts) {
                window.__batchZipName = (opts && opts.suggestedName) || '';
                window.__batchZipClosed = false;
                window.__batchZipChunks = [];
                return {
                    async createWritable() {
                        return {
                            async write(data) {
                                const u8 = data instanceof Uint8Array ? data : new Uint8Array(data);
                                window.__batchZipChunks.push(u8.slice());
                            },
                            async close() { window.__batchZipClosed = true; },
                            async abort() { window.__batchZipClosed = false; }
                        };
                    }
                };
            };
            document.getElementById('batchZipBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`window.__batchZipClosed === true && window.__batchZipName === 'ZK-Vault-Selected.zip'`, 10000),
            'tải gộp 2 mục đã chọn thành tệp .zip qua showSaveFilePicker');

        const batchZipValid = await tab2.cdp.eval(`(function(){
            const total = window.__batchZipChunks.reduce((s, c) => s + c.byteLength, 0);
            const all = new Uint8Array(total);
            let p = 0;
            for (const c of window.__batchZipChunks) { all.set(c, p); p += c.byteLength; }
            const text = new TextDecoder('utf-8', { fatal: false }).decode(all);
            return all[0] === 0x50 && all[1] === 0x4b && text.includes('chon-1.txt') && text.includes('chon-2.txt') && text.includes('Tệp chọn 1');
        })()`);
        check(batchZipValid, 'tệp .zip hàng loạt đúng chuẩn PKZIP và chứa đủ 2 tệp đã giải mã');

        await tab2.cdp.eval(`(function(){
            document.getElementById('batchMoveBtn').click();
            const sel = document.getElementById('driveMoveSelect');
            const opt = Array.from(sel.options).find((o) => o.textContent.includes('Đích hàng loạt'));
            if (opt) sel.value = opt.value;
            document.getElementById('driveActionConfirm').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('driveActionPanel').hidden && !/chon-1\\.txt/.test(document.getElementById('driveList').textContent) && document.getElementById('batchActionBar').hidden`),
            'di chuyển hàng loạt 2 tệp vào thư mục "Đích hàng loạt"');

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('Đích hàng loạt'));
            row.querySelector('.drive-name-btn.is-folder').click();
        })()`);
        check(await tab2.cdp.waitFor(`/chon-1\\.txt/.test(document.getElementById('driveList').textContent) && /chon-2\\.txt/.test(document.getElementById('driveList').textContent)`),
            'thư mục đích chứa đủ cả 2 tệp vừa di chuyển hàng loạt');

        await tab2.cdp.eval(`(function(){
            const allCb = document.getElementById('driveSelectAllCb');
            allCb.checked = true;
            allCb.dispatchEvent(new Event('change'));
        })()`);
        check(await tab2.cdp.waitFor(`/Đã chọn 2 mục/.test(document.getElementById('batchSelectedCount').textContent)`),
            'checkbox Chọn tất cả hoạt động chính xác trên giao diện khối & danh sách');
        await tab2.cdp.eval(`document.getElementById('batchDeleteBtn').click()`);
        check(await tab2.cdp.waitFor(`!/chon-1\\.txt/.test(document.getElementById('driveList').textContent) && !document.getElementById('driveTrashCount').hidden`),
            'chuyển hàng loạt 2 tệp đã chọn vào Thùng rác');

        await tab2.cdp.eval(`document.querySelector('#driveBreadcrumb .crumb-btn').click()`);

        // Trung tâm quản lý chia sẻ (Share Dashboard)
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('anh-mau.png'));
            row.querySelector('.share-item-btn').click();
        })()`);
        await tab2.cdp.waitFor(`!document.getElementById('shareModal').hidden`);
        await tab2.cdp.eval(`document.getElementById('createShareLinkBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareResultBox').hidden`),
            'tạo liên kết chia sẻ tệp anh-mau.png cho Share Dashboard');
        const dashTestFileLink = await tab2.cdp.eval(`document.getElementById('shareLinkOutput').value`);
        await tab2.cdp.eval(`document.getElementById('shareModalCloseBtn').click()`);

        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('Đích hàng loạt'));
            row.querySelector('.share-item-btn').click();
        })()`);
        await tab2.cdp.waitFor(`!document.getElementById('shareModal').hidden`);
        await tab2.cdp.eval(`document.getElementById('createShareLinkBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareResultBox').hidden`),
            'tạo liên kết chia sẻ thư mục "Đích hàng loạt" cho Share Dashboard');
        await tab2.cdp.eval(`document.getElementById('shareModalCloseBtn').click()`);

        await tab2.cdp.eval(`document.getElementById('driveShareDashBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareDashboardModal').hidden && /anh-mau\\.png/.test(document.getElementById('shareDashList').textContent) && /Đích hàng loạt/.test(document.getElementById('shareDashList').textContent)`),
            'Trung tâm quản lý chia sẻ liệt kê đủ cả liên kết tệp và thư mục kèm tên giải mã');

        await tab2.cdp.eval(`document.querySelector('.share-dash-tab[data-filter="folder"]').click()`);
        check(await tab2.cdp.waitFor(`!/anh-mau\\.png/.test(document.getElementById('shareDashList').textContent) && /Đích hàng loạt/.test(document.getElementById('shareDashList').textContent)`),
            'bộ lọc Thư mục trên Share Dashboard hoạt động chính xác');

        await tab2.cdp.eval(`document.querySelector('.share-dash-tab[data-filter="all"]').click()`);
        await tab2.cdp.waitFor(`/anh-mau\\.png/.test(document.getElementById('shareDashList').textContent)`);
        await tab2.cdp.eval(`document.getElementById('shareDashRevokeAllBtn').click()`);
        check(await tab2.cdp.eval(`document.getElementById('shareDashRevokeAllBtn').classList.contains('is-confirm-armed') && !document.getElementById('driveShareDashCount').hidden`),
            'bấm Thu hồi tất cả lần 1 bật xác nhận 2 bước');
        await tab2.cdp.eval(`document.getElementById('shareDashRevokeAllBtn').click()`);
        check(await tab2.cdp.waitFor(`/chưa có liên kết chia sẻ/i.test(document.getElementById('shareDashList').textContent) && document.getElementById('driveShareDashCount').hidden`),
            'bấm Thu hồi tất cả lần 2 thu hồi sạch mọi liên kết trên server và Drive Manifest');
        await tab2.cdp.eval(`document.getElementById('shareDashCloseBtn').click()`);

        await tab5.cdp.send('Page.navigate', { url: dashTestFileLink });
        await sleep(800);
        check(await tab5.cdp.waitFor(`!document.getElementById('shareViewError').hidden`),
            'liên kết chia sẻ sau khi Thu hồi tất cả bị chặn hoàn toàn');

        // Fallback tải tệp qua Blob khi trình duyệt không có showSaveFilePicker
        await tab2.cdp.eval(`(function(){
            window.__origPicker = window.showSaveFilePicker;
            window.showSaveFilePicker = undefined;
            window.__origCreateObjUrl = URL.createObjectURL.bind(URL);
            window.__fallbackDownloadedBlob = null;
            URL.createObjectURL = function(blob) {
                window.__fallbackDownloadedBlob = blob;
                return window.__origCreateObjUrl(blob);
            };
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const row = rows.find((r) => r.textContent.includes('anh-mau.png'));
            row.querySelector('.download-item-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`window.__fallbackDownloadedBlob instanceof Blob && window.__fallbackDownloadedBlob.size > 50`, 10000),
            'trình duyệt không hỗ trợ showSaveFilePicker tự fallback sang tải Blob an toàn');
        await tab2.cdp.eval(`(function(){
            window.showSaveFilePicker = window.__origPicker;
            URL.createObjectURL = window.__origCreateObjUrl;
        })()`);

        // === Tải lên song song đa tệp (worker pool + khử trùng tên tất định) ===
        await tab2.cdp.eval(`(function(){
            const dt = new DataTransfer();
            const entries = [
                ['song-song.txt', 'NOI-DUNG-DUP-0'],
                ['batch-1.txt', 'NOI-DUNG-B1'],
                ['batch-2.txt', 'NOI-DUNG-B2'],
                ['song-song.txt', 'NOI-DUNG-DUP-1'],
                ['batch-3.txt', 'NOI-DUNG-B3'],
                ['batch-4.txt', 'NOI-DUNG-B4']
            ];
            for (const [name, text] of entries) {
                dt.items.add(new File([text], name, { type: 'text/plain' }));
            }
            const inp = document.getElementById('driveUploadIn');
            inp.files = dt.files;
            inp.dispatchEvent(new Event('change'));
        })()`);
        check(await tab2.cdp.waitFor(`/Đã tải lên 6 tệp/.test(document.getElementById('statusMsg').textContent)`, 15000),
            'tải lên song song 6 tệp trong 1 đợt thành công qua worker pool');
        check(await tab2.cdp.eval(`(function(){
            const text = document.getElementById('driveList').textContent;
            return ['song-song.txt', 'song-song (1).txt', 'batch-1.txt', 'batch-2.txt', 'batch-3.txt', 'batch-4.txt']
                .every((n) => text.includes(n));
        })()`),
            'khử trùng tên tất định (song-song.txt & song-song (1).txt) khi tải song song');
        // Mở song-song.txt và song-song (1).txt kiểm tra nội dung giải mã không bị lẫn giữa các worker
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const r0 = rows.find((r) => r.querySelector('.drive-name-btn')?.textContent.trim() === 'song-song.txt');
            r0.querySelector('.drive-name-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('noteEditorPanel').hidden && document.getElementById('noteNameInput').value === 'song-song.txt' && document.getElementById('noteContentInput').value === 'NOI-DUNG-DUP-0'`, 10000),
            'giải mã song-song.txt khớp đúng nội dung gốc');
        await tab2.cdp.eval(`document.getElementById('noteCancelBtn').click()`);
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const r1 = rows.find((r) => r.querySelector('.drive-name-btn')?.textContent.trim() === 'song-song (1).txt');
            r1.querySelector('.drive-name-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('noteEditorPanel').hidden && document.getElementById('noteNameInput').value === 'song-song (1).txt' && document.getElementById('noteContentInput').value === 'NOI-DUNG-DUP-1'`, 10000),
            'giải mã song-song (1).txt khớp đúng nội dung gốc, không bị tráo giữa worker');
        await tab2.cdp.eval(`document.getElementById('noteCancelBtn').click()`);

        // === Chia sẻ thư mục 3 chế độ quyền: Chỉ đọc / Chỉ nhận tệp / Đọc & gửi thêm ===
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const folderRow = rows.find((r) => r.querySelector('.drive-name-btn')?.textContent.trim() === 'Đích hàng loạt');
            folderRow.querySelector('.share-item-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareModal').hidden && !document.getElementById('shareFolderPermBlock').hidden`),
            'mở hộp thoại chia sẻ thư mục hiển thị đủ 3 chế độ quyền');

        // 1) Tạo liên kết Chỉ nhận tệp (drop) ngay trong hộp thoại chia sẻ thư mục
        await tab2.cdp.eval(`(function(){
            document.getElementById('sharePermDropBtn').click();
            document.getElementById('shareFolderDropDescIn').value = 'Chỉ nộp báo cáo';
            document.getElementById('createShareLinkBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareResultBox').hidden && /#d=/.test(document.getElementById('shareLinkOutput').value)`, 10000),
            'tạo liên kết Chỉ nhận tệp (#d=...) từ hộp thoại chia sẻ thư mục');
        check(await tab2.cdp.waitFor(`/Chỉ nhận tệp/.test(document.getElementById('shareActiveList').textContent)`),
            'danh sách liên kết thư mục hiển thị nhãn Chỉ nhận tệp');
        await tab2.cdp.eval(`document.querySelector('#shareActiveList .revoke-drop-btn').click()`);
        check(await tab2.cdp.waitFor(`!/Chỉ nhận tệp/.test(document.getElementById('shareActiveList').textContent)`),
            'thu hồi liên kết Chỉ nhận tệp ngay trong hộp thoại chia sẻ thư mục');

        // 2) Tạo liên kết Đọc & gửi thêm (rw)
        await tab2.cdp.eval(`(function(){
            document.getElementById('sharePermRwBtn').click();
            document.getElementById('shareFolderDropDescIn').value = 'Xem và gửi thêm tài liệu';
            document.getElementById('createShareLinkBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareResultBox').hidden && /#s=/.test(document.getElementById('shareLinkOutput').value)`, 10000),
            'tạo liên kết Đọc & gửi thêm (#s=...) từ hộp thoại chia sẻ thư mục');
        const rwShareUrl = await tab2.cdp.eval(`document.getElementById('shareLinkOutput').value`);
        check(await tab2.cdp.waitFor(`/Đọc & gửi thêm/.test(document.getElementById('shareActiveList').textContent)`),
            'danh sách liên kết thư mục hiển thị nhãn Đọc & gửi thêm');
        await tab2.cdp.eval(`document.getElementById('shareModalCloseBtn').click()`);

        // 3) Người nhận mở tab8 bằng link rw, xem thư mục & gửi thêm tệp dong-gop.txt
        const tab8 = await openTab(rwShareUrl);
        tabs.push(tab8.ws);
        await tab8.cdp.eval(`window.__cspViolations = []; window.addEventListener('securitypolicyviolation', e => window.__cspViolations.push(e.violatedDirective));`);
        check(await tab8.cdp.waitFor(`!document.getElementById('shareStage').hidden && !document.getElementById('shareFolderUploadBox').hidden && /Đọc & gửi thêm/.test(document.getElementById('shareViewModeBadge').textContent)`, 10000),
            'người nhận mở liên kết Đọc & gửi thêm thấy khung gửi thêm tệp');
        await tab8.cdp.eval(`(function(){
            const dt = new DataTransfer();
            dt.items.add(new File(['NOI-DUNG-DONG-GOP'], 'dong-gop.txt', { type: 'text/plain' }));
            const inp = document.getElementById('shareFolderUploadIn');
            inp.files = dt.files;
            inp.dispatchEvent(new Event('change'));
        })()`);
        check(await tab8.cdp.waitFor(`!document.getElementById('shareFolderSentList').hidden && /dong-gop\\.txt/.test(document.getElementById('shareFolderSentList').textContent)`, 15000),
            'người nhận gửi thêm tệp dong-gop.txt qua liên kết Đọc & gửi thêm thành công');

        // 4) Chủ kho mở lại kho để tải hộp thư chờ, duyệt nhập dong-gop.txt vào "Đích hàng loạt"
        await tab2.cdp.eval(`document.getElementById('lockVaultBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('accessPanel').hidden`), 'đóng kho để làm mới hộp nhận tệp');
        await tab2.cdp.eval(`(function(){
            const el = document.getElementById('keyIn');
            el.value = ${JSON.stringify(keyText)};
            el.dispatchEvent(new Event('input'));
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('driveWorkspace').hidden && !document.getElementById('dropInboxBanner').hidden`, 10000),
            'chủ kho tự động nhận thông báo tệp dong-gop.txt từ liên kết Đọc & gửi thêm');
        await tab2.cdp.eval(`document.getElementById('dropInboxToggleBtn').click()`);
        check(await tab2.cdp.waitFor(`/dong-gop\\.txt/.test(document.getElementById('dropInboxList').textContent)`),
            'hộp nhận tệp hiển thị đúng dong-gop.txt');
        await tab2.cdp.eval(`document.querySelector('#dropInboxList .drop-import-one-btn').click()`);
        check(await tab2.cdp.waitFor(`document.getElementById('dropInboxBanner').hidden`, 10000),
            'chủ kho duyệt nhập dong-gop.txt vào thư mục đích thành công');

        // 5) Người nhận bấm Làm mới: thấy ngay dong-gop.txt và vẫn giữ quyền Đọc & gửi thêm (không bị hạ cấp về ro)
        await tab8.cdp.eval(`document.getElementById('shareViewRefreshBtn').click()`);
        check(await tab8.cdp.waitFor(`/dong-gop\\.txt/.test(document.getElementById('shareFolderList').textContent) && !document.getElementById('shareFolderUploadBox').hidden`, 10000),
            'sau khi đồng bộ, liên kết Đọc & gửi thêm vẫn giữ nguyên khung gửi tệp và hiển thị tệp mới');

        // 6) Chủ kho thu hồi liên kết rw -> vô hiệu hoá cả kênh đọc lẫn kênh gửi thêm
        await tab2.cdp.eval(`(function(){
            const rows = Array.from(document.querySelectorAll('#driveList .drive-row'));
            const folderRow = rows.find((r) => r.querySelector('.drive-name-btn')?.textContent.trim() === 'Đích hàng loạt');
            folderRow.querySelector('.share-item-btn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('shareModal').hidden && /Đọc & gửi thêm/.test(document.getElementById('shareActiveList').textContent)`),
            'mở lại hộp thoại chia sẻ thư mục thấy liên kết Đọc & gửi thêm');
        await tab2.cdp.eval(`document.querySelector('#shareActiveList .revoke-share-btn').click()`);
        check(await tab2.cdp.waitFor(`!/Đọc & gửi thêm/.test(document.getElementById('shareActiveList').textContent)`),
            'thu hồi liên kết Đọc & gửi thêm thành công');
        await tab2.cdp.eval(`document.getElementById('shareModalCloseBtn').click()`);

        await tab8.cdp.send('Page.reload', { ignoreCache: true });
        check(await tab8.cdp.waitFor(`!document.getElementById('shareViewError').hidden && /thu hồi|không tồn tại|hết hạn/i.test(document.getElementById('shareViewErrorText').textContent)`, 10000),
            'liên kết Đọc & gửi thêm sau khi thu hồi bị chặn hoàn toàn');

        // === Sổ kho mã hoá cục bộ (Local Keyring: PIN + WebAuthn PRF) ===
        // 1) Trên 127.0.0.1: tự động vô hiệu hoá WebAuthn PRF, chọn sẵn Mã PIN và nhắc mở qua localhost
        await tab2.cdp.eval(`document.getElementById('saveToKeyringBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('saveKeyringModal').hidden`),
            'mở hộp thoại Lưu kho trên máy này từ thanh key');
        check(await tab2.cdp.eval(`document.getElementById('keyringModePrfBtn').disabled === true && document.getElementById('keyringModePinBtn').classList.contains('is-active') && !document.getElementById('keyringPrfUnsupportedNote').hidden && /localhost/i.test(document.getElementById('keyringPrfUnsupportedNote').textContent)`),
            'trên địa chỉ IP 127.0.0.1 tự động tắt WebAuthn PRF, chọn Mã PIN và gợi ý mở localhost');
        await tab2.cdp.eval(`(function(){
            document.getElementById('saveKeyringNameIn').value = 'Kho E2E Bi Mat';
            document.getElementById('saveKeyringPinIn').value = '4321';
            document.getElementById('saveKeyringPinConfirmIn').value = '4321';
            document.getElementById('saveKeyringConfirmBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('saveKeyringModal').hidden && document.getElementById('saveToKeyringBtn').textContent === 'Đã lưu'`, 15000),
            'mã hoá và lưu kho cục bộ bằng PIN thành công, nút đổi thành Đã lưu');

        const pinEnvRaw = await tab2.cdp.eval(`window.localStorage.getItem('zkv_local_keyring_v1') || ''`);
        const pinEnv = JSON.parse(pinEnvRaw);
        check(pinEnv.v === 9 && pinEnv.mode === 'pin' && !pinEnvRaw.includes('Kho E2E Bi Mat') && !pinEnvRaw.includes(keyText),
            'localStorage chỉ lưu bản mã 0x09 (mode pin), không lộ tên gợi nhớ hay key gốc');

        // 2) Đóng kho, khoá sổ kho, thử sai PIN rồi đúng PIN
        await tab2.cdp.eval(`document.getElementById('lockVaultBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('accessPanel').hidden && !document.getElementById('keyringListCard').hidden`),
            'đóng kho hiển thị danh sách kho đã lưu trên màn hình mở kho');
        await tab2.cdp.eval(`document.getElementById('keyringLockBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('keyringLockedCard').hidden && document.getElementById('keyringListCard').hidden`),
            'bấm Khoá lại xoá danh sách kho khỏi giao diện và đòi mã PIN');

        await tab2.cdp.eval(`(function(){
            document.getElementById('keyringUnlockPinIn').value = '0000';
            document.getElementById('keyringUnlockPinBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('keyringUnlockMsg').hidden && /không đúng/i.test(document.getElementById('keyringUnlockMsg').textContent) && !document.getElementById('keyringUnlockPinBtn').disabled && document.getElementById('keyringListCard').hidden`, 15000),
            'nhập sai PIN bị từ chối, không mở khoá sổ kho');

        await tab2.cdp.eval(`(function(){
            document.getElementById('keyringUnlockPinIn').value = '4321';
            document.getElementById('keyringUnlockPinBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('keyringListCard').hidden && /Kho E2E Bi Mat/.test(document.getElementById('keyringVaultList').textContent)`, 15000),
            'nhập đúng PIN giải mã và hiển thị tên kho đã lưu');

        // 3) Đổi tên gợi nhớ và kiểm chứng bền vững sau khi khoá/mở lại
        await tab2.cdp.eval(`document.querySelector('#keyringVaultList .keyring-rename-btn').click()`);
        await tab2.cdp.eval(`(function(){
            const inp = document.querySelector('#keyringVaultList .keyring-rename-input');
            inp.value = 'Kho Da Doi Ten';
            inp.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
        })()`);
        check(await tab2.cdp.waitFor(`/Kho Da Doi Ten/.test(document.getElementById('keyringVaultList').textContent)`, 15000),
            'đổi tên gợi nhớ trực tiếp trên danh sách thành công');
        await tab2.cdp.eval(`document.getElementById('keyringLockBtn').click()`);
        await tab2.cdp.eval(`(function(){
            document.getElementById('keyringUnlockPinIn').value = '4321';
            document.getElementById('keyringUnlockPinBtn').click();
        })()`);
        check(await tab2.cdp.waitFor(`/Kho Da Doi Ten/.test(document.getElementById('keyringVaultList').textContent)`, 15000),
            'tên gợi nhớ mới bền vững sau khi khoá và mở lại bằng PIN');

        // 4) Mở kho trực tiếp từ nút Mở trên sổ kho
        await tab2.cdp.eval(`document.querySelector('#keyringVaultList .keyring-open-btn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('driveWorkspace').hidden`),
            'bấm Mở trong sổ kho giải mã và vào đúng kho gốc');

        // Xoá sổ kho PIN trên tab2 (127.0.0.1) trước (xác nhận 2 bước ở màn hình mở kho)
        await tab2.cdp.eval(`document.getElementById('lockVaultBtn').click()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('accessPanel').hidden`),
            'đóng kho để xoá sổ kho PIN cũ');
        await tab2.cdp.eval(`document.getElementById('keyringClearAllBtn').click()`);
        await tab2.cdp.eval(`document.getElementById('keyringClearAllBtn').click()`);
        check(await tab2.cdp.waitFor(`window.localStorage.length === 0 && document.getElementById('savedVaultsSection').hidden`),
            'xoá sạch sổ kho PIN (2 bước) trả localStorage về 0 byte');

        // 5) Mở tab7 trên http://localhost:<port> để kiểm thử WebAuthn PRF (RP ID hợp lệ)
        const localhostOrigin = 'http://localhost:' + vault.server.address().port;
        const tab7 = await openTab(localhostOrigin + '/');
        tabs.push(tab7.ws);
        await tab7.cdp.eval(`window.__cspViolations = []; window.addEventListener('securitypolicyviolation', e => window.__cspViolations.push(e.violatedDirective));`);
        await tab7.cdp.eval(`(function(){
            const fakePrf = new Uint8Array(32);
            for (let i = 0; i < 32; i++) fakePrf[i] = (i * 7 + 13) & 0xff;
            const fakeCredId = new Uint8Array([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]);
            Object.defineProperty(window, 'PublicKeyCredential', {
                configurable: true,
                value: function FakePKC() {}
            });
            window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
            navigator.credentials.create = async () => ({
                rawId: fakeCredId.buffer,
                getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: fakePrf.buffer.slice(0) } } })
            });
            navigator.credentials.get = async () => ({
                rawId: fakeCredId.buffer,
                getClientExtensionResults: () => ({ prf: { results: { first: fakePrf.buffer.slice(0) } } })
            });
        })()`);

        await tab7.cdp.eval(`(function(){
            const el = document.getElementById('keyIn');
            el.value = ${JSON.stringify(keyText)};
            el.dispatchEvent(new Event('input'));
        })()`);
        check(await tab7.cdp.waitFor(`!document.getElementById('driveWorkspace').hidden`),
            'mở kho trên http://localhost để kiểm thử chế độ WebAuthn PRF');
        await tab7.cdp.eval(`document.getElementById('saveToKeyringBtn').click()`);
        check(await tab7.cdp.waitFor(`!document.getElementById('saveKeyringModal').hidden && !document.getElementById('keyringModePrfBtn').disabled && document.getElementById('keyringModePrfBtn').classList.contains('is-active')`),
            'mở modal lưu sổ kho trên localhost phát hiện và bật sẵn tuỳ chọn WebAuthn PRF');
        await tab7.cdp.eval(`(function(){
            document.getElementById('saveKeyringNameIn').value = 'Kho Windows Hello';
            document.getElementById('saveKeyringConfirmBtn').click();
        })()`);
        check(await tab7.cdp.waitFor(`document.getElementById('saveKeyringModal').hidden && document.getElementById('saveToKeyringBtn').textContent === 'Đã lưu'`, 10000),
            'lưu sổ kho bằng WebAuthn PRF thành công');

        const prfEnvRaw = await tab7.cdp.eval(`window.localStorage.getItem('zkv_local_keyring_v1') || ''`);
        const prfEnv = JSON.parse(prfEnvRaw);
        check(prfEnv.v === 9 && prfEnv.mode === 'webauthn-prf' && !prfEnvRaw.includes('Kho Windows Hello') && !prfEnvRaw.includes(keyText),
            'localStorage chỉ lưu bản mã 0x09 (mode webauthn-prf), không lộ tên gợi nhớ hay key gốc');

        await tab7.cdp.eval(`document.getElementById('lockVaultBtn').click()`);
        check(await tab7.cdp.waitFor(`!document.getElementById('keyringListCard').hidden`),
            'đóng kho hiển thị sổ kho WebAuthn PRF');
        await tab7.cdp.eval(`document.getElementById('keyringLockBtn').click()`);
        check(await tab7.cdp.waitFor(`!document.getElementById('keyringLockedCard').hidden && !document.getElementById('keyringPrfUnlockRow').hidden`),
            'khoá sổ kho WebAuthn PRF hiển thị nút Mở bằng khoá thiết bị');
        await tab7.cdp.eval(`document.getElementById('keyringUnlockPrfBtn').click()`);
        check(await tab7.cdp.waitFor(`!document.getElementById('keyringListCard').hidden && /Kho Windows Hello/.test(document.getElementById('keyringVaultList').textContent)`, 10000),
            'mở khoá sổ kho bằng WebAuthn PRF khôi phục đúng tên kho');

        // Xoá toàn bộ sổ kho WebAuthn PRF (xác nhận 2 bước) và xác minh localStorage về 0 byte
        await tab7.cdp.eval(`document.getElementById('keyringClearAllBtn').click()`);
        check(await tab7.cdp.eval(`document.getElementById('keyringClearAllBtn').classList.contains('is-confirm-armed')`),
            'bấm Xoá tất cả lần 1 bật xác nhận 2 bước');
        await tab7.cdp.eval(`document.getElementById('keyringClearAllBtn').click()`);
        check(await tab7.cdp.waitFor(`window.localStorage.length === 0 && document.getElementById('savedVaultsSection').hidden`),
            'xoá tất cả sổ kho WebAuthn PRF trả localStorage về 0 byte');

        // === Kiểm thử giao diện điện thoại (390×844) ===
        await tab7.cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
        await sleep(300);
        check(await tab7.cdp.eval(`document.documentElement.scrollWidth <= window.innerWidth`),
            'giao diện di động 390px màn hình chào không tràn ngang');

        await tab7.cdp.eval(`(function(){
            const el = document.getElementById('keyIn');
            el.value = ${JSON.stringify(keyText)};
            el.dispatchEvent(new Event('input'));
        })()`);
        check(await tab7.cdp.waitFor(`!document.getElementById('driveWorkspace').hidden`),
            'mở kho thành công trên giao diện di động 390px');
        await sleep(300);
        check(await tab7.cdp.eval(`document.documentElement.scrollWidth <= window.innerWidth`),
            'giao diện di động 390px trong kho không tràn ngang');
        check(await tab7.cdp.eval(`getComputedStyle(document.getElementById('mobileMenuBtn')).display !== 'none' && getComputedStyle(document.getElementById('mobileBottomNav')).display !== 'none'`),
            'hiển thị nút menu drawer và thanh điều hướng đáy trên điện thoại');

        await tab7.cdp.eval(`document.getElementById('mobileMenuBtn').click()`);
        await sleep(260);
        check(await tab7.cdp.eval(`document.getElementById('driveWorkspace').classList.contains('is-drawer-open')`),
            'mở thanh điều hướng trượt (off-canvas drawer) trên điện thoại');
        await tab7.cdp.eval(`document.getElementById('sidebarBackdrop').click()`);
        check(await tab7.cdp.waitFor(`!document.getElementById('driveWorkspace').classList.contains('is-drawer-open')`),
            'chạm nền mờ đóng thanh điều hướng trượt trên điện thoại');

        await tab7.cdp.eval(`document.getElementById('mobileNavTrashBtn').click()`);
        check(await tab7.cdp.waitFor(`document.getElementById('mobileNavTrashBtn').classList.contains('is-active') && !document.getElementById('trashNoticeBar').hidden`),
            'bấm Thùng rác trên thanh đáy chuyển sang giao diện Thùng rác');
        await tab7.cdp.eval(`document.getElementById('mobileNavDriveBtn').click()`);
        check(await tab7.cdp.waitFor(`document.getElementById('mobileNavDriveBtn').classList.contains('is-active') && document.getElementById('trashNoticeBar').hidden`),
            'bấm Kho trên thanh đáy quay về không gian kho chính');

        // Mở lại kho trên tab2 để xoá kho trên server như kịch bản gốc
        await tab2.cdp.eval(`(function(){
            const el = document.getElementById('keyIn');
            el.value = ${JSON.stringify(keyText)};
            el.dispatchEvent(new Event('input'));
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('driveWorkspace').hidden`),
            'mở lại kho trước bước xoá toàn bộ kho');

        // Xoá toàn bộ kho (xác nhận 2 bước)
        await tab2.cdp.eval(`document.getElementById('delVaultBtn').click()`);
        check(await tab2.cdp.eval(`document.getElementById('delVaultBtn').classList.contains('is-confirm-armed') && !document.getElementById('driveWorkspace').hidden`),
            'bấm Xoá toàn bộ kho lần 1 bật xác nhận 2 bước, không xoá nhầm ngay');
        await tab2.cdp.eval(`document.getElementById('delVaultBtn').click()`);
        check(await tab2.cdp.waitFor(`document.getElementById('driveWorkspace').hidden`),
            'xoá toàn bộ kho thành công sau lần bấm xác nhận thứ 2 và đóng không gian làm việc');

        // Thử nhập key sai / key đã xoá
        await tab2.cdp.eval(`(function(){
            const el = document.getElementById('keyIn');
            el.value = ${JSON.stringify(keyText)};
            el.dispatchEvent(new Event('input'));
        })()`);
        check(await tab2.cdp.waitFor(`document.getElementById('driveWorkspace').hidden && /Không tìm thấy kho/i.test(document.getElementById('statusMsg').textContent)`),
            'key của kho đã xoá không còn mở lại được nữa');

        const errors = cdp.errors.concat(tab2.cdp.errors, tab3.cdp.errors, tab4.cdp.errors, tab5.cdp.errors, tab6.cdp.errors, tab7.cdp.errors, tab8.cdp.errors);
        check(errors.length === 0, 'không có lỗi JS', errors[0] || '');

        const cspViolations = (await cdp.eval(`window.__cspViolations || []`))
            .concat(await tab2.cdp.eval(`window.__cspViolations || []`))
            .concat(await tab3.cdp.eval(`window.__cspViolations || []`))
            .concat(await tab5.cdp.eval(`window.__cspViolations || []`))
            .concat(await tab6.cdp.eval(`window.__cspViolations || []`))
            .concat(await tab7.cdp.eval(`window.__cspViolations || []`))
            .concat(await tab8.cdp.eval(`window.__cspViolations || []`));
        check(cspViolations.length === 0, 'không có vi phạm CSP', cspViolations.join('; '));

        console.log(fails ? '\n' + fails + ' kiểm tra THẤT BẠI' : '\nTất cả kiểm tra đều đạt');
        process.exitCode = fails ? 1 : 0;
    } catch (err) {
        console.error('LỖI:', err.message);
        process.exitCode = 1;
    } finally {
        for (const ws of tabs) { try { ws.close(); } catch { /* bỏ qua */ } }
        chrome.kill();
        await new Promise((r) => vault.server.close(r));
        fs.rmSync(dataDir, { recursive: true, force: true });
    }
})();
