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
    const vault = createServer({ dataDir, s3: createMemoryS3() });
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

        check(await cdp.eval('!!window.ZKCrypto && !!window.ZKKeycode'), 'trang nạp được thư viện mã hoá');
        check((await cdp.eval(`getComputedStyle(document.getElementById('keyIn')).textTransform`)) === 'none',
            'ô nhập key không bị CSS đổi hoa/thường');

        // 1. Tạo kho mới chỉ bằng 1 click
        await cdp.eval(`document.getElementById('createVaultBtn').click()`);
        check(await cdp.waitFor(`!document.getElementById('driveWorkspace').hidden && !document.getElementById('keyBox').hidden`),
            'bấm Tạo kho mới mở ngay không gian Drive và hiện key');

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

        /* -------- Tab 2: Mở lại kho bằng key, tìm kiếm, tải tệp 9 MB & xoá -------- */
        const tab2 = await openTab(origin + '/');
        tabs.push(tab2.ws);

        await tab2.cdp.eval(`(function(){
            window.__downloadedBytes = -1;
            const origCreate = URL.createObjectURL.bind(URL);
            URL.createObjectURL = function(blob) {
                window.__downloadedBytes = blob.size;
                return origCreate(blob);
            };
            const el = document.getElementById('keyIn');
            el.value = ${JSON.stringify(keyText)};
            el.dispatchEvent(new Event('input'));
        })()`);
        check(await tab2.cdp.waitFor(`!document.getElementById('driveWorkspace').hidden`),
            'dán key ở máy khác là tự động giải mã mở kho');

        // Tải xuống tệp 9 MB từ 3 khối
        await tab2.cdp.eval(`document.querySelector('#driveList .download-item-btn').click()`);
        check(await tab2.cdp.waitFor(`window.__downloadedBytes === ${9 * 1024 * 1024}`, 15000),
            'tải xuống & giải mã ghép đủ đúng 9 MB từ 3 khối');

        // Tìm kiếm "ke-hoach" từ thư mục gốc
        await tab2.cdp.eval(`(function(){
            const s = document.getElementById('driveSearch');
            s.value = 'ke-hoach';
            s.dispatchEvent(new Event('input'));
        })()`);
        check(await tab2.cdp.eval(`/Công việc \\/ Dự án 2026/.test(document.getElementById('driveList').textContent)`),
            'tìm kiếm client-side hiện đúng tệp kèm đường dẫn thư mục lồng nhau');

        await shot(tab2.cdp, path.join(DOCS, 'screenshot-open.png'));

        // Xoá từ khoá tìm kiếm, xoá thư mục "Công việc" -> xoá đệ quy nhánh con nhưng giữ nguyên tệp 9 MB ở gốc!
        await tab2.cdp.eval(`(function(){
            const s = document.getElementById('driveSearch');
            s.value = '';
            s.dispatchEvent(new Event('input'));
        })()`);
        await tab2.cdp.eval(`document.querySelector('#driveList .drive-row button.danger').click()`);
        check(await tab2.cdp.waitFor(`/0 thư mục · 1 tệp · .* · v7/.test(document.getElementById('driveStats').textContent)`),
            'xoá thư mục cha tự động xoá đệ quy nhánh con và giữ nguyên tệp ở gốc (v7)');

        // Xoá toàn bộ kho
        await tab2.cdp.eval(`document.getElementById('delVaultBtn').click()`);
        check(await tab2.cdp.waitFor(`document.getElementById('driveWorkspace').hidden`),
            'xoá toàn bộ kho thành công và đóng không gian làm việc');

        // Thử nhập key sai / key đã xoá
        await tab2.cdp.eval(`(function(){
            const el = document.getElementById('keyIn');
            el.value = ${JSON.stringify(keyText)};
            el.dispatchEvent(new Event('input'));
        })()`);
        await sleep(500);
        check(await tab2.cdp.eval(`document.getElementById('driveWorkspace').hidden && /Không tìm thấy kho/i.test(document.getElementById('statusMsg').textContent)`),
            'key của kho đã xoá không còn mở lại được nữa');

        const errors = cdp.errors.concat(tab2.cdp.errors);
        check(errors.length === 0, 'không có lỗi JS', errors[0] || '');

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
