# 05 — Hướng dẫn Đọc Mã nguồn

Tài liệu này là bản đồ dẫn đường giúp bạn đọc hiểu toàn bộ mã nguồn của **ZK-Vault Drive** từ tổng quan đến từng hàm quan trọng, kể cả khi bạn mới tiếp cận dự án lần đầu.

> **Mẹo đọc hiệu quả:** Các tệp trong `src/` dùng mẫu **UMD** *(Universal Module Definition — viết một lần, dùng được trực tiếp trên cả Node.js lẫn trình duyệt qua `SOURCE_ASSETS` mà không cần Webpack/Vite)*. Mọi thuật ngữ thiết kế được giải thích chi tiết trong [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).

---

## Lộ trình đọc gợi ý theo 5 chặng (Từ dễ đến sâu)

1. **Chặng 1 — Làm quen cách định dạng Key (`src/keycode.js` — 178 dòng):** Đọc phần biến đổi qua lại giữa 32 byte ngẫu nhiên và chuỗi `ZKV1-…` 48 ký tự Base64URL.
2. **Chặng 2 — Hiểu lõi mật mã & cấu trúc gói tin (`src/crypto.js` — 2.203 dòng):** Đọc cách dẫn xuất khoá HKDF, cấu trúc 6 gói nhị phân `0x04..0x09`, kiểm chứng cây thư mục, vòng đời phiên bản, Thùng rác, chia sẻ `ro`/`rw`, ECIES P-256 và Local Keyring.
3. **Chặng 3 — Khám phá 4 mô-đun thuật toán & S3 thuần JS (`s3.js`, `zip.js`, `diff.js`, `search.js`):** Mỗi tệp đứng khá độc lập (222–522 dòng), rất dễ đọc tách rời từng chức năng.
4. **Chặng 4 — Đọc Backend lưu trữ & bảo mật HTTP (`src/server.js` — 3.421 dòng):** Hiểu cách 9 bảng SQLite phối hợp với MinIO/R2, Framed Body, Quota 6 tầng, `withVaultLock` + CAS `409`, outbox `pending_s3_deletes`, `/api/ready` và Graceful Shutdown.
5. **Chặng 5 — Đọc Giao diện & Điều khiển trình duyệt (`public/index.html`, `style.css`, `app.js`):** Nắm luồng tương tác người dùng, tải lên 6 luồng / tải xuống 4 luồng, `sessionStorage` F5, Sổ kho cục bộ `0x09`, chia sẻ `ro`/`drop`/`rw`, di động 390px và các kỹ thuật tuân thủ CSP chặt.

---

## Bản đồ tổng quan 10 tệp mã nguồn cốt lõi

```text
src/keycode.js     (178 dòng)   Mã hoá / giải mã key ZKV1-… (Base64URL chuẩn tắc 43 ký tự)
src/crypto.js    (2.203 dòng)   Lõi mật mã: HKDF + 0x04 + 0x05 + 0x06 (ro/rw) + 0x07/0x08 + 0x09 Keyring
src/s3.js          (222 dòng)   Client MinIO / R2 / S3 thuần Node.js (AWS4-HMAC-SHA256 + headBucket + Prod Guard)
src/zip.js         (522 dòng)   Streaming ZIP (STORE + CRC-32 IEEE 802.3 + UTF-8 + ZIP64) & Multi-Select
src/diff.js        (418 dòng)   So sánh văn bản LCS DP + Myers O((N+M)D) + Inline Token Diff tiếng Việt
src/search.js      (436 dòng)   Tìm kiếm mờ tiếng Việt (NFD + Damerau–Levenshtein) & xếp hạng Frecency
src/server.js    (3.421 dòng)   HTTP API + 9 bảng SQLite + Framed Body + CAS 409 + Quotas 507 + Outbox + Hardening
public/index.html (1.206 dòng)  Cấu trúc HTML Sky-Blue Drive, Key Modal, Keyring, #dropStage, #versionModal, #shareDashboardModal
public/style.css (3.874 dòng)   Hệ thống giao diện CSS thuần (Light/Dark Sky-Blue, Mobile Drawer/Nav, chặt CSP)
public/app.js    (8.333 dòng)   Logic Client: 6 up / 4 down, sessionStorage F5, 0x09 opt-in, ro/drop/rw, Preview, Diff, Trash
```

---

## 1. `src/keycode.js` & `src/crypto.js` — Trái tim Mật mã

### `src/keycode.js`
- `encode(bytes)` / `decode(input)`: chuyển đổi chuẩn tắc giữa mảng 32 byte và chuỗi `ZKV1-<43 ký tự Base64URL>`; tự xử lý tiền tố viết thường/khoảng trắng khi dán nhưng phân biệt hoa-thường phần Base64URL và từ chối bit đệm thừa.
- `isValid(input)`: kiểm tra nhanh key hợp lệ mà không ném lỗi ra ngoài.

### `src/crypto.js`
Gồm 7 khối hàm logic chính:
1. **`deriveKeys(rootKey)`:** Dùng `HKDF-SHA256` tạo `encKey` (`"zkv1/enc"`), `authKey` (`"zkv1/auth"`) và `id` 32 ký tự hex.
2. **Mã hoá theo khối `0x04` (`createFileCipher`, `buildChunkIvAndAad`, `encryptChunk`, `decryptChunk`):** Ghép `IV_i = noncePrefix (8B) ‖ uint32_be(i)` và `AAD_i = 0x04 ‖ blobId ‖ uint32_be(i) ‖ isLast`; kèm `splitAndEncryptBytes` / `decryptAndJoinChunks` phục vụ unit test.
3. **Bản đồ Kho `0x05` (`sanitizeNodeName`, `collectSubtreeIds`, `validateDriveNodes`, `validateDriveTrash`, `purgeExpiredTrashEntries`, `validateRecentAccess`, `encryptDriveManifest`, `decryptDriveManifest`):**
   - Kiểm chứng cây thư mục không trùng ID, không sai `parentId`, không tạo chu trình (`CYCLE_DETECTED`).
   - Giữ `trash[]` tối đa `DEFAULT_TRASH_RETENTION_MS` (30 ngày, giữ nguyên cả `versions[]` bên trong), lọc liên kết mồ côi khỏi `folderShares[]` (có `mode`, `dropId`), `fileShares[]`, `folderDrops[]`, giới hạn `versions[]` tối đa `10` bản và `recentAccess[]` tối đa `20` mục, rồi hợp nhất toàn bộ `blobId` còn sống vào `blobIds`.
4. **Vòng đời Phiên bản (`pushFileVersionSnapshot`, `restoreFileVersion`, `deleteFileVersion`):** Lưu bản chụp cũ khi ghi đè, khôi phục không làm mất bản hiện hành và xoá chọn lọc bản cũ.
5. **Chia sẻ Tệp & Thư mục `0x06` (`deriveShareKeys`, `buildFolderShareSubtree`, `validateSharePayload`, `encryptShareManifest`, `decryptShareManifest`):** Tách miền khoá hoàn toàn khỏi kho gốc; hỗ trợ `mode: "ro"` và `"rw"` (cho thư mục, nhúng kênh `drop` công khai); `buildFolderShareSubtree()` trích nhánh con đưa cấp đầu về `"root"` và loại bỏ `version`/`versions[]`.
6. **Hòm nhận tệp ECIES `0x07`/`0x08` (`generateDropKeyPair`, `deriveDropKeys`, `encryptDropInfo`, `decryptDropInfo`, `encryptDropEnvelope`, `decryptDropEnvelope`):** Sinh cặp khoá ECDH P-256 (`privKey` cất trong `folderDrops[]`), mã hoá hộp hiển thị `0x08` và phong bì nộp tệp dùng khoá tạm `0x07`.
7. **Sổ kho cục bộ `0x09` (`normalizeKeyringEntries`, `encryptLocalKeyringWithPin`, `decryptLocalKeyringWithPin`, `encryptLocalKeyringWithPrf`, `decryptLocalKeyringWithPrf`):** Bảo vệ danh sách tối đa `50` kho trên trình duyệt bằng PBKDF2-HMAC-SHA256 (`310.000` vòng) hoặc WebAuthn PRF + HKDF-SHA256 kèm `AAD` chống replay chéo chế độ.

---

## 2. Bốn mô-đun Thuật toán & Lưu trữ S3 (`zip.js`, `diff.js`, `search.js`, `s3.js`)

- **`src/zip.js`:**
  - `crc32Init()`, `crc32Update()`, `crc32Final()`, `crc32()`: tính mã kiểm lỗi IEEE 802.3 theo từng mảnh dữ liệu.
  - `collectFolderEntries()` & `collectSelectedEntries()`: gom toàn bộ cây thư mục (kể cả thư mục rỗng) hoặc tập hợp nhiều mục đã chọn (tự khử trùng thư mục con và đổi tên khi trùng ở cấp gốc), mọi đường dẫn qua `normalizeZipPath()`.
  - `createStreamingZipWriter()`: xuất trực tiếp từng header + dữ liệu + Data Descriptor (+ ZIP64 nếu cần) vào `WritableStream` mà không phình RAM.
- **`src/diff.js`:**
  - `diffLines(oldText, newText)`: cắt tiền/hậu tố giống nhau, chọn `computeLcsOpsDP()` (khi ≤ `2.500.000` ô) hoặc `computeMyersOps()` (`O((N+M)D)` khi tệp dài), dựng bảng Side-by-Side và tính tỷ lệ tương đồng Dice–LCS.
  - `diffLineTokens()`: tách từng từ tiếng Việt (`tokenizeLine`) để tô nổi bật thay đổi nội dòng.
- **`src/search.js`:**
  - `normalizeVietnamese()`: đưa về NFD, bỏ dấu thanh, quy `đ/Đ → d` và tạo bảng ánh xạ vị trí ngược.
  - `damerauLevenshtein()` & `matchSubsequence()`: tính khoảng cách lỗi gõ phím (bao gồm đổi chỗ 2 chữ kề nhau) và khớp chuỗi con rời.
  - `searchDriveNodes()` & `rankRecentlyOpened()`: tìm đa từ khoá + lọc theo loại (`getFileCategory`) và chấm điểm **Frecency** bán rã theo hàm mũ.
- **`src/s3.js`:**
  - `createS3Client()`: tự tính chữ ký `AWS4-HMAC-SHA256`, cung cấp `headBucket()`, `ensureBucket()`, `putObject()`, `getObject()`, `deleteObject()`, hỗ trợ `S3_TIMEOUT_MS` bằng `AbortSignal.timeout`.
  - `validateProductionS3Config()`: chặn khởi động khi `NODE_ENV=production` nếu vẫn dùng `minioadmin` hoặc secret `< 8` ký tự.

---

## 3. `src/server.js` — Backend Hybrid & Production Hardening

- **Quản lý 9 bảng SQLite trong `data/vault.db` (WAL Mode):** `secrets`, `vault_meta`, `secret_chunks` (`committed`), `shares` (`kind`, `mode`), `share_blobs`, `drops`, `drop_items`, `drop_blobs` và **`pending_s3_deletes`** (hàng đợi xoá S3 bền vững).
- **`unpackManifestPayload()` & `validateDriveManifestRequest()`:** Giải nén Framed Request Body (`application/vnd.zkv.framed+octet-stream`) hoặc header legacy `X-ZKV-Blob-Ids`, kiểm tra gói `0x05` và xác minh từng `blobId` có đủ liên tục các mảnh `0..N-1`.
- **`withVaultLock()`, `handlePost()` & `handlePut()`:** Tuần tự hoá thao tác theo `secretId`, chặn ghi đè `409 VAULT_EXISTS` khi `POST`, bắt buộc `X-ZKV-If-Version` và thực hiện Compare-And-Swap nguyên tử trên `vault_meta`.
- **`checkGlobalChunkQuotas()` & Rate Limit:** Bảo vệ 6 tầng quota kèm bộ đếm `inFlight*` (tự `sweepExpired()` trước khi trả `507 STORAGE_FULL`), chống giả IP Reverse Proxy (`TRUST_PROXY_HEADER`/`TRUST_PROXY_HOPS`) và chặn trần `MAX_RATE_BUCKETS = 50000` (FIFO).
- **`handleUpdateShare()` (`PUT /api/share`):** Cho phép chủ kho cập nhật nội dung gói chia sẻ thư mục `0x06` (`ro`/`rw`) mà giữ nguyên URL `#s=…`.
- **`putS3ObjectSafe()`, `syncAndPurgeVaultBlobsInTx()`, `flushPendingS3Deletes()` & `sweepExpired()`:** Ghi lệnh xoá S3 vào outbox `pending_s3_deletes` ngay trong transaction, thực thi xoá song song (`S3_DELETE_CONCURRENCY = 16`) có retry exponential backoff, tự huỷ lệnh xoá khi ghi đè cùng key, và quét nền mỗi 10 phút + lúc khởi động.
- **`handleReady()`, `validateProductionConfig()` & `attachShutdownHandlers()`:** Readiness probe kiểm tra thật SQLite + `s3.headBucket()` (cache `READY_CACHE_MS`), structured JSON access log kèm `X-Request-Id`, ẩn lỗi `500` ở production, HSTS và Graceful Shutdown (`SIGTERM`/`SIGINT`).
- **`ensureMinioReady()`:** Chỉ chạy `docker compose up -d` khi kết nối MinIO cục bộ thất bại và `AUTO_START_MINIO !== '0'`; tự động bỏ qua Docker nếu trỏ tới S3/R2 từ xa.
- **Bảo mật HTTP (`SOURCE_ASSETS`, `resolveStatic`, `serveStatic`):** Phục vụ 5 tệp chia sẻ từ `src/` dưới CSP chặt (`script-src 'self'`), chặn thoát thư mục bằng `rootDir + path.sep`, trả `400` khi `URIError` và trả rỗng body cho `HEAD`.

---

## 4. `public/app.js` — Điều phối Phía Trình duyệt

1. **Khởi tạo, Mở kho, Phiên F5 & Modal Key (`createNewVault`, `openVaultByKey`, `openNewVaultKeyModal`, `saveSessionKey`, `PATCH /api/secret/expiry`):** Dán key vào `#keyIn` tự động mở sau 250 ms **debounce**; tạo kho mới mở modal bắt buộc sao chép key 1 lần; `sessionStorage` giữ tạm phiên F5 trong tab và xoá khi đóng tab/Đóng kho.
2. **Sổ kho mã hoá cục bộ `0x09` (`openSaveKeyringModal`, `enrollWebAuthnPrf`, `getWebAuthnPrfOutput`, `unlockKeyringWithPin`, `unlockKeyringWithPrf`, `persistUnlockedKeyring`):** Opt-in lưu key cục bộ bảo vệ bằng WebAuthn PRF hoặc mã PIN PBKDF2, tự kiểm tra điều kiện hostname (`localhost`/HTTPS vs IP trực tiếp).
3. **Giao diện Sky-Blue, Mobile Drawer, Tìm mờ & Mở gần đây (`renderDriveWorkspace`, `setMobileDrawerOpen`, `renderRecentSection`, `flushRecentAccessToManifest`):** Chuyển đổi Grid/List, responsive mobile 390px với off-canvas drawer và bottom nav, gõ tìm mờ highlight bằng `createElement`/`textContent`, đồng bộ `recentAccess[]` qua **Piggyback Sync**.
4. **Soạn `.txt`, Lịch sử Phiên bản & Diff (`openTextFileInEditor`, `openVersionModal`, `runVersionDiff`, `restoreVersionForFile`, `deleteVersionForFile`):** Xem và so sánh 2 cột Side-by-Side bằng `ZKDiff`, khôi phục bản cũ không mất lịch sử.
5. **Xem trước An toàn Ảnh & PDF (`openFilePreview`, `verifyDecryptedPreviewMime`, `closeFilePreview`):** Kiểm tra magic bytes chặn tệp HTML/JS đội lốt, điều khiển zoom/xoay bằng CSS class tĩnh không vi phạm CSP, và gọi `URL.revokeObjectURL()` khi đóng.
6. **Chia sẻ 3 quyền & Đồng bộ Thư mục (`openShareModal`, `applyShareFolderPermUI`, `syncAffectedFolderShares`, `openSharedLinkFromHash`, `uploadFilesToSharedFolder`):** Tạo và quản lý link `#s=…` (`ro`/`rw`) và `#d=…` (`drop`), tự gọi `PUT /api/share` mỗi khi thư mục đang chia sẻ biến động.
7. **Share Dashboard, Chọn nhiều & Thùng rác (`openShareDashboardModal`, `downloadSelectedAsZip`, `openBatchMoveAction`, `restoreTrashEntries`, `purgeTrashEntries`):** Chọn nhiều bằng `selectedNodeIds`, nút xác nhận 2 bước (`.is-confirm-armed`), tính hạn mức `computeVaultTotalBytes(driveNodes, driveTrash)`.
8. **Hòm nhận tệp (`openDropModal`, `refreshPendingDropItems`, `importPendingDropItems`, `openDropLinkFromHash`, `uploadFilesToDropBox`):** Chủ kho duyệt/nhập bài trong `O(1)` từ banner; người gửi chạy trên màn hình cách ly `#dropStage`.
9. **Truyền tải Tệp lớn, Framed Body & Fallback (`packFramedManifest`, `uploadFilesBatchInChunks`, `uploadBlobBytesInChunks`, `downloadChunkedFileToWritable`, `streamEntriesToZipWritable`, `openDiskSaveHandle`):** Upload **6 luồng song song** qua shared worker pool (`MAX_CHUNK_RETRIES = 4`), download **4 luồng** ghi thẳng ra đĩa qua `showSaveFilePicker` (`writable.abort()` nếu lỗi xác thực), và tự chuyển sang Blob fallback `≤ 250 MB` trên trình duyệt chưa hỗ trợ.

👉 Xem chi tiết từng thuật ngữ lập trình sử dụng trong bài tại [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).
