# 06 — Kiểm thử & Tự tay Kiểm chứng

Tài liệu này giải thích hệ thống **257 kiểm tra tự động** của dự án (và quy trình CI GitHub Actions) cùng hướng dẫn bạn tự tay trải nghiệm toàn bộ tính năng của **ZK-Vault Drive** chỉ trong vài phút.

> **Giải thích các khái niệm kiểm thử:**
> - **Unit Test (Kiểm thử đơn vị):** Kiểm tra độc lập từng hàm toán học, mật mã, nén ZIP, so sánh Diff hay tìm kiếm mờ.
> - **Integration Test (Kiểm thử tích hợp):** Bật thật HTTP Server + SQLite (kèm một **Mock S3 Server** giả lập MinIO nhưng vẫn kiểm chứng chữ ký `AWS4-HMAC-SHA256`) để test trọn các API và quy trình thu gom rác.
> - **E2E Test (End-to-End Test qua Chrome Headless / CDP):** Dùng kịch bản tự động mở trình duyệt Chrome/Edge thật ở chế độ chạy ẩn, tự bấm nút, tạo thư mục, tải tệp `9 MB`, mở nhiều tab, xem Diff, thử tấn công PDF giả mạo và kiểm tra không có bất kỳ lỗi JS hay vi phạm CSP nào.

---

## 1. Chạy Bộ kiểm thử Tự động (257 kiểm tra — Đạt 100%)

### A. Chạy Unit & Server Integration Tests (`74/74 pass`)

```bash
npm test
# Tương đương: node --test test/keycode.test.js test/crypto.test.js test/zip.test.js test/diff.test.js test/search.test.js test/server.test.js
```

> **CI Tự động:** Tệp [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) tự chạy `node --check` và `npm test` trên ma trận **Node.js 22 & 24** cho mọi commit push/PR lên nhánh `main`.

Chi tiết từng bộ kiểm thử:
1. `test/keycode.test.js` (**11 test**): Kiểm chứng định dạng chuẩn `ZKV1-` + 43 ký tự Base64URL qua 200 vòng lặp ngẫu nhiên, phân biệt hoa-thường phần dữ liệu, chịu khoảng trắng/thiếu tiền tố khi dán và báo lỗi rõ ràng khi sai kích thước hoặc ký tự lạ.
2. `test/crypto.test.js` (**25 test**): Kiểm chứng dẫn xuất khoá HKDF một chiều, cắt khối `STREAM AEAD` (`0x04`) cho tệp 0 byte / chia chẵn / chia lẻ, chống đảo khối / cắt cụt / tráo giữa 2 tệp, cây thư mục Drive (`0x05`) tiếng Việt & emoji, chống chu trình `CYCLE_DETECTED`, vòng đời `versions[]` tối đa 10 bản, `recentAccess[]` tối đa 20 mục, chia sẻ tách miền `0x06` cho tệp (`ro`) & thư mục (`ro`/`rw`, `buildFolderShareSubtree` loại bỏ `versions[]`), ECIES P-256 (`0x07`/`0x08`), vòng đời `trash[]`, và **Local Keyring `0x09` (PIN PBKDF2 & WebAuthn PRF, chống replay chéo chế độ)**.
3. `test/zip.test.js` (**4 test**): Kiểm tra chuẩn `CRC-32` IEEE 802.3, đóng gói đa luồng nhiều tệp tiếng Việt UTF-8 + thư mục rỗng + tệp 0 byte, `collectFolderEntries()`, `collectSelectedEntries()` khử trùng chọn nhiều mục & đổi tên cấp gốc, và chặn path traversal.
4. `test/diff.test.js` (**4 test**): Xử lý chuỗi rỗng/giống nhau, **LCS DP** dựng bảng Side-by-Side & tỷ lệ tương đồng, **Inline Token Diff** tiếng Việt có dấu, và tự động chuyển sang **Myers `O((N+M)D)`** khi vượt `MAX_DP_CELLS`.
5. `test/search.test.js` (**4 test**): Chuẩn hoá tiếng Việt NFD + `đ/Đ`, khoảng cách **Damerau–Levenshtein**, tìm không dấu / sai lỗi gõ / đa từ khoá / lọc loại + ánh xạ highlight chuẩn vị trí gốc, và xếp hạng **Frecency** bỏ qua thư mục.
6. `test/server.test.js` (**26 test**): Bao gồm trọn bộ 16 test nghiệp vụ lõi (mở kho, Zero-Knowledge, 409, TTL, Versioning GC, Share/Live Sync, Drop Box, Trash, Hardening, Mock S3 SigV4, `ensureMinioReady`) cộng **10 test Production Hardening & `rw`**:
   - **P0.1:** Framed Manifest vượt header 16 KB (600 blob), share file/folder và kiểm tra frame lỗi.
   - **P0.2:** Quota toàn hệ thống (`507 STORAGE_FULL`), trần khối mồ côi, quota byte/IP và chống spam Hòm nhận tệp.
   - **P0.3:** Chống giả IP Reverse Proxy (`X-Forwarded-For` / `TRUST_PROXY_HEADER`) & giới hạn kích thước Map.
   - **P0.4:** Chặn `POST` ghi đè kho (`409 VAULT_EXISTS`), bắt buộc `X-ZKV-If-Version` & tuần tự hoá `PUT` đồng thời.
   - **P0.5:** Hàng đợi xoá S3 bền vững (`pending_s3_deletes`), concurrency cap, huỷ khi ghi đè & dọn lúc khởi động.
   - **P1.1–P1.4:** HTTP timeouts + Graceful Shutdown (`SIGTERM`/timeout), che lỗi `500` + `X-Request-Id` + JSON log, chặn credential `minioadmin` ở production + HSTS, và `GET /api/ready` kiểm tra thật SQLite + `headBucket`.
   - **Share `rw`:** Hỗ trợ `mode: rw` cho thư mục và chặn `mode: rw` cho tệp lẻ (`400 BAD_SHARE_MODE`).

### B. Chạy End-to-End Test trên Chrome / Edge thật (`183 check`)

```bash
npm run test:e2e
# Tương đương: node test/e2e.cjs (yêu cầu máy có sẵn Chrome hoặc Edge)
```

Kịch bản E2E tự động điều khiển nhiều tab trình duyệt thực hiện tuần tự và xác nhận **183 điểm kiểm tra** (bao gồm các kịch bản cũ cộng thêm **modal lưu key khi tạo kho mới**, **khôi phục phiên F5 qua `sessionStorage`**, **Sổ kho cục bộ `0x09` mã PIN**, **chia sẻ thư mục 3 quyền `ro`/`drop`/`rw`** và **giao diện di động 390px với off-canvas drawer & thanh điều hướng đáy**):
- **Kho, TTL & Tệp lớn:** Tạo kho mới 1 click (mặc định Không tự huỷ) → hẹn giờ tự huỷ 2 giờ rồi đổi về Không tự huỷ → tạo thư mục lồng 2 cấp `"Công việc / Dự án 2026"` → tạo, xem & sửa tệp `ke-hoach.txt` → tải tệp lớn `9 MB` (chia 3 khối `4 MB`) → mở kho bằng key ở tab thứ 2 → **tải xuống & ghi thẳng 3 khối ra đĩa qua `showSaveFilePicker`**.
- **Giao diện Block/List & Tìm kiếm mờ:** Kiểm tra chuyển đổi Lưới `.drive-card` / Danh sách, tìm kiếm gõ sai (`"kehocah"` vẫn khớp `ke-hoach.txt`), tô `<mark class="search-hit">`, lọc chip theo loại tệp và xoá đệ quy nhánh thư mục.
- **Xem trước An toàn (Safe Preview):** Tải ảnh PNG, PDF hợp lệ & tệp HTML giả mạo đuôi `.pdf` → zoom/xoay ảnh không vi phạm CSP → chặn PDF giả mạo không cho chạy script → xem PDF hợp lệ trong `<iframe>` → đóng preview tự `revokeObjectURL`.
- **Chia sẻ Tệp & Thư mục tự đồng bộ + `.zip`:** Tạo link `#s=…` cho tệp → mở tab thứ 3 không có key kho → tải về đĩa → thu hồi liên kết → tab thứ 4 bị chặn; tiếp tục chia sẻ thư mục `"Tài liệu chia sẻ"` → chủ kho thêm `moi-them.txt` → tab người nhận bấm **Làm mới** trên đúng URL `#s=…` cũ thấy ngay tệp mới → cả chủ kho lẫn người nhận đều tải cả thư mục thành tệp `.zip` chuẩn PKZIP → chủ kho xoá thư mục tự thu hồi chia sẻ.
- **Lịch sử Phiên bản, LCS Diff & Mở gần đây (`0x05`):** Tạo v1 → sửa thành v2 → mở `#versionModal` kiểm tra **Side-by-Side LCS Diff** (`+2 thêm`, `-1 xoá`, `% tương đồng`, highlight từng từ) → tải v3 → khôi phục v1 thành v4 → xoá 1 bản cũ → đóng kho (**0 byte `localStorage`**) → mở lại bằng key và kiểm chứng khu vực **Mở gần đây** khôi phục chính xác từ `<id>.zkv`.
- **Hòm nhận tệp Zero-Knowledge (`#d=…`):** Tạo link hộp thả cho `"Hòm nộp hồ sơ"` → tab khác (người gửi ẩn danh) nộp `cv-ung-vien.txt` kèm ghi chú → chủ kho làm mới, giải mã phong bì `0x07`, bấm **Nhập vào kho** và đọc đúng nội dung → nộp `spam.txt` và **Từ chối** → thu hồi hộp thả và xác nhận link bị chặn.
- **Thùng rác, Chọn nhiều, Share Dashboard & Blob Fallback:** Xoá mềm vào Thùng rác rồi khôi phục + xác nhận 2 bước dọn sạch Thùng rác → chọn nhiều mục tải gộp `.zip`, di chuyển hàng loạt và chọn tất cả chuyển Thùng rác → mở **Trung tâm chia sẻ**, lọc Thư mục và xác nhận 2 bước **Thu hồi tất cả** → giả lập trình duyệt thiếu `showSaveFilePicker` kiểm tra Blob fallback → xoá toàn bộ kho (xác nhận 2 bước) → **0 lỗi JS & 0 vi phạm CSP**.

---

## 2. Tự tay Trải nghiệm Toàn bộ Hệ thống trong 5 phút

1. **Khởi chạy server** (theo Cách 1 Docker Desktop, Cách 2 `minio.exe` hoặc Cách 3 Cloudflare R2 trong [README.md](../README.md)):
   ```bash
   npm start
   ```
2. **Mở trình duyệt Chrome hoặc Edge tại `http://127.0.0.1:8787`:**
   - **Tạo & Quản lý kho:** Bấm **Tạo kho mới** → sao chép chuỗi key `ZKV1-…`. Tạo thư mục `"Tài liệu" / "Đồ án 2026"`, tạo tệp `.txt` rồi sửa nội dung 2 lần để mở nút **Lịch sử** xem **Side-by-Side LCS Diff** và thử **Khôi phục** bản cũ.
   - **Lưới/Danh sách, Tìm mờ & Gần đây:** Chuyển đổi nút **Lưới / Danh sách**, gõ `"do an"` hoặc gõ nhầm `"kehocah"` vào ô tìm kiếm, sau đó bấm **Đóng kho** rồi dán lại key để thấy danh sách **Mở gần đây** tự phục hồi hoàn toàn không dùng `localStorage`.
   - **Xem trước & Tải tệp lớn:** Tải lên một ảnh PNG/JPG, một tệp PDF và một tệp lớn nhiều MB → bấm xem trước ảnh/PDF (thử zoom/xoay) và thử bấm **Tải về** trên tệp lớn để ghi thẳng từng khối ra ổ cứng.
   - **Chia sẻ & Hòm nhận tệp:** Chia sẻ một thư mục lấy link `#s=…`, mở ở cửa sổ ẩn danh rồi quay lại thêm tệp mới vào thư mục để thấy người nhận chỉ cần **Làm mới** là đồng bộ ngay; thử tạo **Hòm nhận tệp (`#d=…`)**, nộp tệp từ cửa sổ ẩn danh rồi quay lại kho chính duyệt **Nhập vào kho**.
   - **Chọn nhiều, Thùng rác & Share Dashboard:** Tích chọn nhiều tệp bấm **Tải .zip**, thử xoá vào **Thùng rác** rồi khôi phục, và mở **Trung tâm chia sẻ** để thu hồi hàng loạt.
3. **Kiểm chứng Zero-Knowledge trực tiếp trên MinIO Console:**
   - Truy cập `http://127.0.0.1:9001` (đăng nhập `minioadmin` / `minioadmin` → mở bucket `zk-vault`).
   - Bạn sẽ thấy trên hệ thống lưu trữ **hoàn toàn không có** thư mục `"Tài liệu"` hay tên tệp gốc nào — chỉ có bản đồ `<id>.zkv`, các khối phẳng `<id>/<blobId>/0.part`, gói chia sẻ `shares/<shareId>.zks` và gói hòm nhận `drops/<dropId>.*`.

👉 Xem giải thích chi tiết các thuật ngữ kiểm thử trong bài tại [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).
