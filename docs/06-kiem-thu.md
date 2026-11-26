# 06 — Kiểm thử & Tự tay kiểm chứng

## Chạy bộ kiểm thử tự động

```bash
node --test test/keycode.test.js test/crypto.test.js test/server.test.js
```

Kết quả: **61/61 test đạt** (`11` test keycode + `26` test mật mã & cây thư mục + `24` test API server & MinIO).

Chạy tiếp kiểm thử End-to-End điều khiển trình duyệt Chrome thật:

```bash
node test/e2e.cjs       # cần Chrome hoặc Edge
```

Kết quả: **30/30 kiểm tra E2E đạt** (kiểm tra từ văn bản đơn, tải tệp lớn `9 MB` chia `3 khối`, đến tạo Kho trống, tạo thư mục lồng 2 cấp, tải nhiều tệp vào thư mục con, tìm kiếm client-side theo đường dẫn và xoá đệ quy cả nhánh thư mục).

---

## Chi tiết các nhóm kiểm thử chính

### 1. `test/keycode.test.js` — 11 test
Đảm bảo định dạng key `ZKV1-…` 43 ký tự Base64URL chính xác từng bit, phân biệt chữ hoa/thường và bắt lỗi ngay trên máy khách trước khi gọi mạng.

### 2. `test/crypto.test.js` — 26 test
- **HKDF & Gói v1/v2:** dẫn xuất khoá tất định, tách biệt `encKey` và `authKey`, tương thích ngược gói cũ.
- **Chia khối STREAM AEAD (v3/v4):** cắt khối & ghép lại khớp từng byte (kể cả tệp 0 byte và tệp chia chẵn), chống đảo thứ tự khối, chống cắt cụt khối cuối và chống ghép tráo khối giữa hai tệp.
- **Cây thư mục Drive (v5):**
  - Mã hoá & giải mã cây thư mục nhiều tầng chứa nhiều tệp, đảm bảo bản mã không rò rỉ bất kỳ tên thư mục hay tên tệp nào.
  - `validateDriveNodes()` chặn đứng chu trình cha-con (`A → B → A`), chặn `parentId` mồ côi và chặn tên chứa ký tự thoát đường dẫn (`../`).
  - `collectSubtreeIds()` thu thập chính xác toàn bộ cây con đệ quy.

### 3. `test/server.test.js` — 24 test
- Toàn bộ vòng đời `POST` / `GET` / `PUT` / `DELETE`, hạn TTL 7 ngày, rate limit, CSP, AWS Signature v4 với Mock MinIO.
- Kiểm tra tệp lớn nhiều khối, chặn `400 INCOMPLETE_CHUNKS` khi thiếu khối ở giữa, chặn `413 PAYLOAD_TOO_LARGE` khi vượt hạn mức, và tự dọn khối mồ côi (`sweepExpired`).
- **Kiểm tra Kho đa tệp & Optimistic Locking (v5):**
  - Lưu kho nhiều thư mục & nhiều tệp, kiểm tra `X-ZKV-Version` tăng dần qua mỗi lần sửa.
  - Xoá 1 nhánh thư mục con → xác nhận MinIO **xoá sạch đúng các khối `.part` của tệp bị xoá** và **giữ nguyên 100% các khối của những tệp còn lại trong kho**.
  - Gửi request cập nhật với `X-ZKV-If-Version` cũ → server trả `409 VERSION_CONFLICT` và bảo toàn nguyên vẹn dữ liệu.

---

## Tự tay trải nghiệm "1 Key = 1 Google Drive mã hoá" (trong 2 phút)

1. Bật Docker Desktop rồi chạy:
   ```bash
   node src/server.js
   ```
2. Mở `http://127.0.0.1:8787`:
   - Bấm **Tạo kho trống** ở Cột 1 → bấm **Mở kho ngay →** để chuyển sang trình quản lý kho ở Cột 2.
   - Bấm **+ Thư mục mới** tạo thư mục `"Tài liệu"`, bấm vào `"Tài liệu"` tạo tiếp thư mục con `"Năm 2026"`.
   - Bấm **+ Tải tệp lên** (hoặc kéo-thả cùng lúc 3–4 tệp bất kỳ vào khung danh sách).
   - Thử **Đổi tên**, **Chuyển** một tệp ra lại `Kho gốc`, hoặc gõ tên tệp vào ô **Tìm nhanh**.
3. Mở MinIO Console tại `http://127.0.0.1:9001` (`minioadmin` / `minioadmin`, bucket `zk-vault`):
   - Bạn sẽ thấy trên MinIO hoàn toàn **không có** thư mục `"Tài liệu"` hay `"Năm 2026"`, cũng không có tên tệp gốc nào — chỉ có duy nhất file bản đồ `<id>.zkv` vài trăm byte và các khối nhị phân phẳng `<id>/<blobId>/0.part`!
