# 06 — Kiểm thử & Tự tay kiểm chứng

## Chạy toàn bộ bộ kiểm thử (103 kiểm tra tự động)

```bash
node --test test/keycode.test.js test/crypto.test.js test/zip.test.js test/server.test.js
```
Kết quả: **42/42 bài test đạt**:
- `test/keycode.test.js` (**11 test**): định dạng key `ZKV1-…` 48 ký tự Base64URL, phân biệt hoa/thường, kiểm tra lỗi đầu vào.
- `test/crypto.test.js` (**16 test**): dẫn xuất khoá HKDF, chia khối STREAM AEAD (`0x04`), chống tráo/cắt cụt/sửa bit, cây thư mục Drive (`0x05`) kèm `folderShares`, chặn chu trình, tách miền + mã hoá gói Chia sẻ chỉ đọc (`0x06`) cho cả tệp đơn lẫn nhánh thư mục `buildFolderShareSubtree`.
- `test/zip.test.js` (**3 test**): chuẩn CRC-32 IEEE 802.3, đóng gói đa luồng nhiều tệp với tên tiếng Việt UTF-8 + thư mục rỗng + tệp 0 byte và kiểm chứng trích xuất từng entry, chặn path traversal.
- `test/server.test.js` (**12 test**): tích hợp API kho, xung đột phiên bản `409`, TTL tự huỷ & `PATCH /api/secret/expiry`, Chia sẻ chỉ đọc (`0x06`) tệp & thư mục + đồng bộ `PUT /api/share` + thu hồi, dọn rác chọn lọc, dọn khối mồ côi, CSP chặt (`/zip.js`), Mock S3 xác thực chữ ký `AWS4-HMAC-SHA256` và chặn gọi nhầm Docker với remote S3/R2.

Chạy tiếp kiểm thử End-to-End điều khiển trình duyệt Chrome thật:
```bash
node test/e2e.cjs       # cần Chrome hoặc Edge
```
Kết quả: **61/61 kiểm tra E2E đạt 100%**, bao phủ trọn luồng:
- Tạo kho mới 1 click (mặc định Không tự huỷ) → hẹn giờ tự huỷ 2 giờ → đổi về Không tự huỷ.
- Tạo thư mục lồng 2 cấp `"Công việc / Dự án 2026"` → tạo, mở xem & sửa trực tiếp tệp `ke-hoach.txt`.
- Tải lên tệp lớn `9 MB` chia 3 khối `4 MB` → dán key mở ở tab thứ 2 → **tải xuống & ghi trực tiếp 3 khối (9 MB) ra đĩa qua `showSaveFilePicker`**.
- Tìm kiếm client-side theo đường dẫn → xoá đệ quy nhánh thư mục giữ nguyên tệp gốc.
- Tải ảnh PNG, PDF hợp lệ & PDF giả mạo HTML → xem trước ảnh (zoom/xoay không dùng inline style), chặn PDF giả mạo không chạy script, xem PDF hợp lệ trong iframe, đóng preview tự `revokeObjectURL`.
- Tạo liên kết Chia sẻ chỉ đọc (`#s=...`) cho tệp → mở trên tab thứ 3 không có key kho → tải tệp chia sẻ ra đĩa qua `showSaveFilePicker` → chủ kho thu hồi liên kết → tab thứ 4 bị chặn truy cập.
- **Chia sẻ thư mục chỉ đọc có tự động đồng bộ & tải `.zip`:** chia sẻ thư mục `"Tài liệu chia sẻ"` (chứa thư mục con `"Báo cáo"` và tệp `ban-dau.txt`) → mở trên tab thứ 5 ở chế độ chỉ đọc (duyệt thư mục, xem & tải tệp) → chủ kho tạo thêm `moi-them.txt` → tab người nhận bấm **Làm mới** trên đúng URL `#s=...` cũ thấy và đọc ngay tệp mới đồng bộ → cả chủ kho lẫn người nhận đều **tải cả thư mục thành tệp `.zip` chuẩn PKZIP** qua `showSaveFilePicker` → chủ kho xoá thư mục tự động thu hồi link chia sẻ.
- Xoá toàn bộ kho → xác minh key cũ không còn mở lại được → 0 lỗi JS & 0 vi phạm CSP.

---

## Tự tay trải nghiệm trong 2 phút

1. Khởi chạy server (bằng Docker Desktop, `minio.exe` hoặc Cloudflare R2 — xem [README.md](../README.md)):
   ```bash
   node src/server.js
   ```
2. Truy cập `http://127.0.0.1:8787` trên Chrome hoặc Edge:
   - Bấm **Tạo kho mới** → sao chép chuỗi key `ZKV1-…`.
   - Tạo thư mục `"Tài liệu" / "Đồ án 2026"`, tạo tệp `.txt` và bấm mở lại để chỉnh sửa trực tiếp.
   - Tải lên ảnh PNG/JPG, tệp PDF và tệp lớn nhiều MB:
     - Bấm vào ảnh/PDF để **xem trước trực tiếp** (thử zoom/xoay).
     - Bấm **Chia sẻ** trên 1 tệp → sao chép link `#s=...` mở ở cửa sổ ẩn danh để kiểm tra chế độ **Chỉ đọc**, sau đó bấm **Thu hồi**.
     - Bấm **Tải về** trên tệp lớn → chọn vị trí lưu trong hộp thoại `showSaveFilePicker` để trình duyệt giải mã và ghi thẳng từng khối ra đĩa.
3. Mở MinIO Console tại `http://127.0.0.1:9001` (`minioadmin` / `minioadmin`, bucket `zk-vault`) hoặc Dashboard Cloudflare R2:
   - Kiểm tra trực tiếp: trên S3 hoàn toàn **không có** thư mục `"Tài liệu"` hay `"Đồ án 2026"`, không lộ tên tệp — chỉ có `<id>.zkv`, các khối phẳng `<id>/<blobId>/0.part`, `1.part`… và `shares/<shareId>.zks`!
