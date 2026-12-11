# 06 — Kiểm thử & Tự tay kiểm chứng

## Chạy toàn bộ bộ kiểm thử (189 kiểm tra tự động)

```bash
npm test                 # hoặc: node --test test/keycode.test.js test/crypto.test.js test/zip.test.js test/diff.test.js test/search.test.js test/server.test.js
```
Kết quả: **61/61 bài test đạt**:
- `test/keycode.test.js` (**11 test**): định dạng key `ZKV1-…` 48 ký tự Base64URL, phân biệt hoa/thường, kiểm tra lỗi đầu vào.
- `test/crypto.test.js` (**22 test**): dẫn xuất khoá HKDF, chia khối STREAM AEAD (`0x04`), chống tráo/cắt cụt/sửa bit, cây thư mục Drive (`0x05`) kèm `folderShares`, `fileShares`, `folderDrops`, `trash[]` (kèm `versions[]`), `versions[]` (giới hạn 10 bản, khôi phục không trùng `blobId`), `recentAccess[]` (giới hạn 20 mục, lọc tệp đã xoá), chặn chu trình, tách miền + mã hoá gói Chia sẻ chỉ đọc (`0x06`) cho cả tệp đơn lẫn nhánh thư mục `buildFolderShareSubtree`, và ECIES P-256 cho Hòm nhận tệp (`0x07`/`0x08`).
- `test/zip.test.js` (**4 test**): chuẩn CRC-32 IEEE 802.3, đóng gói đa luồng nhiều tệp với tên tiếng Việt UTF-8 + thư mục rỗng + tệp 0 byte, `collectFolderEntries` và `collectSelectedEntries` khử trùng chọn nhiều mục, chặn path traversal.
- `test/diff.test.js` (**4 test**): xử lý chuỗi rỗng/giống nhau, **LCS DP** tính chính xác thêm/xoá/thay thế/side-by-side/tỷ lệ tương đồng, **Inline Token Diff** tiếng Việt Unicode và tự chuyển sang **Myers $O((N+M)D)$** khi vượt `MAX_DP_CELLS`.
- `test/search.test.js` (**4 test**): chuẩn hoá tiếng Việt NFD + `đ/Đ`, khoảng cách **Damerau–Levenshtein**, tìm kiếm không dấu/sai lỗi gõ/đa từ khoá/lọc loại + ánh xạ highlight đúng vị trí, và xếp hạng **Frecency** cho Mở gần đây.
- `test/server.test.js` (**16 test**): tích hợp API kho, xung đột phiên bản `409`, TTL tự huỷ & `PATCH /api/secret/expiry`, giữ sống & GC chọn lọc các phiên bản lịch sử `versions[]`, Chia sẻ chỉ đọc (`0x06`) tệp & thư mục + đồng bộ `PUT /api/share` + thu hồi hàng loạt `DELETE /api/shares`, Hòm nhận tệp (`/api/drop*`), vòng đời giữ/dọn khối Thùng rác, hardening (`HEAD`, URI `400`, khối mồ côi `committed = 0`, `TRUST_PROXY`), dọn rác, CSP chặt và Mock S3 `AWS4-HMAC-SHA256`.

Chạy tiếp kiểm thử End-to-End điều khiển trình duyệt Chrome thật:
```bash
npm run test:e2e         # hoặc: node test/e2e.cjs (cần Chrome hoặc Edge)
```
Kết quả: **128/128 kiểm tra E2E đạt 100%**, bao phủ trọn luồng:
- Tạo kho mới 1 click (mặc định Không tự huỷ) → hẹn giờ tự huỷ 2 giờ → đổi về Không tự huỷ.
- Tạo thư mục lồng 2 cấp `"Công việc / Dự án 2026"` → tạo, mở xem & sửa trực tiếp tệp `ke-hoach.txt`.
- Tải lên tệp lớn `9 MB` chia 3 khối `4 MB` → dán key mở ở tab thứ 2 → **tải xuống & ghi trực tiếp 3 khối (9 MB) ra đĩa qua `showSaveFilePicker`**.
- **Giao diện Block kiểu Google Drive & Tìm kiếm mờ:** kiểm tra hiển thị `.drive-card` Lưới/Danh sách, khu vực **Đề xuất mở gần đây**, tìm kiếm sai lỗi gõ (`"kehocah"` → `ke-hoach.txt`), highlight `<mark class="search-hit">`, lọc chip theo loại và xoá đệ quy nhánh thư mục giữ nguyên tệp gốc.
- Tải ảnh PNG, PDF hợp lệ & PDF giả mạo HTML → xem trước ảnh (zoom/xoay không dùng inline style), chặn PDF giả mạo không chạy script, xem PDF hợp lệ trong iframe, đóng preview tự `revokeObjectURL`.
- Tạo liên kết Chia sẻ chỉ đọc (`#s=...`) cho tệp → mở trên tab thứ 3 không có key kho → tải tệp chia sẻ ra đĩa qua `showSaveFilePicker` → chủ kho thu hồi liên kết → tab thứ 4 bị chặn truy cập.
- **Chia sẻ thư mục chỉ đọc có tự động đồng bộ & tải `.zip`:** chia sẻ thư mục `"Tài liệu chia sẻ"` (chứa thư mục con `"Báo cáo"` và tệp `ban-dau.txt`) → mở trên tab thứ 5 ở chế độ chỉ đọc (duyệt thư mục, xem & tải tệp) → chủ kho tạo thêm `moi-them.txt` → tab người nhận bấm **Làm mới** trên đúng URL `#s=...` cũ thấy và đọc ngay tệp mới đồng bộ → cả chủ kho lẫn người nhận đều **tải cả thư mục thành tệp `.zip` chuẩn PKZIP** qua `showSaveFilePicker` → chủ kho xoá thư mục tự động thu hồi link chia sẻ.
- **Lịch sử phiên bản tệp & LCS Diff + Đồng bộ Mở gần đây trong `0x05`:** tạo tệp v1 → sửa thành v2 → mở hộp thoại **Lịch sử phiên bản** → kiểm chứng **Side-by-Side LCS Diff** (highlight token thay đổi, `+2 thêm`, `-1 xoá`, `% tương đồng`) → tải lên v3 → khôi phục về v1 (thành v4, nội dung khớp 100%) → xoá 1 bản cũ → đóng kho (**0 byte `localStorage`**) → mở lại bằng key và xác minh **Mở gần đây** khôi phục chính xác từ `0x05`.
- **Hòm nhận tệp Zero-Knowledge (`#d=...`):** tạo thư mục `"Hòm nộp hồ sơ"` & liên kết `#d=...` → tab thứ 6 (người gửi ẩn danh) mã hoá nộp `cv-ung-vien.txt` kèm ghi chú → chủ kho làm mới phát hiện, giải mã phong bì `0x07`, bấm **Nhập vào kho** và đọc đúng nội dung → nộp thêm `spam.txt` và **Từ chối** → thu hồi hòm nhận → tab thứ 6 bị chặn.
- **Thùng rác, Chọn nhiều mục, Trung tâm chia sẻ & Blob Fallback:** xoá mềm `xoa-thu.txt` vào Thùng rác rồi khôi phục lại Drive và xác nhận 2 bước dọn sạch Thùng rác → chọn nhiều tệp tải gộp `.zip`, di chuyển hàng loạt vào thư mục đích và chọn tất cả chuyển vào Thùng rác → mở **Liên kết chia sẻ** lọc Thư mục và xác nhận 2 bước **Thu hồi tất cả** → kiểm tra Blob fallback khi thiếu `showSaveFilePicker`.
- Xoá toàn bộ kho (xác nhận 2 bước) → xác minh key cũ không còn mở lại được → 0 lỗi JS & 0 vi phạm CSP.

---

## Tự tay trải nghiệm trong 2 phút

1. Khởi chạy server (bằng Docker Desktop, `minio.exe` hoặc Cloudflare R2 — xem [README.md](../README.md)):
   ```bash
   node src/server.js
   ```
2. Truy cập `http://127.0.0.1:8787` trên Chrome hoặc Edge:
   - Bấm **Tạo kho mới** → sao chép chuỗi key `ZKV1-…`.
   - Tạo thư mục `"Tài liệu" / "Đồ án 2026"`, tạo tệp `.txt`, sửa lại vài dòng rồi bấm **Lịch sử** để xem **Side-by-Side LCS Diff** và thử **Khôi phục** phiên bản cũ.
   - Thử chuyển đổi giao diện **Lưới (Block) / Danh sách**, gõ tìm kiếm không dấu hoặc sai 1–2 chữ cái (ví dụ `"do an"` hoặc `"kehocah"`) và kiểm tra mục **Đề xuất mở gần đây** vẫn giữ nguyên sau khi **Đóng kho** rồi mở lại bằng key.
   - Tải lên ảnh PNG/JPG, tệp PDF và tệp lớn nhiều MB:
     - Bấm vào ảnh/PDF để **xem trước trực tiếp** (thử zoom/xoay).
     - Bấm **Chia sẻ** trên 1 tệp → sao chép link `#s=...` mở ở cửa sổ ẩn danh để kiểm tra chế độ **Chỉ đọc**, sau đó bấm **Thu hồi**.
     - Bấm **Tải về** trên tệp lớn → chọn vị trí lưu trong hộp thoại `showSaveFilePicker` để trình duyệt giải mã và ghi thẳng từng khối ra đĩa.
3. Mở MinIO Console tại `http://127.0.0.1:9001` (`minioadmin` / `minioadmin`, bucket `zk-vault`) hoặc Dashboard Cloudflare R2:
   - Kiểm tra trực tiếp: trên S3 hoàn toàn **không có** thư mục `"Tài liệu"` hay `"Đồ án 2026"`, không lộ tên tệp — chỉ có `<id>.zkv`, các khối phẳng `<id>/<blobId>/0.part`, `1.part`… và `shares/<shareId>.zks`!
