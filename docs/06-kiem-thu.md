# 06 — Kiểm thử & Tự tay kiểm chứng

## Chạy toàn bộ bộ kiểm thử

```bash
node --test test/keycode.test.js test/crypto.test.js test/server.test.js
```
Kết quả: **31/31 bài test đạt** (`11` test keycode + `12` test mật mã & cây thư mục + `8` test tích hợp API, xung đột phiên bản, dọn rác & MinIO SigV4).

Chạy tiếp kiểm thử End-to-End điều khiển trình duyệt Chrome thật:
```bash
node test/e2e.cjs       # cần Chrome hoặc Edge
```
Kết quả: **19/19 kiểm tra E2E đạt 100%** (tạo kho mới 1 click → tạo thư mục lồng 2 cấp `"Công việc / Dự án 2026"` → tạo, mở xem & sửa trực tiếp tệp `ke-hoach.txt` → tải tệp lớn `9 MB` chia 3 khối → dán key mở ở tab thứ 2 → tải tệp `9 MB` khớp đủ byte → tìm kiếm theo đường dẫn → xoá đệ quy nhánh thư mục → xoá toàn bộ kho).

---

## Tự tay trải nghiệm trong 2 phút

1. Mở Docker Desktop rồi chạy:
   ```bash
   node src/server.js
   ```
2. Truy cập `http://127.0.0.1:8787`:
   - Bấm **✨ Tạo kho mới** → copy lưu lại chuỗi key `ZKV1-…`.
   - Bấm **📁 + Thư mục mới** tạo `"Tài liệu"`, mở vào bên trong tạo thêm `"Đồ án 2026"`.
   - Bấm **📝 + Tạo tệp .txt** soạn một tệp ghi chú ngay trong `"Đồ án 2026"`, sau đó bấm vào lại tên tệp để xem/sửa trực tiếp.
   - Kéo-thả vài tệp PDF, ảnh hoặc video nặng vài trăm MB vào danh sách.
3. Mở MinIO Console tại `http://127.0.0.1:9001` (`minioadmin` / `minioadmin`, bucket `zk-vault`):
   - Kiểm tra trực tiếp: trên MinIO hoàn toàn **không có** thư mục `"Tài liệu"` hay `"Đồ án 2026"`, không lộ tên tệp `.txt` hay `.mp4` — chỉ có gói `<id>.zkv` vài trăm byte và các khối phẳng `<id>/<blobId>/0.part`, `1.part`…!
