# 03 — Mô hình Bảo mật

## Ba trụ cột Zero-Knowledge của hệ thống

1. **Mọi dữ liệu rõ chỉ tồn tại ở trình duyệt:** Tên thư mục, cây thư mục, tên tệp, kiểu MIME và nội dung tệp đều được mã hoá trước khi rời máy người dùng.
2. **Tách biệt khoá ba tầng (`encKey`, `fileKey` & `shareKey`):**
   - `encKey` bảo vệ bản đồ cây thư mục `<id>.zkv` (`0x05`) và không bao giờ rời trình duyệt.
   - Mỗi tệp tin có một `fileKey` 32 byte ngẫu nhiên riêng biệt bảo vệ các khối `.part` (`0x04`) của nó.
   - Mỗi liên kết chia sẻ có một `shareKey` 32 byte riêng nằm trong URL fragment `#s=...` (trình duyệt không gửi phần sau `#` lên HTTP server) bảo vệ gói `shares/<shareId>.zks` (`0x06`).
3. **Tra cứu một chiều:** Server chỉ nhận `authKey` (hoặc `shareAuthKey`) qua header `Authorization` rồi băm một chiều ra `id` / `shareId`, không có phương tiện toán học để suy ngược lại `K`, `encKey` hay `shareKey`.

---

## Phân tích các kịch bản tấn công

| Kịch bản tấn công | Kết quả | Cơ chế phòng vệ |
|---|---|---|
| Quản trị viên hoặc kẻ trộm lấy toàn bộ `vault.db` + bucket S3 | Chỉ thấy chuỗi hex (`id`, `blobId`, `shareId`) và các khối nhị phân phẳng; hoàn toàn mù tên tệp, tên thư mục và cấu trúc cha-con | `encKey` và `shareKey` không có trên server; lưu trữ vật lý phẳng 100% trên S3 |
| Theo dõi từ khoá khi người dùng tìm kiếm trong kho | Server không nhận bất kỳ request tìm kiếm nào | Tìm kiếm mờ (`ZKSearch`) và lọc trực tiếp trên mảng `nodes` trong RAM trình duyệt |
| Kiểm tra `localStorage` / cookie để lần theo tệp người dùng hay mở | Không lưu bất kỳ byte nào ở trình duyệt (`localStorage.length === 0`) | `recentAccess[]` (tối đa 20 mục) được mã hoá kín trong `<id>.zkv` (`0x05`) bằng `encKey` |
| Sửa 1 bit trong `<id>.zkv`, `<shareId>.zks` hoặc bất kỳ khối `.part` nào | Giải mã thất bại ngay lập tức (`AUTH_FAILED`) | Thẻ xác thực AES-GCM 128-bit |
| Đảo thứ tự khối (`0.part` ↔ `1.part`) | Giải mã thất bại (`AUTH_FAILED`) | Chỉ số khối `uint32_be(i)` nằm trong cả `IV_i` lẫn `AAD_i` |
| Xoá bớt khối cuối của tệp lớn (Truncation Attack) | Bị phát hiện kép (`TRUNCATED_STREAM` & `AUTH_FAILED`) | `totalChunks` khoá trong Manifest + cờ `isLast` trong `AAD` của khối cuối |
| Ghép tráo khối của tệp B sang tệp A trong cùng kho (Splice Attack) | Giải mã thất bại (`AUTH_FAILED`) | Khác `fileKey` và khác `blobId` trong `AAD` |
| Sửa tệp văn bản `.txt` hoặc cập nhật phiên bản nhiều lần trên cùng một kho | Không bao giờ tái sử dụng Nonce | Mỗi lần lưu tạo bộ `(fileKey, blobId, noncePrefix)` hoàn toàn mới; các bản cũ giữ kín trong `versions[]` (tối đa 10 bản/tệp) và bị xoá sạch khối `.part` khi xoá bản hoặc vượt giới hạn |
| Chèn tên độc hại `../../` hoặc tạo vòng lặp thư mục `A → B → A` | Bị từ chối ngay (`BAD_NODE_NAME` / `CYCLE_DETECTED`) | `sanitizeNodeName()` và `validateDriveNodes()` kiểm chứng nghiêm ngặt |
| Hai thiết bị cùng sửa 1 kho làm ghi đè mất tệp của nhau | Thiết bị lưu muộn bị chặn `409 VERSION_CONFLICT` | Bảng `vault_meta.manifest_version` + header `X-ZKV-If-Version` |
| Tải lên tệp HTML/JS đổi đuôi thành `.pdf` hoặc `.png` để tấn công XSS khi xem trước | Bị chặn hiển thị trực tiếp, không thực thi script | Kiểm chứng **magic bytes** sau giải mã (`%PDF-`, chữ ký PNG/JPEG/GIF/WebP/AVIF/BMP), gắn MIME đã kiểm chứng + CSP chặt (`script-src 'self'`, `object-src 'none'`) và thu hồi Blob URL ngay khi đóng preview |
| Người nhận liên kết chia sẻ `#s=...` cố đọc tệp khác ngoài tệp/thư mục được chia sẻ, đọc phiên bản lịch sử cũ, hoặc sửa/xoá | Bị từ chối (`401`/`404`) | `buildFolderShareSubtree()` xoá bỏ `version`/`versions[]` khỏi gói `0x06`; `shareAuthKey` chỉ truy cập `GET /api/share` và `GET /api/share/chunk` cho đúng `blobId` hiện tại trong bảng `shares` / `share_blobs`; mọi API ghi (`PUT /api/share`, `DELETE /api/share`, `DELETE /api/shares`, `/api/secret*`) đều bắt buộc `vaultAuthKey` |
| Người gửi qua Hòm nhận tệp (`#d=...`) cố đọc tệp trong kho, xem bài nộp của người khác hoặc ghi đè `blobId` đã tồn tại | Bị chặn (`404`/`409 BLOB_CONFLICT`) | `dropAuthKey` chỉ có quyền ghi một chiều (`POST /api/drop/submit`, `PUT /api/drop/chunk`); phong bì `0x07` khoá bằng ECDH P-256 ECIES công khai chỉ giải mã được bằng `privKey` trong `<id>.zkv`; server đối chiếu `drop_blobs` & `secret_chunks` chống ghi đè |
| Tệp/thư mục đã đưa vào Thùng rác vẫn còn link `#s=...` hoặc `#d=...` cũ | Bị thu hồi tự động ngay lập tức | `commitDriveNodes` lọc bỏ binding khỏi `folderShares`, `fileShares`, `folderDrops` và gọi API xoá tương ứng ngay khi xoá mềm |
| Lỡ tay bấm nhầm nút phá huỷ (`Xoá toàn bộ kho`, `Dọn thùng rác`, `Thu hồi tất cả`) | Không bị mất dữ liệu ngay | Cơ chế xác nhận 2 bước (bấm lần 1 chuyển sang trạng thái chờ 5 giây, bấm lần 2 mới thực thi) |
| Lộ cổng MinIO cục bộ (`9000`/`9001`) ra mạng LAN khi chạy Docker | Bị chặn từ bên ngoài máy host | `docker-compose.yml` bind cố định `127.0.0.1:9000:9000` và `127.0.0.1:9001:9001` |
| Lỗi mạng/sửa bit giữa chừng khi tải tệp lớn ghi thẳng ra đĩa (`showSaveFilePicker`) | Không lưu tệp hỏng lên ổ cứng | `downloadChunkedFileToWritable` gọi `writable.abort()` khi có lỗi giải mã hoặc sai kích thước, chỉ `writable.close()` sau khi xác thực toàn vẹn 100% các khối |
| Chèn mã độc XSS qua nội dung tệp khi xem Diff, highlight tìm kiếm, thông báo hoặc CSS inline | Bị chặn, không thực thi script | Render Diff, highlight tìm kiếm & `setMsg()` 100% qua DOM `createElement`/`createTextNode` (0 `innerHTML`), kết hợp CSP chặt (`script-src 'self'; style-src 'self'`) và zoom/xoay ảnh bằng CSS class |

---

## Giới hạn cần lưu ý

- **Mất key `ZKV1-…` là mất vĩnh viễn kho:** Không có tài khoản nên server không thể khôi phục khoá hộ người dùng.
- **Ai cầm Master Key `ZKV1-…` đều có toàn quyền trên kho** (xem, tải, tạo, sửa, xoá). Khi chỉ muốn cho người khác xem/tải 1 tệp, hãy dùng tính năng **Chia sẻ chỉ đọc (`#s=...`)** thay vì gửi key kho.
- **Metadata kích thước:** Để bảo vệ ổ đĩa (hạn mức 2 GB/tệp, 5 GB/kho), server biết số lượng khối `.part` và kích thước xấp xỉ của từng tệp, nhưng không biết tên tệp hay loại tệp.
