# 03 — Mô hình Bảo mật

## Ba trụ cột Zero-Knowledge của hệ thống

1. **Mọi dữ liệu rõ chỉ tồn tại ở trình duyệt:** Tên thư mục, cây thư mục, tên tệp, kiểu MIME và nội dung tệp đều được mã hoá trước khi rời máy người dùng.
2. **Tách biệt khoá hai tầng (`encKey` & `fileKey`):**
   - `encKey` bảo vệ bản đồ cây thư mục `<id>.zkv` và không bao giờ rời trình duyệt.
   - Mỗi tệp tin có một `fileKey` 32 byte ngẫu nhiên riêng biệt bảo vệ các khối `.part` của nó.
3. **Tra cứu một chiều:** Server chỉ nhận `authKey` qua header `Authorization` rồi băm một chiều ra `id`, không có phương tiện toán học để suy ngược lại `K` hay `encKey`.

---

## Phân tích các kịch bản tấn công

| Kịch bản tấn công | Kết quả | Cơ chế phòng vệ |
|---|---|---|
| Quản trị viên hoặc kẻ trộm lấy toàn bộ `vault.db` + bucket MinIO | Chỉ thấy các chuỗi hex (`id`, `blobId`) và các khối nhị phân phẳng; hoàn toàn mù tên tệp, tên thư mục và cấu trúc cha-con | `encKey` không có trên server; lưu trữ vật lý phẳng 100% trên MinIO |
| Theo dõi từ khoá khi người dùng tìm kiếm trong kho | Server không nhận bất kỳ request tìm kiếm nào | Tìm kiếm lọc trực tiếp trên mảng `nodes` trong RAM trình duyệt |
| Sửa 1 bit trong `<id>.zkv` hoặc trong bất kỳ khối `.part` nào | Giải mã thất bại ngay lập tức (`AUTH_FAILED`) | Thẻ xác thực AES-GCM 128-bit |
| Đảo thứ tự khối (`0.part` ↔ `1.part`) | Giải mã thất bại (`AUTH_FAILED`) | Chỉ số khối `uint32_be(i)` nằm trong cả `IV_i` lẫn `AAD_i` |
| Xoá bớt khối cuối của tệp lớn (Truncation Attack) | Bị phát hiện kép (`TRUNCATED_STREAM` & `AUTH_FAILED`) | `totalChunks` khoá trong Manifest + cờ `isLast` trong `AAD` của khối cuối |
| Ghép tráo khối của tệp B sang tệp A trong cùng kho (Splice Attack) | Giải mã thất bại (`AUTH_FAILED`) | Khác `fileKey` và khác `blobId` trong `AAD` |
| Sửa tệp văn bản `.txt` nhiều lần trên cùng một kho | Không bao giờ tái sử dụng Nonce | Mỗi lần lưu tệp `.txt` đều sinh bộ `(fileKey, blobId, noncePrefix)` hoàn toàn mới và xoá `blobId` cũ |
| Chèn tên độc hại `../../` hoặc tạo vòng lặp thư mục `A → B → A` | Bị từ chối ngay (`BAD_NODE_NAME` / `CYCLE_DETECTED`) | `sanitizeNodeName()` và `validateDriveNodes()` kiểm chứng nghiêm ngặt |
| Hai thiết bị cùng sửa 1 kho làm ghi đè mất tệp của nhau | Thiết bị lưu muộn bị chặn `409 VERSION_CONFLICT` | Bảng `vault_meta.manifest_version` + header `X-ZKV-If-Version` |
| Chèn mã độc XSS / CSS inline đánh cắp key trên trang | Bị chặn | CSP nghiêm ngặt (`script-src 'self'; style-src 'self'`), dùng `<progress>` chuẩn HTML5 |

---

## Giới hạn cần lưu ý

- **Mất key `ZKV1-…` là mất vĩnh viễn kho:** Không có tài khoản nên server không thể khôi phục khoá hộ người dùng.
- **Ai cầm key đều có toàn quyền trên kho** (xem, tải, tạo, sửa, xoá). Hãy bảo quản key như chìa khoá vật lý và bấm **Đóng kho** khi dùng xong trên máy chung.
- **Metadata kích thước:** Để bảo vệ ổ đĩa (hạn mức 2 GB/tệp, 5 GB/kho), server biết số lượng khối `.part` và kích thước xấp xỉ của từng tệp, nhưng không biết tên tệp hay loại tệp.
