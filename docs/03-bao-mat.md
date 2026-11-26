# 03 — Bảo mật

## "Zero-Knowledge Drive" bảo vệ những gì?

Không chỉ bảo vệ **nội dung bên trong tệp**, kiến trúc `VERSION_DRIVE` (`0x05`) còn bảo vệ **toàn bộ cấu trúc tổ chức của kho**:

1. **Ẩn hoàn toàn cây thư mục & tên tệp:** Tên các thư mục, độ sâu lồng nhau, tên tệp và kiểu MIME đều nằm gọn bên trong gói `<id>.zkv` đã mã hoá bằng `encKey`. Trên MinIO S3, tất cả các khối dữ liệu đều nằm phẳng dưới dạng `<id>/<blobId>/<index>.part`.
2. **Tách biệt khoá cho từng tệp (`fileKey`):** Mỗi tệp tin trong kho được mã hoá bằng một khoá AES-256 ngẫu nhiên 32 byte riêng biệt, độc lập với nhau và độc lập với `encKey`.
3. **Định danh một chiều:** Server chỉ nhận `authKey` để băm ra `id` = `SHA-256("zkv1/id" ‖ authKey)[0..15]`, không có khả năng suy ngược ra `encKey` hay `K`.

---

## Bảng phân tích các kịch bản tấn công

| Kịch bản tấn công | Kết quả | Cơ chế phòng vệ |
|---|---|---|
| Quản trị viên hoặc kẻ trộm lấy toàn bộ `vault.db` + bucket MinIO | Chỉ thấy các chuỗi hex ngẫu nhiên (`id`, `blobId`) và các khối nhị phân `.part`; không biết tên tệp, tên thư mục hay tệp nào chung thư mục với tệp nào | `encKey` không bao giờ rời trình duyệt; lưu trữ vật lý phẳng trên S3 |
| Đọc lén từ khoá khi người dùng tìm kiếm tệp trong kho | Server không nhận được bất kỳ request tìm kiếm nào | Tìm kiếm chạy 100% trên RAM trình duyệt sau khi giải mã Manifest |
| Sửa 1 bit trong bản đồ kho `<id>.zkv` hoặc trong bất kỳ khối `.part` nào | Giải mã báo lỗi `AUTH_FAILED` ngay lập tức | Thẻ xác thực AES-GCM 128-bit |
| Đảo thứ tự hai khối của tệp lớn (`0.part` ↔ `1.part`) | Giải mã thất bại (`AUTH_FAILED`) | Chỉ số khối `uint32_be(index)` gắn chặt vào cả `IV_i` và `AAD_i` |
| Xoá bớt khối cuối của tệp lớn (Truncation Attack) | Bị chặn kép (`TRUNCATED_STREAM` & `AUTH_FAILED`) | `totalChunks` nằm trong Manifest mã hoá + cờ `isLast` nằm trong `AAD` của khối cuối |
| Tráo khối của tệp B sang tệp A trong cùng một kho (Splice Attack) | Giải mã thất bại (`AUTH_FAILED`) | Tệp A và B có `fileKey` khác nhau và `blobId` khác nhau trong `AAD` |
| Chèn tên tệp độc hại kiểu `../../etc/passwd` hoặc chu trình thư mục `A → B → A` | Bị từ chối ngay ở tầng mật mã (`BAD_NODE_NAME` / `CYCLE_DETECTED`) | `sanitizeNodeName()` và `validateDriveNodes()` kiểm chứng mọi node khi đóng/mở gói |
| Hai thiết bị cùng mở 1 key và sửa cây thư mục cùng lúc gây mất dữ liệu | Thiết bị lưu muộn nhận `409 VERSION_CONFLICT`, dữ liệu mới trên MinIO được giữ nguyên an toàn | Khoá lạc quan (`manifest_version` trong bảng `vault_meta` + header `X-ZKV-If-Version`) |
| Chốt kho khi có tệp tải thiếu khối ở giữa | Server từ chối `400 INCOMPLETE_CHUNKS` | `validateManifestBlobs()` kiểm tra liên tục `0..N-1` cho từng `blobId` trong kho |
| Làm đầy ổ đĩa bằng cách nhồi quá nhiều tệp hoặc bỏ dở giữa chừng | Bị chặn `413` / `400` và tự động thu dọn | Giới hạn 2 GB/tệp, 5 GB/kho, tối đa 2.000 tệp/kho + `sweepExpired()` dọn khối mồ côi |
| Đánh cắp key bằng XSS / CSS injection | Bị chặn bởi chính sách trình duyệt | CSP nghiêm ngặt (`script-src 'self'; style-src 'self'`), render tên tệp bằng `textContent` |

---

## Những gì hệ thống **không** bảo vệ (Giới hạn của mô hình)

| Rủi ro | Nguyên nhân | Khuyến nghị |
|---|---|---|
| **Mất key `ZKV1-…`** | Không có tài khoản, server không giữ bản sao khoá nào | Lưu key trong trình quản lý mật khẩu (Password Manager) |
| **Lộ key cho người không tin cậy** | Mô hình 1 capability key duy nhất: ai cầm key đều có quyền đọc, thêm, sửa, xoá trên kho đó | Chỉ gửi key qua kênh liên lạc đầu-cuối an toàn; xoá kho khi hết nhu cầu |
| **Lộ số lượng tệp & tổng dung lượng xấp xỉ** | Server biết có bao nhiêu `blobId` và kích thước từng khối `.part` để kiểm soát hạn mức 5 GB và dọn rác | Tên tệp, loại tệp và cây thư mục vẫn hoàn toàn ẩn kín |
| ** Thiết bị người dùng nhiễm mã độc** | Malware trên máy khách có thể đọc dữ liệu khi trình duyệt đã giải mã | Đảm bảo an toàn thiết bị đầu cuối |
