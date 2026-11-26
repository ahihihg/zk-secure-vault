# 03 — Bảo mật

## "Zero-knowledge" ở đây nghĩa là gì

Chính xác: **server không có khả năng đọc nội dung**, kể cả khi toàn bộ SQLite và MinIO của nó bị lộ. Không phải "server hứa không đọc", mà là "server không có phương tiện toán học để đọc".

Ba điều kiện tạo nên tính chất đó:

1. Bản rõ (văn bản, tên tệp, MIME type, nội dung các khối 4 MB) chỉ tồn tại ở trình duyệt.
2. `encKey` và `fileKey` (các khoá giải mã) không bao giờ rời khỏi máy khách — `fileKey` chỉ được lưu bên trong gói Manifest `<id>.zkv` đã mã hoá bởi `encKey`.
3. Server tra cứu bằng `id` là **ảnh một chiều** của `authKey`, không thể đảo ngược.

## Kẻ tấn công là ai

| Kẻ tấn công | Có trong tay | Mục tiêu |
|---|---|---|
| **A. Quản trị server tò mò** | toàn bộ SQLite, log, bucket MinIO | đọc nội dung văn bản / tệp hoặc phá tính toàn vẹn |
| **B. Kẻ trộm lưu trữ** | bản sao `vault.db` + toàn bộ file `.zkv`, `.part` | giải mã nội dung |
| **C. Người dùng khác** | không có tài khoản, chỉ gọi HTTP API | dò ra hoặc phá dữ liệu của người khác |
| **D. Người có key** | key `ZKV1-…` của bản ghi | đọc, tải tệp, sửa và xoá bản ghi đó — **được phép** |

## Kết quả từng loại tấn công

| Tấn công | Kết quả | Cơ chế chặn |
|---|---|---|
| A/B đọc `vault.db` hoặc bucket MinIO | Chỉ thấy `id` (hex), `blobId` (hex ngẫu nhiên), chỉ số khối `0..N-1` và các cục byte mã hoá; hoàn toàn không thấy tên tệp, đuôi tệp hay nội dung | Tên tệp, MIME type và `fileKey` nằm kín trong Manifest v3 đã mã hoá bằng `encKey` |
| A dùng `authKey` thu được để tải Manifest & các khối `.part` | Tải được bản mã, **không giải mã được** | `authKey ≠ encKey`, HKDF một chiều |
| C đoán `authKey` | Vô vọng: $2^{256}$ khả năng | Key 256 bit + rate limit theo IP |
| Sửa 1 bit trong Manifest hoặc trong bất kỳ khối `.part` nào | Giải mã thất bại ngay ở khối đó (`AUTH_FAILED`), không xuất tệp hỏng | Thẻ xác thực GCM 128 bit trên từng khối |
| **Tráo đổi thứ tự hai khối** (ví dụ đổi `0.part` với `1.part` trên MinIO) | Giải mã thất bại ngay lập tức (`AUTH_FAILED`) | Chỉ số khối `uint32_be(index)` nằm trong cả `IV_i` lẫn `AAD_i` |
| **Cắt cụt khối cuối của tệp lớn** (xoá các `.part` cuối trên MinIO) | Bị phát hiện kép (`TRUNCATED_STREAM` & `AUTH_FAILED`) | `totalChunks` nằm trong Manifest mã hoá, đồng thời khối cuối bắt buộc có cờ `isLast = 0x01` trong `AAD` |
| **Ghép tráo khối từ tệp khác sang** (Splice Attack) | Giải mã thất bại (`AUTH_FAILED`) | Mỗi tệp sinh `fileKey` 32B ngẫu nhiên mới và gắn `blobId` riêng vào `AAD` |
| Tái sử dụng Nonce giữa các khối trong cùng một tệp | Không bao giờ xảy ra | `IV_i = noncePrefix (8B) ‖ uint32_be(i) (4B)` đảm bảo mỗi khối có Nonce 12B duy nhất |
| Tái sử dụng Nonce khi sửa nội dung (`PUT`) | Không xảy ra | Sửa Manifest sinh IV 12B ngẫu nhiên mới; đổi tệp mới sinh bộ `(fileKey, blobId, noncePrefix)` mới hoàn toàn |
| Gửi Manifest v3 khi chưa upload đủ các khối liên tục `0..N-1` | Server từ chối `400 INCOMPLETE_CHUNKS` | `validateManifestBlob()` kiểm tra `COUNT`, `MIN(index)=0`, `MAX(index)=COUNT-1` trong SQLite |
| Upload dồn dập vượt dung lượng cho phép | Bị chặn `413 PAYLOAD_TOO_LARGE` hoặc `429 RATE_LIMITED` | Kiểm tra mỗi khối ≤ `8 MB`, tổng các khối ≤ `2 GB` (`maxTotalBytes`), và rate limit riêng cho chunk |
| Mở tab upload vài trăm MB rồi tắt ngang (rác mồ côi) | Tự động bị dọn sạch | `sweepExpired()` quét cả bảng `secret_chunks` độc lập để xoá các khối hết hạn chưa có Manifest |
| Chèn script / CSS inline để đánh cắp key | Bị chặn | CSP `script-src 'self'; style-src 'self'`, thanh tiến trình dùng thẻ `<progress>` chuẩn HTML5 không dùng inline style |

## Những gì hệ thống **không** bảo vệ

| Rủi ro | Vì sao không chặn được | Giảm thiểu |
|---|---|---|
| **Mất key** | Không có bản sao nào của key ngoài chỗ người dùng giữ | Tự lưu trong password manager |
| **Ai có key là đọc, sửa và xoá được** | Mô hình capability dùng 1 key duy nhất | Coi key như chìa khoá vật lý |
| **Máy người dùng bị nhiễm mã độc** | Malware đọc được dữ liệu trên máy khi đang giải mã | Ngoài phạm vi bảo vệ của ứng dụng web |
| **Metadata kích thước & số khối** | Server thấy số lượng khối `.part` và tổng dung lượng xấp xỉ của tệp | Chấp nhận để kiểm soát hạn mức lưu trữ 2 GB |
| **HTTPS bị chặn nếu chạy HTTP thuần qua Internet** | Nếu không bật TLS khi lên mạng công cộng thì `authKey` lộ trên đường truyền | Bắt buộc reverse proxy HTTPS (HSTS) khi triển khai thực tế |
