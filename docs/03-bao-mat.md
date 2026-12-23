# 03 — Mô hình Bảo mật & Kiểm toán Hệ thống

Tài liệu này trình bày **Mô hình mối đe doạ (Threat Model)** của **ZK-Vault Drive**: hệ thống bảo vệ bạn trước những kiểu tấn công nào, phòng thủ bằng cơ chế toán học/lập trình gì, và đâu là giới hạn thực tế mà người dùng cần biết.

> **Chú thích nhanh:** Các khái niệm như *Threat Model*, *CSP*, *XSS*, *Magic Bytes*, *URL Fragment*, *Orphan Chunk*, *Loopback*, *Reverse Proxy* đều được giải thích rõ kèm ví dụ trong [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).

---

## 1. Mô hình mối đe doạ là gì? (Giả định Kẻ tấn công)

Trong an toàn thông tin, khi thiết kế hệ thống Zero-Knowledge, chúng ta đặt ra giả định khắt khe nhất:
- **Máy chủ ứng dụng (`Node.js` + `SQLite`) và kho lưu trữ (`MinIO / S3 / Cloudflare R2`) có thể bị xem trộm hoặc bị chiếm quyền hoàn toàn.** Kẻ tấn công có thể sao chép toàn bộ `data/vault.db`, đọc toàn bộ tệp trong bucket S3, thậm chí ghi log lại mọi HTTP request đi qua server.
- **Đường truyền mạng giữa trình duyệt và server** có thể bị nghe lén nếu không bật HTTPS (ở môi trường triển khai thật phải chạy sau Reverse Proxy HTTPS).
- **Nơi duy nhất được tin cậy:** chính là trình duyệt và bộ nhớ RAM trên máy của người dùng hợp lệ đang mở kho.

Mục tiêu của thiết kế bảo mật là đảm bảo **kể cả khi toàn bộ server và S3 bị lộ**, kẻ tấn công vẫn **không đọc được nội dung, không biết tên tệp/thư mục, không sửa trộm được dữ liệu mà không bị phát hiện, và không leo thang quyền từ liên kết chia sẻ/hòm nhận tệp**.

---

## 2. Bốn trụ cột Zero-Knowledge của hệ thống

1. **Mọi dữ liệu rõ chỉ tồn tại trên RAM trình duyệt:** Tên thư mục, cây thư mục `nodes`, tên tệp, kiểu MIME, nội dung tệp, từ khoá tìm kiếm mờ, lịch sử `versions[]`, lịch sử `recentAccess[]` và dữ liệu so sánh Diff đều chỉ tồn tại trên RAM khi kho đang mở; bấm **Đóng kho** hoặc đóng tab là xoá sạch.
2. **Phân tách khoá bốn tầng (`encKey`, `fileKey`, `shareKey`, cặp khoá ECDH P-256):**
   - `encKey` (dẫn xuất từ Master Key `K` bằng HKDF với `info = "zkv1/enc"`) bảo vệ `<id>.zkv` (`0x05`) và **không bao giờ rời máy người dùng**.
   - Mỗi tệp tin (và mỗi phiên bản cũ) có một `fileKey` 32 byte ngẫu nhiên riêng bảo vệ các khối `.part` (`0x04`).
   - Mỗi liên kết chia sẻ chỉ đọc (`#s=…`) dùng một `shareKey` 32 byte độc lập nằm trong **URL fragment** (`#…` — trình duyệt không bao giờ gửi phần sau `#` lên HTTP server).
   - Mỗi Hòm nhận tệp (`#d=…`) tách riêng **khoá công khai `pubKey`** (`0x08`) để người ngoài nộp bài và **khoá bí mật `privKey`** (`PKCS#8`) cất kín trong `<id>.zkv` để chỉ chủ kho giải mã phong bì `0x07`.
3. **Tra cứu một chiều (`Authorization: Bearer`):** Server chỉ nhận `authKey` (hoặc `shareAuthKey` / `dropAuthKey`), tự băm một chiều SHA-256 để tìm ra `id` / `shareId` / `dropId`. Không có con đường toán học nào để tính ngược từ các khoá xác thực này về `K`, `encKey` hay `privKey`.
4. **Không để dấu vết mặc định ở trình duyệt (`0 byte localStorage` mặc định):** Trình duyệt không ghi key hay metadata vào `localStorage` hoặc cookie mặc định. Chỉ tạm giữ `zkv_active_key` & `zkv_active_folder` trong **`sessionStorage`** để bấm F5 trong cùng tab không mất phiên (tự xoá khi đóng tab hoặc bấm **Đóng kho**). Sổ kho **`localStorage['zkv_local_keyring_v1']`** (`0x09`) hoàn toàn là **opt-in**, được mã hoá bằng WebAuthn PRF hoặc mã PIN PBKDF2-HMAC-SHA256 (`310.000` vòng, `AAD` tách chế độ chống replay).

---

## 3. Phân tích chi tiết các kịch bản tấn công & Cơ chế phòng vệ

| Nhóm rủi ro | Kịch bản tấn công cụ thể | Kết quả thực tế | Cơ chế phòng vệ trong mã nguồn |
|---|---|---|---|
| **Lộ dữ liệu Server / S3** | Kẻ trộm tải toàn bộ `data/vault.db` và bucket `zk-vault` trên MinIO/R2 | Chỉ thấy các chuỗi hex (`id`, `blobId`, `shareId`, `dropId`) và các khối nhị phân phẳng; hoàn toàn mù tên tệp, cấu trúc thư mục và nội dung | `encKey`, `shareKey`, `privKey` không có trên server; S3 lưu trữ phẳng 100% không tạo thư mục thật |
| **Theo dõi hành vi** | Server nghe lén từ khoá người dùng gõ tìm kiếm hoặc theo dõi `localStorage` để biết thói quen mở tệp | Server nhận 0 request tìm kiếm; `localStorage.length === 0` | `ZKSearch` chạy 100% trên RAM; `recentAccess[]` (tối đa 20 mục) được mã hoá kín bằng `encKey` trong `<id>.zkv` (`0x05`) |
| **Sửa trộm / Hỏng khối** | Sửa 1 bit trong `<id>.zkv`, `<shareId>.zks`, `<dropId>.zkd`, phong bì `0x07`, khối `.part` hoặc sổ kho `0x09` | Giải mã báo lỗi ngay (`AUTH_FAILED` / `KEYRING_DECRYPT_FAILED`), từ chối hiển thị hay lưu ra đĩa | Thẻ xác thực **GCM Tag 128-bit** kèm **AAD** gắn số phiên bản (`0x04`..`0x09`) và chế độ sổ kho (`pin` / `webauthn-prf`) |
| **Đảo / Cắt / Tráo khối** | Đổi chỗ `0.part` ↔ `1.part`, xoá khối cuối (**Truncation**), hoặc ghép khối của tệp B vào tệp A (**Splice**) | Bị chặn tức thì (`AUTH_FAILED` hoặc `TRUNCATED_STREAM`) | Chỉ số khối `uint32_be(i)` nằm trong cả `IV_i` & `AAD_i`; khối cuối khoá cờ `isLast = 0x01` đối chiếu với `totalChunks`; mỗi tệp khác `fileKey` và `blobId` |
| **Tái sử dụng Nonce** | Sửa tệp `.txt` hoặc tải phiên bản mới nhiều lần cùng một kho | Không bao giờ lặp lại cặp `(key, IV)` | Mỗi lần lưu tạo mới hoàn toàn `(fileKey, blobId, noncePrefix)`; gói `0x05`/`0x06`/`0x08`/`0x07` luôn sinh `IV` 12 byte mới bằng CSPRNG |
| **Tên độc hại / Vòng lặp** | Đặt tên `../../etc/passwd` (**Path Traversal**) hoặc sửa `parentId` tạo vòng lặp thư mục `A → B → A` | Bị từ chối ngay (`BAD_NODE_NAME` / `CYCLE_DETECTED`) | `sanitizeNodeName()`, `validateDriveNodes()` (`src/crypto.js`), `normalizeZipPath()` (`src/zip.js`) |
| **Ghi đè mất dữ liệu** | Hai thiết bị cùng mở một kho và bấm lưu gần như đồng thời, hoặc `POST /api/secret` trùng kho | Yêu cầu sau bị chặn `409 VERSION_CONFLICT` hoặc `409 VAULT_EXISTS` | `withVaultLock(secretId)` + SQLite CAS `BEGIN IMMEDIATE` trên `vault_meta.manifest_version` + header bắt buộc `X-ZKV-If-Version` |
| **XSS qua Xem trước tệp** | Tải tệp HTML/JavaScript rồi đổi đuôi thành `.pdf` hoặc `.png` hòng chạy mã độc khi nạn nhân xem trước | Bị chặn hiển thị trực tiếp, không thực thi được script | Kiểm chứng **magic bytes** sau giải mã (`%PDF-`, PNG/JPEG/GIF/WebP/AVIF/BMP), gắn MIME đã kiểm chứng, `object-src 'none'` trong CSP và tự `URL.revokeObjectURL()` khi đóng modal |
| **XSS qua Giao diện & CSS** | Chèn `<script>` hoặc `<img onerror=...>` vào tên tệp, nội dung so sánh Diff, highlight tìm kiếm hay thông báo lỗi | Bị vô hiệu hoá hoàn toàn thành văn bản thuần | Render 100% qua DOM `createElement` / `createTextNode` (**0 `innerHTML`** kể cả trong `setMsg()`, Diff và Search highlight); CSP `script-src 'self'; style-src 'self'`; zoom/xoay ảnh bằng CSS class tĩnh |
| **Leo thang quyền `#s=…` (`ro`/`rw`)** | Người cầm link chia sẻ `#s=…` cố đọc tệp ngoài phạm vi chia sẻ, xem lịch sử `versions[]` cũ, hoặc sửa/xoá kho (kể cả link `rw`) | Bị từ chối (`401`/`404`) | `buildFolderShareSubtree()` xoá bỏ `version`/`versions[]`; `shareAuthKey` chỉ gọi được `GET /api/share` và `GET /api/share/chunk` trong `share_blobs`; mode `rw` chỉ nhúng `drop` công khai (không có `privKey`), tệp gửi lên phải qua chủ kho duyệt |
| **Leo thang quyền `#d=…`** | Người gửi qua Drop Box (`#d=…`) cố đọc tệp trong kho, xem bài của người khác hoặc ghi đè `blobId` sẵn có | Bị từ chối (`404`/`409 BLOB_CONFLICT`) | `dropAuthKey` chỉ có quyền ghi một chiều; phong bì `0x07` niêm phong bằng **ECIES P-256** chỉ giải mã được bằng `privKey` trong `<id>.zkv`; server đối chiếu `drop_blobs` & `secret_chunks` |
| **Lộ link sau Xoá mềm** | Đưa tệp/thư mục vào Thùng rác nhưng quên chưa thu hồi link `#s=…` hoặc `#d=…` cũ | Liên kết tự động mất hiệu lực ngay lập tức | `commitDriveNodes()` tự lọc bỏ binding ra khỏi `folderShares`, `fileShares`, `folderDrops` và gọi API thu hồi ngay khi xoá mềm |
| **Lỡ tay bấm nhầm nút huỷ** | Vô tình click vào **Xoá toàn bộ kho**, **Dọn thùng rác**, **Thu hồi tất cả** hoặc **Xoá sổ kho** | Không mất dữ liệu ngay | Cơ chế **xác nhận 2 bước** (`.is-confirm-armed`): lần 1 chỉ chuyển trạng thái cảnh báo trong 5 giây, lần 2 mới thực thi |
| **DoS / Xả rác / Giả IP Proxy / OOM** | Spam tệp tải dở, spam Drop Box, giả `X-Forwarded-For` đổi IP né Rate Limit | Bị chặn `507`/`429`/`403` và giải phóng bộ nhớ an toàn | Quota 6 tầng + `inFlight*` (`MAX_GLOBAL_MB=50GB`, `MAX_ORPHAN_MB=10GB`, `MAX_DROP_MB=1GB`, `MAX_DROP_UNSUBMITTED_BLOBS=10`, `MAX_UPLOAD_MB_PER_HOUR=10GB`); `TRUST_PROXY_HEADER`/`TRUST_PROXY_HOPS`; trần `MAX_RATE_BUCKETS=50000` (FIFO) |
| **Rò rỉ / Lỗi hạ tầng Production** | Dùng nhầm mật khẩu `minioadmin` trên production; rò stack trace `500`; S3 lỗi giữa lúc xoá; truy cập công khai `/api/ready`; cổng MinIO lộ LAN | Được kiểm soát chặt chẽ | `validateProductionS3Config()` chặn khởi động production với credential yếu; ẩn chi tiết lỗi `500`; `X-Request-Id` + JSON access log không ghi secret; outbox `pending_s3_deletes` retry backoff; `Caddyfile.example` trả `403` cho `/api/ready`; `docker-compose.yml` bind `127.0.0.1`; cột `committed` bảo vệ `PATCH expiry`; `resolveStatic()` trả `400` khi `URIError` |

---

## 4. Ý nghĩa các HTTP Security Headers (`SECURITY_HEADERS` trong `src/server.js`)

Mọi trang HTML/JS/CSS tĩnh trả ra từ server đều đính kèm bộ header phòng thủ chiều sâu:

| Header | Giá trị thiết lập | Tác dụng bảo mật |
|---|---|---|
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; frame-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` | Cấm tuyệt đối mọi inline script, inline style, tải tài nguyên từ domain lạ, nhúng plugin `<object>`, và cấm website khác nhúng trang này vào `<iframe>` (**chống Clickjacking**) |
| `X-Content-Type-Options` | `nosniff` | Cấm trình duyệt tự "đoán mò" MIME type (tránh biến tệp text thành JS thực thi) |
| `Referrer-Policy` | `no-referrer` | Không bao giờ gửi địa chỉ trang trước đó ra ngoài qua HTTP `Referer` |
| `Cross-Origin-Opener-Policy` | `same-origin` | Cô lập tiến trình tab trình duyệt khỏi các cửa sổ bật lên đến từ nguồn gốc khác |
| `Cross-Origin-Resource-Policy` | `same-origin` | Ngăn trang web bên ngoài nhúng hoặc đọc lén tài nguyên tĩnh của server |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` *(bật tự động khi `NODE_ENV=production` / `ENABLE_HSTS=1`)* | Ép trình duyệt luôn sử dụng HTTPS cho các lần truy cập sau, chống hạ cấp kết nối |
| `X-Request-Id` | ID ngẫu nhiên hex 16 ký tự (hoặc chuyển tiếp hợp lệ) | Đối chiếu yêu cầu HTTP với Structured JSON Access Log khi điều tra sự cố |

---

## 5. Giới hạn trung thực & Lưu ý vận hành

- **Mất Master Key `ZKV1-…` là mất vĩnh viễn kho:** Vì hệ thống không lưu key và không có tài khoản người dùng, không ai (kể cả quản trị viên máy chủ) có thể khôi phục hộ dữ liệu nếu bạn làm mất chìa khoá.
- **Ai nắm `ZKV1-…` đều có toàn quyền trên kho:** Có thể xem, tải, sửa và xoá toàn bộ kho. Khi chỉ muốn chia sẻ cho người khác xem/tải 1 tệp hoặc 1 thư mục, hãy luôn dùng **Chia sẻ chỉ đọc (`#s=…`)**; khi muốn thu nhận tệp từ người khác, hãy dùng **Hòm nhận tệp (`#d=…`)**.
- **Metadata kích thước & số lượng khối:** Để kiểm soát hạn mức chống làm đầy ổ cứng (`2 GB/tệp`, `5 GB/kho`), server biết số lượng khối `.part` và kích thước xấp xỉ của khối, nhưng không biết tên tệp hay loại tệp.
- **WebAuthn PRF & Địa chỉ IP:** Trình duyệt chặn WebAuthn trên địa chỉ IP trực tiếp (kể cả `http://127.0.0.1:8787`). Để dùng khoá thiết bị cho Sổ kho cục bộ `0x09`, hãy mở qua `http://localhost:8787` hoặc tên miền HTTPS — nếu không hãy dùng chế độ **Mã PIN cục bộ (PBKDF2 310.000 vòng)**.
- **Triển khai thực tế lên Internet:** Luôn chạy sau một **Reverse Proxy hỗ trợ HTTPS** (như Caddyfile mẫu, Nginx hoặc Cloudflare Tunnel), đặt `NODE_ENV=production`, đổi `S3_ACCESS_KEY`/`S3_SECRET_KEY`, bật `TRUST_PROXY=1` và chặn truy cập công khai tới `/api/ready`.

👉 Tra cứu giải thích các thuật ngữ bảo mật tại [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).
