# 00 — Từ điển Thuật ngữ Kỹ thuật & Chú thích Khái niệm

Tài liệu này giải thích toàn bộ các thuật ngữ chuyên môn xuất hiện trong bộ tài liệu của **ZK-Vault Drive** bằng ngôn ngữ dễ hiểu, kèm ví dụ thực tế và chỉ ra vị trí áp dụng ngay trong mã nguồn của dự án. Nếu khi đọc các tài liệu từ `01` đến `06` bạn gặp từ viết tắt hoặc thuật ngữ lạ, hãy tra nhanh tại đây.

---

## Mục lục theo nhóm chủ đề

1. [Mật mã học cơ bản & Mã hoá đối xứng](#1-mật-mã-học-cơ-bản--mã-hoá-đối-xứng)
2. [Mật mã bất đối xứng (Hòm nhận tệp Drop Box)](#2-mật-mã-bất-đối-xứng-hòm-nhận-tệp-drop-box)
3. [Web, Giao thức HTTP & Bảo mật trình duyệt](#3-web-giao-thức-http--bảo-mật-trình-duyệt)
4. [Lưu trữ, Cơ sở dữ liệu & Hạ tầng](#4-lưu-trữ-cơ-sở-dữ-liệu--hạ-tầng)
5. [Thuật toán xử lý dữ liệu trong ứng dụng](#5-thuật-toán-xử-lý-dữ-liệu-trong-ứng-dụng)
6. [Kiểm thử & Kỹ thuật phần mềm](#6-kiểm-thử--kỹ-thuật-phần-mềm)

---

## 1. Mật mã học cơ bản & Mã hoá đối xứng

| Thuật ngữ | Giải thích dễ hiểu & Ví dụ | Áp dụng trong dự án |
|---|---|---|
| **Zero-Knowledge (Không biết trước) / E2EE (End-to-End Encryption)** | Mô hình mà **máy chủ chỉ lưu bản đã mã hoá**, tuyệt đối không có khoá giải mã và không đọc được nội dung, tên tệp hay cấu trúc thư mục của người dùng — ngay cả khi quản trị viên hoặc hacker chiếm quyền máy chủ. Ví như gửi một chiếc két sắt khoá chặt vào kho ký gửi: chủ kho giữ két hộ bạn nhưng không có chìa để mở. | Toàn bộ kiến trúc dự án ([`src/crypto.js`](../src/crypto.js), [`public/app.js`](../public/app.js)) |
| **Mã hoá đối xứng (Symmetric Encryption)** | Kiểu mã hoá dùng **cùng một chìa khoá** cho cả hai chiều: khoá (mã hoá) và mở (giải mã). Tốc độ rất nhanh, phù hợp để mã hoá tệp lớn hàng GB. | Thuật toán AES-256-GCM trong [`src/crypto.js`](../src/crypto.js) |
| **Master Key (`K`) / Root Key** | Chìa khoá gốc ngẫu nhiên dài 32 byte (256 bit) sinh ra ngay trên trình duyệt khi tạo Kho mới. Từ một chìa khoá gốc duy nhất này, hệ thống đẻ ra các khoá con (`encKey`, `authKey`). | Hiển thị cho người dùng dạng chuỗi `ZKV1-…` |
| **CSPRNG (Cryptographically Secure Pseudo-Random Number Generator)** | Bộ sinh số ngẫu nhiên an toàn mật mã (`crypto.getRandomValues` trên trình duyệt, `crypto.randomBytes` trên Node.js). Số sinh ra không thể đoán trước bằng thống kê, khác với `Math.random()`. | Sinh Master Key, `fileKey`, `shareKey`, `noncePrefix`, `IV`, `blobId` |
| **Hàm băm (Hash) / SHA-256** | Hàm toán học biến dữ liệu bất kỳ thành một chuỗi "vân tay" cố định 32 byte (256 bit). Hai tính chất vàng: (1) chỉ sửa 1 bit đầu vào là vân tay đổi hoàn toàn, (2) **một chiều** — từ vân tay không thể suy ngược lại dữ liệu gốc. | Biến `authKey` thành `id` định danh kho (`SHA-256("zkv1/id" ‖ authKey)`), tương tự cho `shareId` và `dropId` |
| **HKDF-SHA256 (HMAC-based Key Derivation Function)** | Hàm **dẫn xuất khoá** chuẩn RFC 5869: nhận một khoá gốc `K` và một nhãn ngữ cảnh `info`, trộn qua HMAC-SHA256 để sinh ra nhiều khoá con độc lập về mặt toán học. | `deriveKeys()` sinh `encKey` (`"zkv1/enc"`) và `authKey` (`"zkv1/auth"`), `deriveShareKeys()`, `deriveDropKeys()` |
| **Domain Separation (Tách miền)** | Kỹ thuật gắn thêm chuỗi nhãn riêng (`info` hoặc `AAD`) vào từng mục đích sử dụng khoá. Nhờ vậy khoá dùng cho **xác thực** không bao giờ giải mã được dữ liệu, và khoá **chia sẻ** không bao giờ truy cập được kho gốc. | `"zkv1/enc"`, `"zkv1/auth"`, `"zkv1/share/enc"`, `"zkv1/drop/envelope"` |
| **AES-256-GCM** | Chuẩn mã hoá đối xứng hiện đại với khoá 256 bit ở chế độ **GCM (Galois/Counter Mode)**. Vừa giữ bí mật nội dung, vừa phát hiện ngay nếu có ai sửa lén dù chỉ 1 bit bản mã. | Mã hoá mọi gói `0x04`, `0x05`, `0x06`, `0x07`, `0x08` |
| **AEAD (Authenticated Encryption with Associated Data)** | "Mã hoá có xác thực kèm dữ liệu liên kết": một cơ chế mã hoá vừa **giấu kín nội dung**, vừa **niêm phong tính toàn vẹn** cho cả bản mã lẫn một phần thông tin công khai đi kèm (`AAD`). | Tính chất cốt lõi của AES-256-GCM trong toàn dự án |
| **Nonce / IV (Initialization Vector)** | Một giá trị 12 byte (96 bit) dùng **duy nhất một lần** cho mỗi phép mã hoá AES-GCM. Nếu dùng trùng `(cùng khoá, cùng IV)` hai lần, hacker có thể bẻ gãy tính bí mật và thẻ xác thực. | `IV` ngẫu nhiên 12 byte trong `0x05`/`0x06`, và `noncePrefix (8B) ‖ index (4B)` trong `0x04` |
| **AAD (Additional Authenticated Data)** | Dữ liệu **không bị mã hoá** nhưng được đem vào phép tính thẻ xác thực của AES-GCM. Nếu ai thay đổi AAD (như đổi số phiên bản hay đổi vị trí khối `0.part` ↔ `1.part`), quá trình giải mã lập tức báo lỗi. | `[0x05]`, `[0x06]`, và chuỗi 38 byte `AAD_i` của từng khối `.part` |
| **GCM Tag (Thẻ xác thực 16 byte)** | Con dấu mật mã 128 bit (16 byte) gắn ở cuối mỗi bản mã. Khi giải mã, nếu thẻ không khớp (sai khoá, bản mã bị hỏng hoặc bị sửa), Web Crypto API ném lỗi và từ chối trả dữ liệu. | Luôn nằm 16 byte cuối mọi gói nhị phân của hệ thống |
| **Big-Endian (`uint32_be`)** | Quy ước ghi một số nguyên 32 bit (4 byte) theo thứ tự byte lớn nhất đứng trước (từ trái sang phải), giúp trình duyệt và máy chủ hiểu giống hệt nhau. | Ghi chỉ số khối `i` vào `IV_i` và `AAD_i`; ghi trường ZIP |
| **STREAM AEAD** | Kiến trúc chia một tệp lớn thành nhiều khối nhỏ cố định (`4 MB`) rồi nối các khối lại bằng chỉ số thứ tự `i` và cờ kết thúc `isLast` trong `AAD`. Cho phép tải lên/xuống đa luồng mà không tốn RAM và vẫn chống cắt cụt hay đảo thứ tự khối. | Gói khối `.part` phiên bản `0x04` trong [`src/crypto.js`](../src/crypto.js) |
| **Base64URL** | Cách biểu diễn dữ liệu nhị phân thành chuỗi chữ và số an toàn trên URL: chỉ dùng `A–Z`, `a–z`, `0–9`, `-` và `_` (không có `+`, `/`, `=` gây lỗi đường dẫn). 32 byte chuyển thành đúng **43 ký tự** Base64URL. | Chuỗi key `ZKV1-…`, `#s=…`, `#d=…`, `Authorization: Bearer …` |
| **Canonical (Dạng chuẩn tắc)** | Định dạng duy nhất hợp lệ sau khi chuẩn hoá (ví dụ chuỗi Base64URL dài đúng 43 ký tự không thừa bit đệm). Tránh trường hợp nhiều chuỗi khác nhau giải mã ra cùng 1 key. | [`src/keycode.js`](../src/keycode.js) kiểm tra độ dài & bit đệm |

---

## 2. Mật mã bất đối xứng (Hòm nhận tệp Drop Box)

| Thuật ngữ | Giải thích dễ hiểu & Ví dụ | Áp dụng trong dự án |
|---|---|---|
| **Mã hoá bất đối xứng (Asymmetric / Public-Key)** | Khác với đối xứng (1 chìa chung), bất đối xứng dùng **1 cặp 2 chìa**: **Public Key** (như ổ khoá mở sẵn, phát công khai cho ai cũng có thể bấm khoá gửi thư vào) và **Private Key** (chỉ chủ nhân giữ để mở hộp thư). | Hòm nhận tệp Drop Box (`#d=…`) |
| **Public Key (`pubKey`) & Private Key (`privKey`)** | **Khoá công khai** chia sẻ ra ngoài để người khác mã hoá gửi dữ liệu cho bạn; **Khoá bí mật** giấu kín để chỉ bạn mới giải mã được. | `pubKey` nằm trong gói `0x08`, `privKey` cất kín trong `<id>.zkv` (`folderDrops[]`) |
| **ECDH P-256 (Elliptic-Curve Diffie-Hellman)** | Giao thức trao đổi khoá trên đường cong Elliptic chuẩn NIST `P-256`. Hai bên (mỗi bên có cặp Public/Private riêng) kết hợp khoá công khai của nhau sẽ tính ra **cùng một bí mật chung** mà không cần gửi bí mật đó qua mạng. | `deriveBits` ECDH P-256 trong `encryptDropEnvelope()` / `decryptDropEnvelope()` |
| **Ephemeral Key (`ephPub` / `ephPriv`)** | Cặp khoá ECDH **dùng một lần** được trình duyệt người gửi tạo mới cho riêng mỗi tệp nộp vào Drop Box, gửi kèm `ephPub` rồi vứt bỏ `ephPriv` ngay. Đảm bảo các lần nộp tệp hoàn toàn độc lập với nhau. | 65 byte `ephPub` ở đầu phong bì `0x07` |
| **ECIES (Elliptic Curve Integrated Encryption Scheme)** | "Lược đồ mã hoá tích hợp đường cong Elliptic": kết hợp **ECDH** (thoả thuận bí mật chung) + **HKDF** (tạo khoá đối xứng) + **AES-GCM** (mã hoá dữ liệu thực). Phối hợp tốc độ của đối xứng với khả năng gửi 1 chiều của bất đối xứng. | Gói phong bì Drop Envelope (`0x07`) |
| **PKCS#8 & Uncompressed Point (`0x04 \|\| X \|\| Y`)** | Hai định dạng chuẩn để xuất/nhập khoá đường cong Elliptic: `PKCS#8` là vỏ chuẩn lưu `privKey`, còn `Uncompressed Point` (65 byte bắt đầu bằng `0x04` theo sau hai toạ độ `X`, `Y` mỗi toạ độ 32 byte) là dạng thô của `pubKey`. | `ECDH_PUB_BYTES = 65` trong [`src/crypto.js`](../src/crypto.js) |

---

## 3. Web, HTTP & Bảo mật trình duyệt

| Thuật ngữ | Giải thích dễ hiểu & Ví dụ | Áp dụng trong dự án |
|---|---|---|
| **Client & Server** | **Client** là trình duyệt chạy trên máy người dùng (Chrome/Edge…); **Server** là chương trình Node.js chạy ở máy chủ tiếp nhận dữ liệu đã mã hoá. | `public/*` là Client; `src/server.js` là Server |
| **URL Fragment (`#s=…`, `#d=…`)** | Phần nằm sau dấu `#` trong địa chỉ web (ví dụ `https://.../ #s=abc`). Theo chuẩn trình duyệt, phần sau `#` **chỉ trình duyệt đọc được và không bao giờ gửi lên HTTP Server**. | Chứa `shareKey` (`#s=…`) và `dropToken` (`#d=…`) |
| **HTTP Method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`)** | Động từ biểu thị hành động trên API: `GET` (đọc), `POST` (tạo mới), `PUT` (cập nhật/ghi đè), `PATCH` (sửa một phần), `DELETE` (xoá), `HEAD` (chỉ lấy header để kiểm tra mà không tải nội dung). | Các route `/api/secret*`, `/api/share*`, `/api/drop*` |
| **Header, Query String & Body** | Ba phần của một yêu cầu HTTP: **Header** mang thông tin điều khiển (`Authorization`, `X-ZKV-Version`), **Query** là tham số sau dấu `?` (`?blobId=...&index=0`), **Body** là dữ liệu nhị phân/JSON gửi kèm. | Đặc tả chi tiết tại [04-API](./04-api.md) |
| **`Authorization: Bearer <token>`** | Cách chuẩn gửi thẻ thông hành trong HTTP Header. Người cầm chuỗi `<token>` ("Bearer") nào sẽ có đúng quyền tương ứng của token đó (`vaultAuthKey`, `shareAuthKey`, hoặc `dropAuthKey`). | Xác thực mọi API trong [`src/server.js`](../src/server.js) |
| **CSP (`Content-Security-Policy`)** | Hàng rào an ninh do server gửi qua HTTP Header quy định trình duyệt **chỉ được chạy mã JavaScript và CSS từ chính nguồn gốc hợp lệ (`'self'`)**, cấm mã nhúng inline (`<script>...</script>`, `style="..."`) để chặn đứng tấn công chèn mã độc. | `SECURITY_HEADERS` trong [`src/server.js`](../src/server.js) |
| **XSS (Cross-Site Scripting)** | Lỗ hổng khi kẻ tấn công nhét mã JavaScript độc hại vào tên tệp, nội dung tệp hay giao diện web để đánh cắp khoá trên RAM trình duyệt nạn nhân. | Chặn bằng CSP, zero `innerHTML`, dùng `createElement`/`textContent` |
| **Magic Bytes & MIME Type** | **MIME Type** là nhãn khai báo loại tệp (`image/png`, `application/pdf`). **Magic Bytes** là vài byte chữ ký thực sự ở đầu nội dung tệp (`%PDF-`, `\x89PNG`). Kiểm tra magic bytes ngăn kẻ xấu đổi tên tệp `.html` thành `.pdf` để lừa chạy script. | `verifyDecryptedPreviewMime()` trong [`public/app.js`](../public/app.js) |
| **`localStorage` vs RAM** | **`localStorage`** là bộ nhớ lưu lâu dài trên ổ đĩa trình duyệt (tồn tại kể cả khi tắt tab, dễ bị kiểm tra lịch sử). **RAM** là bộ nhớ tạm biến mất hoàn toàn ngay khi đóng tab hoặc bấm **Đóng kho**. | Hệ thống lưu **0 byte** trong `localStorage` |
| **Debounce** | Kỹ thuật "chờ tay người dùng ngừng gõ" một khoảng ngắn (250 ms) rồi mới chạy hàm xử lý, tránh việc đang dán nửa chừng chuỗi key đã báo lỗi liên tục. | Tự động mở kho khi dán key vào `#keyIn` |
| **File System Access API (`showSaveFilePicker`)** | Giao diện trình duyệt hiện đại (Chrome/Edge) cho phép người dùng chọn nơi lưu trên ổ cứng rồi ghi từng khối giải mã **trực tiếp xuống đĩa** qua `WritableStream`, tải tệp vài GB mà không tốn RAM. | `openDiskSaveHandle()` và `downloadChunkedFileToWritable()` |
| **Blob & `URL.revokeObjectURL()`** | **Blob (Binary Large Object)** là đối tượng chứa dữ liệu nhị phân trong bộ nhớ trình duyệt (tự đẩy ra vùng tạm ổ đĩa khi lớn). Khi tạo link tạm để xem ảnh/PDF hay tải fallback (`≤ 250 MB`), phải gọi `revokeObjectURL()` sau đó để giải phóng bộ nhớ. | Preview ảnh/PDF và Blob fallback đa trình duyệt |
| **Path Traversal (Leo thang đường dẫn)** | Kẻ tấn công cố chèn chuỗi `../` vào tên tệp hoặc đường dẫn URL hòng đọc trộm tệp hệ thống ngoài thư mục cho phép. | Chặn bởi `sanitizeNodeName()`, `normalizeZipPath()`, `resolveStatic()` |
| **Reverse Proxy & `TRUST_PROXY`** | **Reverse Proxy** (như Nginx, Caddy, Cloudflare) là máy chủ đứng trước chuyển tiếp lưu lượng HTTPS từ Internet vào Node.js cục bộ. Bật `TRUST_PROXY=1` giúp server đọc đúng IP thật của người dùng từ header `X-Forwarded-For` để đếm Rate Limit chính xác. | `DEFAULTS.trustProxy` trong [`src/server.js`](../src/server.js) |
| **Rate Limiting** | Giới hạn số yêu cầu tối đa từ một địa chỉ IP trong 1 phút (ví dụ tối đa 30 `POST`, 1.200 khối tải lên/phút), chống spam làm nghẽn băng thông hoặc dò quét dữ liệu (`429 RATE_LIMITED`). | Bộ đếm rate limit trong [`src/server.js`](../src/server.js) |

---

## 4. Lưu trữ, Cơ sở dữ liệu & Hạ tầng

| Thuật ngữ | Giải thích dễ hiểu & Ví dụ | Áp dụng trong dự án |
|---|---|---|
| **Hybrid Storage (Lưu trữ lai)** | Kiến trúc phối hợp 2 kho lưu trữ theo thế mạnh: **SQLite** siêu nhanh cho tra cứu chỉ mục/metadata nhỏ, và **S3 / MinIO** chuyên trị lưu trữ đối tượng nhị phân dung lượng lớn. | Phối hợp `data/vault.db` + S3/MinIO trong [`src/server.js`](../src/server.js) |
| **SQLite (`data/vault.db`)** | Hệ quản trị cơ sở dữ liệu gọn nhẹ lưu trọn trong một tệp đơn trên ổ cứng, Node 24 tích hợp sẵn qua `node:sqlite` không cần cài đặt thêm dịch vụ ngoài. | Lưu 8 bảng metadata tại `data/vault.db` |
| **Metadata (Siêu dữ liệu)** | "Dữ liệu mô tả về dữ liệu" (ví dụ: ngày tạo, thời điểm hết hạn `expires_at`, phiên bản `manifest_version`, kích thước khối `size`), tách biệt khỏi nội dung bản mã thực sự. | Chỉ có ở SQLite; tên tệp & cây thư mục thật được mã hoá kín trong `<id>.zkv` |
| **Object Storage (S3 / MinIO / Cloudflare R2)** | Hệ thống lưu trữ dữ liệu dạng đối tượng phẳng (`key → bytes`) qua HTTP API theo chuẩn **Amazon S3**. **MinIO** là bản S3 mã nguồn mở chạy cục bộ (Docker hoặc `minio.exe`), còn **Cloudflare R2** là dịch vụ S3 trên mây. | Bucket `zk-vault`, client tự viết [`src/s3.js`](../src/s3.js) |
| **Bucket** | Khái niệm tương tự "ổ đĩa gốc" hoặc "thùng chứa cấp cao nhất" trong Object Storage (trong dự án mặc định tên là `zk-vault`). | `DEFAULTS.bucket` trong [`src/s3.js`](../src/s3.js) |
| **Flat Storage (Lưu trữ phẳng)** | Cách lưu trữ mà mọi khối dữ liệu nằm ngang hàng theo mã hex (`<id>/<blobId>/<i>.part`), **không tạo thư mục thật** theo tên tài liệu của người dùng, giúp giấu kín hoàn toàn cấu trúc cây thư mục. | Thiết kế toàn bộ object key trên MinIO/R2 |
| **AWS Signature v4 (`AWS4-HMAC-SHA256`)** | Chuẩn chữ ký điện tử của Amazon dùng chứng thực yêu cầu gửi tới S3/MinIO/R2 bằng chuỗi băm HMAC-SHA256 dẫn xuất 4 bậc (`Date → Region → s3 → aws4_request`), không cần cài AWS SDK nặng nề. | Cài đặt thuần Node.js trong [`src/s3.js`](../src/s3.js) |
| **Docker / Container / Volume** | **Docker** gói sẵn phần mềm phụ trợ (MinIO) vào một hộp cô lập (**Container**) để chạy đồng nhất mà không phải cài trực tiếp lên Windows. **Volume** (`./data/minio:/data`) là cầu nối gắn thư mục thật trên ổ cứng vào trong container để không mất dữ liệu khi tắt máy. | Cấu hình trong [`docker-compose.yml`](../docker-compose.yml) |
| **Loopback (`127.0.0.1`)** | Địa chỉ mạng nội bộ chỉ máy tính đang chạy mới gọi tới được, người khác trong cùng mạng Wi-Fi/LAN không thể kết nối vào. | Ràng buộc cổng `127.0.0.1:9000` và `127.0.0.1:9001` cho MinIO |
| **Optimistic Locking (Khoá lạc quan — `409 Conflict`)** | Cơ chế chống hai thiết bị cùng sửa 1 kho rồi ghi đè mất dữ liệu của nhau: server đánh số phiên bản `manifest_version` (`1, 2, 3…`); nếu bạn gửi bản sửa dựa trên số phiên bản cũ, server từ chối `409 VERSION_CONFLICT` để bạn tải lại bản mới nhất trước. | Bảng `vault_meta` + header `X-ZKV-Version` / `X-ZKV-If-Version` |
| **TTL (Time To Live)** | Thời hạn tồn tại của kho, liên kết chia sẻ hoặc hòm nhận tệp trước khi tự động bị xoá vĩnh viễn. Mặc định kho mới chọn `0` (Không tự huỷ). | `X-ZKV-TTL`, `PATCH /api/secret/expiry` |
| **Garbage Collection (GC — Thu gom rác)** | Cơ chế tự động tìm và xoá sạch khỏi SQLite lẫn S3 các khối `.part` không còn ai sử dụng (do tệp bị xoá, phiên bản cũ bị gỡ, hoặc hết hạn TTL). | `syncAndPurgeVaultBlobs()` và `sweepExpired()` |
| **Orphan Chunk (Khối mồ côi) & Cột `committed`** | **Khối mồ côi** là các mảnh 4 MB tải lên dở dang (do rớt mạng giữa chừng) nhưng chưa bao giờ được ghi vào Manifest. Cột `committed` đánh dấu khối nào đã chính thức thuộc về kho (`committed = 1`) hay đang tải dở (`committed = 0`) để `PATCH /api/secret/expiry` không gia hạn nhầm rác và `sweepExpired()` dọn bỏ sau 24 giờ. | Bảng `secret_chunks` trong [`src/server.js`](../src/server.js) |
| **Soft Delete & Thùng rác (Trash)** | Thay vì xoá vĩnh viễn ngay khi người dùng bấm Xoá, mục bị đưa vào mảng `trash[]` giữ nguyên dữ liệu trong 30 ngày (`DEFAULT_TRASH_RETENTION_MS`) để khôi phục nếu nhầm; đồng thời tự thu hồi chia sẻ gắn với nhánh đó. | `validateDriveTrash()`, `purgeExpiredTrashEntries()` |
| **`AbortSignal.timeout`** | Bộ hẹn giờ chuẩn của Web/Node.js tự động ngắt một kết nối mạng nếu server lưu trữ S3 treo quá lâu (mặc định 30 giây), tránh làm đơ tiến trình server. | `S3_TIMEOUT_MS` trong [`src/s3.js`](../src/s3.js) |

---

## 5. Thuật toán xử lý dữ liệu trong ứng dụng

| Thuật ngữ | Giải thích dễ hiểu & Ví dụ | Áp dụng trong dự án |
|---|---|---|
| **Tree (`parentId`), DFS & Cycle Detection** | Cây thư mục được biểu diễn phẳng thành danh sách các nút (`node`), mỗi nút trỏ tới thư mục mẹ qua `parentId`. **DFS (Duyệt theo chiều sâu)** giúp gom toàn bộ tệp/thư mục con khi xoá nhánh hoặc tải `.zip`. **Cycle Detection** phát hiện và chặn lỗi vòng lặp cha-con kiểu "A là mẹ B, B lại là mẹ A". | `validateDriveNodes()`, `collectSubtreeIds()` trong [`src/crypto.js`](../src/crypto.js) |
| **Snapshot & Versioning** | Mỗi khi sửa hoặc ghi đè tệp, thông tin tham chiếu tới các khối dữ liệu của bản cũ (`blobId`, `fileKey`, `noncePrefix`) được chụp thành một bản ghi (**snapshot**) đưa vào mảng `versions[]` (tối đa 10 bản/tệp) để quay lại bất cứ lúc nào. | `pushFileVersionSnapshot()`, `restoreFileVersion()`, `deleteFileVersion()` |
| **LCS Dynamic Programming (Longest Common Subsequence)** | Thuật toán quy hoạch động tìm chuỗi dòng giống nhau dài nhất giữa văn bản cũ và mới, từ đó chỉ ra chính xác dòng nào bị xoá, thêm hoặc sửa đổi. | `computeLcsOpsDP()` trong [`src/diff.js`](../src/diff.js) |
| **Thuật toán Myers Diff (`O((N+M)D)`)** | Thuật toán tìm tập chỉnh sửa ngắn nhất rất tối ưu về bộ nhớ khi hai văn bản có hàng nghìn dòng (vượt ngưỡng `MAX_DP_CELLS = 2.500.000` ô của LCS DP), với `N, M` là số dòng và `D` là số khác biệt thực tế. | `computeMyersOps()` trong [`src/diff.js`](../src/diff.js) |
| **Inline Token Diff & Hệ số Dice–LCS** | So sánh chi tiết từng **từ/dấu câu** bên trong cặp dòng bị sửa (thay vì chỉ tô cả dòng), kèm công thức tính phần trăm tương đồng `2 * số_dòng_giống / (tổng_cũ + tổng_mới)`. | `diffLineTokens()`, `diffLines()` trong [`src/diff.js`](../src/diff.js) |
| **Unicode NFD / NFC** | Hai chuẩn biểu diễn chữ tiếng Việt có dấu: **NFC** gộp sẵn (ví dụ `"ế"` là 1 ký tự), **NFD** tách riêng chữ cái và dấu thanh (`"e"` + `^` + `´`). Đưa về NFD giúp loại bỏ dấu chính xác mà không làm mất bảng ánh xạ tô sáng trên tên gốc. | `normalizeVietnamese()` trong [`src/search.js`](../src/search.js) |
| **Khoảng cách Damerau–Levenshtein** | Thước đo độ khác nhau giữa hai từ qua số bước ít nhất để biến từ này thành từ kia (gồm thêm, xoá, thay thế, hoặc **đổi chỗ hai ký tự kề nhau**). Nhờ đó gõ nhầm `"kehocah"` vẫn tìm ra `"ke-hoach.txt"`. | `damerauLevenshtein()` trong [`src/search.js`](../src/search.js) |
| **Subsequence Fuzzy** | Tìm kiếm khớp thứ tự chữ cái không cần liền kề (giống gõ `Ctrl+P` trong trình soạn code, ví dụ `"kh26"` khớp `"ke-hoach-2026.txt"`). | `matchSubsequence()` trong [`src/search.js`](../src/search.js) |
| **Frecency & Exponential Time-Decay** | Kết hợp **Frequency** (tần suất mở) và **Recency** (độ mới theo thời gian). Điểm số giảm dần theo hàm mũ theo thời gian trôi qua (chu kỳ bán rã 6 giờ cho lượt mở và 7 ngày cho lần sửa), giúp mục hay mở gần đây luôn đứng đầu danh sách **Mở gần đây**. | `rankRecentlyOpened()` trong [`src/search.js`](../src/search.js) |
| **Piggyback Sync** | Kỹ thuật "đi nhờ": khi người dùng chỉ mở xem tệp (chỉ thay đổi lịch sử `recentAccess[]`), thay vì gọi API ghi ngay lập tức mỗi lần click, hệ thống đợi ghép chung vào lần lưu kho tiếp theo (hoặc tự đồng bộ ngầm sau 10 giây / khi bấm Đóng kho). | `flushRecentAccessToManifest()` trong [`public/app.js`](../public/app.js) |
| **Streaming ZIP (`STORE`, `CRC-32`, `Data Descriptor`, `ZIP64`)** | Đóng gói tệp `.zip` theo từng khúc dữ liệu đẩy thẳng xuống đĩa (`STORE` — giữ nguyên bytes đã nén hoặc gốc không tốn CPU nén lại; `CRC-32 IEEE 802.3` kiểm lỗi dữ liệu; `Data Descriptor` ghi kích thước/CRC ở cuối mỗi tệp thay vì phải biết trước; `ZIP64` tự bật khi tệp/gói vượt 4 GB). | [`src/zip.js`](../src/zip.js) |

---

## 6. Kiểm thử & Kỹ thuật phần mềm

| Thuật ngữ | Giải thích dễ hiểu & Ví dụ | Áp dụng trong dự án |
|---|---|---|
| **Zero-Dependency (Không phụ thuộc ngoài)** | Toàn bộ backend lẫn frontend đều tự viết bằng API chuẩn của Node.js và trình duyệt Web, **không cài bất kỳ gói `node_modules` bên thứ ba nào**, giảm thiểu triệt để nguy cơ lỗi bảo mật chuỗi cung ứng. | [`package.json`](../package.json), `src/*`, `public/*` |
| **UMD (Universal Module Definition)** | Cách bọc một tệp JS bằng kiểm tra `(typeof module === 'object' && module.exports)` để **cùng một tệp code chạy được cả trên Node.js lẫn trực tiếp trên trình duyệt**, không cần công cụ biên dịch (bundler). | `crypto.js`, `keycode.js`, `zip.js`, `diff.js`, `search.js` |
| **Unit Test (Kiểm thử đơn vị)** | Kiểm tra từng hàm, từng thuật toán độc lập (ví dụ: test riêng `diffLines()`, test riêng `crc32()`). | `keycode.test.js`, `crypto.test.js`, `zip.test.js`, `diff.test.js`, `search.test.js` |
| **Integration Test & Mock Server** | Kiểm tra sự phối hợp giữa API HTTP, SQLite và S3. **Mock Server** là một máy chủ giả lập S3 (vẫn kiểm chứng chữ ký `AWS4-HMAC-SHA256`) chạy ngay trong RAM khi test để test chạy nhanh mà không lệ thuộc Docker ngoài. | [`test/server.test.js`](../test/server.test.js) |
| **E2E Test (End-to-End) & Headless Chrome / CDP** | Kiểm thử toàn trình giả lập hành vi bấm nút, chọn file, mở nhiều tab như người dùng thật trên trình duyệt Chrome chạy ẩn (**Headless**) thông qua giao thức điều khiển **CDP (Chrome DevTools Protocol)**. | [`test/e2e.cjs`](../test/e2e.cjs) (128 kiểm tra) |
| **Audit Hardening (Kiểm toán & Gia cố bảo mật)** | Quá trình rà soát ngược lại toàn bộ dự án để bịt các kẽ hở tinh vi (như rò rỉ cổng LAN, timeout mạng S3, khối mồ côi `committed=0`, URL lỗi `URIError`, xác nhận 2 bước chống bấm nhầm). | Hoàn thiện đồng bộ ở Tuần 5 (`178e132`) |
