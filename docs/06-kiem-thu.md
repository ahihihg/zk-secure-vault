# 06 — Kiểm thử

## Chạy toàn bộ

```bash
node --test test/keycode.test.js test/crypto.test.js test/server.test.js
```

```
ℹ tests 57
ℹ pass 57
ℹ fail 0
```

Và kiểm thử end-to-end trên trình duyệt thật (gồm cả gửi & tải xuống tệp lớn `9 MB` chia `3 khối`):

```bash
node test/e2e.cjs       # cần Chrome hoặc Edge
```

## Ba nhóm test

### 1. `test/keycode.test.js` — 11 test

Kiểm tra sinh và giải mã key `ZKV1-…` (43 ký tự Base64URL, phân biệt hoa thường, bắt lỗi thiếu ký tự và bit đệm khác 0).

### 2. `test/crypto.test.js` — 24 test

| Nhóm | Test | Bảo vệ điều gì |
|---|---|---|
| Dẫn xuất khoá | client và server ra cùng `id`, tất định, tách biệt nhánh HKDF | hai bên không lệch công thức, không lộ `encKey` |
| Gói v1 & v2 | roundtrip văn bản, Unicode, PDF đính kèm nhỏ, tương thích ngược | dữ liệu cũ và mới đều giải mã chính xác |
| Chống can thiệp gói đơn | sai key, sửa bản mã / IV / tag, đổi version, cắt bớt | thẻ GCM 128 bit phát hiện mọi thay đổi |
| **Tệp lớn chia khối (v3/v4)** | `splitAndEncryptBytes` + `encryptManifest` + `decryptAndJoinChunks` nhiều khối lẻ | cắt khối, đóng gói Manifest không rò rỉ tên tệp, ghép lại khớp từng byte |
| | tệp rỗng `0 byte` & tệp chia chẵn cho `chunkSize` | xử lý chuẩn biên (0 byte vẫn có 1 khối xác thực 17B; chia chẵn không sinh khối thừa) |
| | **đảo thứ tự khối, cắt cụt khối cuối, sửa 1 bit khối giữa, tráo khối giữa 2 tệp** | chứng minh cơ chế `IV_i` + `AAD_i` (`blobId`, `index`, `isLast`) chặn đứng mọi kiểu giả mạo luồng khối |

### 3. `test/server.test.js` — 22 test

| Test | Bảo vệ điều gì |
|---|---|
| Gói cơ sở (`POST`/`GET`/`PUT`/`DELETE`) | vòng đời đầy đủ, TTL, rate limit, CSP, path traversal, AWS SigV4 MinIO |
| **Trọn vòng tệp chia khối** | đẩy 5 khối lên `/api/secret/chunk`, tra `/api/secret/chunks`, chốt Manifest v3, tải từng khối ghép lại, sửa về văn bản tự dọn sạch `.part` cũ |
| **Thiếu khối hoặc thiếu header `X-ZKV-Blob-Id`** | server từ chối ngay với `400 BAD_BLOB_ID` hoặc `400 INCOMPLETE_CHUNKS` |
| **Tổng các khối vượt `maxTotalBytes`** | server chặn `413 PAYLOAD_TOO_LARGE` ngay ở khối vượt ngưỡng |
| **Dọn rác khối mồ côi (`sweepExpired`)** | người dùng upload dở vài khối rồi đóng tab không chốt Manifest vẫn được tự động xoá sạch khỏi SQLite và MinIO khi hết hạn |

---

## Tự tay kiểm chứng tính năng chia khối (làm trong 3 phút)

1. Khởi động server:
   ```bash
   node src/server.js
   ```
2. Mở `http://127.0.0.1:8787`, chọn đính kèm một tệp lớn (ví dụ video hoặc file nén `50 MB – 500 MB`) → bạn sẽ thấy nhãn hiện rõ số khối (ví dụ `120.00 MB · 30 khối`).
3. Bấm **Mã hoá & lưu**: quan sát thanh tiến trình mã hoá & tải lên từng khối 4 MB.
4. Kiểm tra trong MinIO Console (`http://127.0.0.1:9001`, bucket `zk-vault`):
   - Có 1 file `<id>.zkv` rất nhỏ (chỉ ~250 byte — chính là Manifest đã mã hoá).
   - Có thư mục `<id>/<blobId>/` chứa các khối `0.part`, `1.part`, `2.part`… mỗi khối ~4 MB bản mã, hoàn toàn không lộ tên tệp hay định dạng gốc.
5. Dán key `ZKV1-…` vào cột **Nhận văn bản**: văn bản và thông tin tệp mở ra **ngay lập tức** (vì mới tải Manifest 250 byte). Bấm **Tải tệp xuống** để xem trình duyệt tải và giải mã từng khối rồi lưu lại đúng tệp gốc.
