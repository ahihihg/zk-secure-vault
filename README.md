# ZK-Vault

Gửi văn bản và **tệp tin lớn (lên tới 2 GB)** bằng **một key duy nhất** — không tài khoản, không mật khẩu, và server không có khả năng đọc nội dung.

```
soạn text / chọn tệp lớn  ──►  chia khối 4 MB & mã hoá tại trình duyệt  ──►  server lưu bản mã  ──►  trả về key ZKV1-…
dán key                   ──►  tải Manifest nhẹ, giải mã tại trình duyệt ──►  hiện / tải tệp / sửa / xoá
```

## Chạy thử

Mở Docker Desktop, sau đó chạy đúng **một lệnh duy nhất**:

```bash
node src/server.js
# Tự động bật MinIO (docker compose up -d) nếu chưa chạy,
# tạo bucket zk-vault và chạy ZK-Vault tại http://127.0.0.1:8787
# (tuỳ chọn: đặt MAX_FILE_MB=5120 để nâng giới hạn tệp lên 5 GB)
```

Không cần `npm install`. Server chỉ dùng module có sẵn trong Node 24:
`node:http`, `node:sqlite`, `node:crypto`, `node:child_process`.
Hệ thống lưu trữ theo mô hình **Hybrid toàn thời gian**:
- **SQLite** (`data/vault.db`): chỉ lưu metadata (`secrets` cho gói chính và `secret_chunks` quản lý chỉ số/dung lượng các khối).
- **MinIO S3** (bucket `zk-vault`): lưu 100% bản mã (`<id>.zkv` cho gói chính / Manifest và `<id>/<blobId>/<index>.part` cho từng khối 4 MB của tệp lớn).

![Gửi văn bản và nhận key](docs/screenshot-send.png)

![Dán key là tự động mở lại văn bản](docs/screenshot-open.png)

## Điều gì khiến nó "zero-knowledge"

| Client giữ | Server giữ |
|---|---|
| key 32 byte (đưa cho người dùng) | `id` = ảnh một chiều của `authKey` |
| `encKey` — khoá mã hoá, **không bao giờ gửi đi** | bản mã (không giải mã được) |
| `authKey` — chỉ dùng để chứng minh quyền truy cập | thời điểm hết hạn |

Server không có `encKey` và không có key gốc. Dump toàn bộ database cũng chỉ thu được
ciphertext vô nghĩa.

## Cấu trúc

```
src/
├── crypto.js     # lõi: HKDF + AES-256-GCM (gói v1/v2 & STREAM AEAD chia khối v3/v4)
├── keycode.js    # key ZKV1-… : Base64URL, 43 ký tự
├── s3.js         # client MinIO S3 thuần Node.js (AWS Signature v4)
└── server.js     # HTTP API + SQLite (metadata) + MinIO S3 (manifest & các khối .part)
public/
├── index.html    # giao diện hai cột: Gửi / Nhận + thanh tiến trình
├── app.js        # luồng client: cắt tệp bằng file.slice(4 MB), tải/giải mã đa luồng
└── style.css
test/
├── keycode.test.js  # 11 test
├── crypto.test.js   # 24 test
├── server.test.js   # 22 test
└── e2e.cjs          # 23 kiểm tra trên Chrome thật (gồm cả tệp 9 MB chia 3 khối)
docs/               # tài liệu đọc hiểu dự án
```

## Tài liệu

| File | Nội dung |
|---|---|
| [01-kiến trúc](docs/01-kien-truc.md) | Các thành phần, luồng dữ liệu, ai giữ cái gì |
| [02-thuật toán](docs/02-thuat-toan.md) | HKDF, AES-256-GCM, định dạng gói tin — có ví dụ số thật |
| [03-bảo mật](docs/03-bao-mat.md) | Mô hình mối đe doạ: chặn được gì, không chặn được gì |
| [04-API](docs/04-api.md) | Đặc tả endpoint, mã lỗi |
| [05-đọc code](docs/05-doc-code.md) | Đi từng file, từng hàm, kèm số dòng |
| [06-kiểm thử](docs/06-kiem-thu.md) | Test làm gì và cách tự tay kiểm chứng |

## Kiểm thử

```bash
node --test test/keycode.test.js test/crypto.test.js test/server.test.js
node test/e2e.cjs        # cần Chrome hoặc Edge
```

## Giới hạn đã biết

- **Mất key là mất văn bản.** Không có khôi phục, không có hỗ trợ — đây là hệ quả trực tiếp
  của việc không cần tài khoản.
- **Ai có key là đọc, sửa và xoá được.** Key là chìa khoá vật lý, không phải mật khẩu.
- **Giới hạn 200 từ** đang chặn ở client. Muốn chắc chắn thì phải chặn cả ở server.
- Văn bản tự xoá sau **7 ngày**; server vẫn thấy kích thước, thời điểm gửi và IP.
