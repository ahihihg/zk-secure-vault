/*!
 * crypto.js — Lõi mật mã của ZK-Vault Drive.
 *
 * Toàn bộ việc dẫn xuất khoá, mã hoá cây thư mục và cắt khối tệp lớn diễn ra
 * ngay trên trình duyệt của người dùng. Server và MinIO S3 chỉ nhận bản mã.
 *
 * ── 1. TỪ MỘT MASTER KEY DUY NHẤT SINH RA BA GIÁ TRỊ ────────────────────
 *
 *   K (32 byte ngẫu nhiên — hiển thị cho người dùng dạng "ZKV1-…")
 *    │
 *    ├─ HKDF-SHA256(K, "zkv1/enc")  → encKey  (32B) → mã hoá bản đồ kho, KHÔNG rời máy
 *    ├─ HKDF-SHA256(K, "zkv1/auth") → authKey (32B) → gửi trong header Authorization
 *    └─ SHA-256("zkv1/id" ‖ authKey)[0..15] → id    → định danh 32 hex trên server
 *
 * ── 2. BA ĐỊNH DẠNG GÓI NHỊ PHÂN CHUẨN CỦA HỆ THỐNG ────────────────────
 *
 *   A) Bản đồ Kho — Drive Manifest (<id>.zkv, byte đầu VERSION_DRIVE = 0x05):
 *      +---------+-----------+-----------------------------------+----------+
 *      | 0x05    | IV 12 B   | Ciphertext JSON cây thư mục nodes | tag 16 B |
 *      +---------+-----------+-----------------------------------+----------+
 *      Mã hoá bằng `encKey` (AAD = [0x05]). Chứa danh sách thư mục và tệp tin
 *      liên kết qua `parentId`, kèm khoá riêng `(fileKey, blobId, noncePrefix)`
 *      của từng tệp.
 *
 *   B) Khối dữ liệu tệp — Chunk Part (<id>/<blobId>/<i>.part, VERSION_CHUNK_PART = 0x04):
 *      +---------+-----------------------------------+----------+
 *      | 0x04    | Ciphertext của lát cắt (≤ 4 MB)   | tag 16 B |
 *      +---------+-----------------------------------+----------+
 *      Mã hoá bằng `fileKey` riêng của tệp theo chuẩn STREAM AEAD:
 *        IV_i  = noncePrefix (8B) ‖ uint32_be(i) (4B)
 *        AAD_i = 0x04 ‖ ASCII(blobId, 32B) ‖ uint32_be(i) (4B) ‖ isLast(0x00|0x01)
 *      → Đọc/ghi song song O(1), chống trùng IV, chống đảo thứ tự khối, chống
 *        cắt cụt khối cuối và chống ghép tráo khối giữa các tệp.
 *
 *   C) Bản đồ Chia sẻ — Share Manifest (shares/<shareId>.zks, VERSION_SHARE = 0x06):
 *      +---------+-----------+-----------------------------------+----------+
 *      | 0x06    | IV 12 B   | Ciphertext JSON 1 tệp (mode "ro") | tag 16 B |
 *      +---------+-----------+-----------------------------------+----------+
 *      Mã hoá bằng `shareEncKey` dẫn xuất tách miền từ `shareKey` trong URL
 *      fragment `#s=...` (AAD = [0x06]), không liên hệ với kho gốc.
 */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    } else {
        root.ZKCrypto = api;
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const VERSION_CHUNK_PART = 0x04; // gói nhị phân của từng khối tệp ≤ 4 MB (.part)
    const VERSION_DRIVE = 0x05;      // gói nhị phân của Bản đồ Kho (Drive Manifest <id>.zkv)
    const VERSION_SHARE = 0x06;      // gói nhị phân của Bản đồ Chia sẻ tệp (Share Manifest shares/<shareId>.zks)
    const DRIVE_ROOT_ID = 'root';

    const KEY_BYTES = 32;            // AES-256 (256 bit)
    const IV_BYTES = 12;             // 96 bit — kích thước nonce chuẩn của AES-GCM
    const NONCE_PREFIX_BYTES = 8;    // 8B tiền tố ngẫu nhiên + 4B chỉ số khối = 12B IV
    const TAG_BYTES = 16;            // thẻ xác thực GCM 128 bit
    const HEADER_BYTES = 1 + IV_BYTES;
    const MIN_CONTAINER_BYTES = HEADER_BYTES + TAG_BYTES; // 29 byte
    const MIN_CHUNK_PART_BYTES = 1 + TAG_BYTES;           // 17 byte
    const DEFAULT_CHUNK_BYTES = 4 * 1024 * 1024;          // 4 MB bản rõ mỗi khối

    const HKDF_INFO_ENC = 'zkv1/enc';
    const HKDF_INFO_AUTH = 'zkv1/auth';
    const ID_DOMAIN = 'zkv1/id';
    const HKDF_INFO_SHARE_ENC = 'zkv1/share/enc';
    const HKDF_INFO_SHARE_AUTH = 'zkv1/share/auth';
    const SHARE_ID_DOMAIN = 'zkv1/share/id';
    const BLOB_ID_RE = /^[0-9a-f]{32}$/;
    const SHARE_MODES = new Set(['ro', 'rw']);
    const MAX_FILE_VERSIONS = 10;
    const MAX_RECENT_ACCESS = 20;

    class VaultError extends Error {
        constructor(message, code) {
            super(message);
            this.name = 'VaultError';
            this.code = code || 'VAULT_ERROR';
        }
    }

    /* ------------------------------------------------------------------ */
    /* Tiện ích nhị phân & Base64URL                                       */
    /* ------------------------------------------------------------------ */

    function subtle() {
        const c = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
        if (!c || !c.subtle) {
            throw new VaultError(
                'Trình duyệt không cấp Web Crypto API. Cần chạy trên https:// hoặc http://localhost.',
                'NO_WEBCRYPTO'
            );
        }
        return c;
    }

    function toBytes(value, label) {
        if (value instanceof Uint8Array) return value;
        if (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView(value)) {
            return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
        }
        if (typeof ArrayBuffer !== 'undefined' && value instanceof ArrayBuffer) {
            return new Uint8Array(value);
        }
        throw new TypeError((label || 'Giá trị') + ' phải là Uint8Array/ArrayBuffer.');
    }

    function concatBytes(parts) {
        let total = 0;
        for (const p of parts) total += p.length;
        const out = new Uint8Array(total);
        let off = 0;
        for (const p of parts) {
            out.set(p, off);
            off += p.length;
        }
        return out;
    }

    const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const LOOKUP = new Map(Array.from(ALPHABET, (ch, i) => [ch, i]));

    function bytesToBase64Url(bytes) {
        const src = toBytes(bytes, 'dữ liệu');
        let out = '';
        let i = 0;

        for (; i + 3 <= src.length; i += 3) {
            const b0 = src[i], b1 = src[i + 1], b2 = src[i + 2];
            out += ALPHABET[b0 >> 2];
            out += ALPHABET[((b0 & 3) << 4) | (b1 >> 4)];
            out += ALPHABET[((b1 & 15) << 2) | (b2 >> 6)];
            out += ALPHABET[b2 & 63];
        }

        const remain = src.length - i;
        if (remain === 1) {
            const b0 = src[i];
            out += ALPHABET[b0 >> 2];
            out += ALPHABET[(b0 & 3) << 4];
        } else if (remain === 2) {
            const b0 = src[i], b1 = src[i + 1];
            out += ALPHABET[b0 >> 2];
            out += ALPHABET[((b0 & 3) << 4) | (b1 >> 4)];
            out += ALPHABET[(b1 & 15) << 2];
        }
        return out;
    }

    function base64UrlToBytes(text) {
        const s = String(text).trim();
        if (s.length % 4 === 1) {
            throw new VaultError('Chuỗi Base64URL có độ dài không hợp lệ.', 'BAD_BASE64');
        }

        const out = new Uint8Array(Math.floor((s.length * 3) / 4));
        let acc = 0;
        let bits = 0;
        let o = 0;

        for (let i = 0; i < s.length; i++) {
            const v = LOOKUP.get(s[i]);
            if (v === undefined) {
                throw new VaultError('Ký tự Base64URL không hợp lệ: "' + s[i] + '".', 'BAD_BASE64');
            }
            acc = (acc << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out[o++] = (acc >> bits) & 0xff;
                acc &= (1 << bits) - 1;
            }
        }
        if (bits > 0 && acc !== 0) {
            throw new VaultError('Base64URL không canonical.', 'BAD_BASE64');
        }
        return out.slice(0, o);
    }

    function toHex(bytes) {
        let out = '';
        for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
        return out;
    }

    /** Sinh Master Key 32 byte ngẫu nhiên từ CSPRNG của hệ điều hành. */
    function randomKey() {
        return subtle().getRandomValues(new Uint8Array(KEY_BYTES));
    }

    /* ------------------------------------------------------------------ */
    /* Dẫn xuất khoá (HKDF-SHA256)                                         */
    /* ------------------------------------------------------------------ */

    /**
     * K (32 byte) -> { encKey, authKey, authKeyB64, id }
     */
    async function deriveKeys(rootKey) {
        const c = subtle();
        const keyBytes = toBytes(rootKey, 'Key');

        if (keyBytes.length !== KEY_BYTES) {
            throw new VaultError('Key phải dài đúng ' + KEY_BYTES + ' byte, nhận ' + keyBytes.length + '.', 'BAD_KEY');
        }

        const hkdfKey = await c.subtle.importKey('raw', keyBytes, 'HKDF', false, ['deriveBits']);

        const derive = (info) => c.subtle.deriveBits(
            {
                name: 'HKDF',
                hash: 'SHA-256',
                salt: new Uint8Array(0),
                info: new TextEncoder().encode(info)
            },
            hkdfKey,
            KEY_BYTES * 8
        );

        const [encBits, authBits] = await Promise.all([
            derive(HKDF_INFO_ENC),
            derive(HKDF_INFO_AUTH)
        ]);

        const authKey = new Uint8Array(authBits);
        const encKey = await c.subtle.importKey(
            'raw',
            new Uint8Array(encBits),
            { name: 'AES-GCM' },
            false,
            ['encrypt', 'decrypt']
        );

        const digest = await c.subtle.digest(
            'SHA-256',
            concatBytes([new TextEncoder().encode(ID_DOMAIN), authKey])
        );
        const id = toHex(new Uint8Array(digest).slice(0, 16));

        return { encKey, authKey, authKeyB64: bytesToBase64Url(authKey), id };
    }

    /* ------------------------------------------------------------------ */
    /* Mã hoá / giải mã tệp chia khối (STREAM AEAD: VERSION_CHUNK_PART)    */
    /* ------------------------------------------------------------------ */

    /**
     * Khởi tạo hoặc khôi phục bộ thông số mật mã độc lập của một tệp tin:
     *   - fileKey     : khoá AES-256-GCM riêng của tệp (32 byte)
     *   - blobId      : định danh phẳng 32 ký tự hex trên MinIO
     *   - noncePrefix : 8 byte tiền tố ngẫu nhiên cho bộ đếm Nonce
     *   - chunkSize   : kích thước tối đa mỗi khối bản rõ (mặc định 4 MB)
     */
    async function createFileCipher(options = {}) {
        const c = subtle();

        let fileKeyBytes;
        if (options.fileKey == null) {
            fileKeyBytes = c.getRandomValues(new Uint8Array(KEY_BYTES));
        } else if (typeof options.fileKey === 'string') {
            fileKeyBytes = base64UrlToBytes(options.fileKey);
        } else {
            fileKeyBytes = toBytes(options.fileKey, 'fileKey');
        }
        if (fileKeyBytes.length !== KEY_BYTES) {
            throw new VaultError('fileKey phải dài đúng ' + KEY_BYTES + ' byte.', 'BAD_KEY');
        }

        let blobId;
        if (options.blobId == null) {
            blobId = toHex(c.getRandomValues(new Uint8Array(16)));
        } else {
            blobId = String(options.blobId);
        }
        if (!BLOB_ID_RE.test(blobId)) {
            throw new VaultError('blobId phải là chuỗi 32 ký tự hex chữ thường.', 'BAD_BLOB_ID');
        }

        let noncePrefixBytes;
        if (options.noncePrefix == null) {
            noncePrefixBytes = c.getRandomValues(new Uint8Array(NONCE_PREFIX_BYTES));
        } else if (typeof options.noncePrefix === 'string') {
            noncePrefixBytes = base64UrlToBytes(options.noncePrefix);
        } else {
            noncePrefixBytes = toBytes(options.noncePrefix, 'noncePrefix');
        }
        if (noncePrefixBytes.length !== NONCE_PREFIX_BYTES) {
            throw new VaultError('noncePrefix phải dài đúng ' + NONCE_PREFIX_BYTES + ' byte.', 'BAD_NONCE');
        }

        const chunkSize = options.chunkSize == null ? DEFAULT_CHUNK_BYTES : Number(options.chunkSize);
        if (!Number.isInteger(chunkSize) || chunkSize <= 0) {
            throw new VaultError('chunkSize phải là số nguyên dương.', 'BAD_CHUNK_SIZE');
        }

        const cryptoKey = await c.subtle.importKey(
            'raw',
            fileKeyBytes,
            { name: 'AES-GCM' },
            false,
            ['encrypt', 'decrypt']
        );

        return {
            cryptoKey,
            fileKeyBytes,
            fileKey: bytesToBase64Url(fileKeyBytes),
            blobId,
            noncePrefixBytes,
            noncePrefix: bytesToBase64Url(noncePrefixBytes),
            chunkSize
        };
    }

    async function ensureCipher(cipherOrMeta) {
        if (cipherOrMeta && cipherOrMeta.cryptoKey && cipherOrMeta.noncePrefixBytes && cipherOrMeta.blobId) {
            return cipherOrMeta;
        }
        if (!cipherOrMeta || typeof cipherOrMeta !== 'object') {
            throw new TypeError('Thiếu thông số cipher của tệp.');
        }
        return createFileCipher(cipherOrMeta);
    }

    function buildChunkIvAndAad(cipher, index, isLast) {
        if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
            throw new VaultError('Chỉ số khối không hợp lệ: ' + index + '.', 'BAD_CHUNK_INDEX');
        }

        const iv = new Uint8Array(IV_BYTES);
        iv.set(cipher.noncePrefixBytes, 0);
        new DataView(iv.buffer).setUint32(NONCE_PREFIX_BYTES, index, false);

        const blobBytes = new TextEncoder().encode(cipher.blobId);
        const aad = new Uint8Array(1 + blobBytes.length + 4 + 1);
        aad[0] = VERSION_CHUNK_PART;
        aad.set(blobBytes, 1);
        new DataView(aad.buffer).setUint32(1 + blobBytes.length, index, false);
        aad[aad.length - 1] = isLast ? 0x01 : 0x00;

        return { iv, aad };
    }

    async function encryptChunk(plainChunk, cipherOrMeta, index, isLast) {
        const c = subtle();
        const plain = toBytes(plainChunk, 'Khối dữ liệu');
        const cipher = await ensureCipher(cipherOrMeta);
        const { iv, aad } = buildChunkIvAndAad(cipher, index, Boolean(isLast));

        const sealed = new Uint8Array(await c.subtle.encrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: aad,
                tagLength: TAG_BYTES * 8
            },
            cipher.cryptoKey,
            plain
        ));

        const out = new Uint8Array(1 + sealed.length);
        out[0] = VERSION_CHUNK_PART;
        out.set(sealed, 1);
        return out;
    }

    async function decryptChunk(partContainer, cipherOrMeta, index, isLast) {
        const c = subtle();
        const raw = toBytes(partContainer, 'Gói khối dữ liệu');

        if (raw.length < MIN_CHUNK_PART_BYTES) {
            throw new VaultError('Khối dữ liệu quá ngắn.', 'BAD_CHUNK');
        }
        if (raw[0] !== VERSION_CHUNK_PART) {
            throw new VaultError(
                'Phiên bản khối dữ liệu không hỗ trợ: 0x' + raw[0].toString(16).padStart(2, '0') + '.',
                'BAD_VERSION'
            );
        }

        const cipher = await ensureCipher(cipherOrMeta);
        const { iv, aad } = buildChunkIvAndAad(cipher, index, Boolean(isLast));

        try {
            const plainBuf = await c.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv,
                    additionalData: aad,
                    tagLength: TAG_BYTES * 8
                },
                cipher.cryptoKey,
                raw.slice(1)
            );
            return new Uint8Array(plainBuf);
        } catch {
            throw new VaultError(
                'Sai khoá tệp hoặc khối dữ liệu #' + index + ' đã bị thay đổi / tráo thứ tự.',
                'AUTH_FAILED'
            );
        }
    }

    function countChunksForSize(totalBytes, chunkSize = DEFAULT_CHUNK_BYTES) {
        if (!Number.isInteger(totalBytes) || totalBytes < 0) {
            throw new VaultError('Kích thước tệp không hợp lệ.', 'BAD_SIZE');
        }
        if (!Number.isInteger(chunkSize) || chunkSize <= 0) {
            throw new VaultError('chunkSize phải là số nguyên dương.', 'BAD_CHUNK_SIZE');
        }
        return totalBytes === 0 ? 1 : Math.ceil(totalBytes / chunkSize);
    }

    async function splitAndEncryptBytes(data, options = {}) {
        const bytes = toBytes(data, 'Nội dung tệp');
        const cipher = await createFileCipher(options);
        const totalChunks = countChunksForSize(bytes.length, cipher.chunkSize);
        const parts = [];

        for (let i = 0; i < totalChunks; i++) {
            const start = i * cipher.chunkSize;
            const end = Math.min(start + cipher.chunkSize, bytes.length);
            const slice = bytes.subarray(start, end);
            const isLast = i === totalChunks - 1;
            parts.push(await encryptChunk(slice, cipher, i, isLast));
        }

        return { cipher, totalChunks, size: bytes.length, parts };
    }

    async function decryptAndJoinChunks(partContainers, fileMeta) {
        if (!Array.isArray(partContainers)) {
            throw new TypeError('partContainers phải là mảng các khối .part.');
        }
        if (!fileMeta || typeof fileMeta !== 'object') {
            throw new TypeError('Thiếu thông tin fileMeta.');
        }

        const expectedChunks = countChunksForSize(Number(fileMeta.size), Number(fileMeta.chunkSize));
        if (partContainers.length !== expectedChunks || partContainers.length !== Number(fileMeta.totalChunks)) {
            throw new VaultError(
                'Thiếu hoặc thừa khối dữ liệu (nhận ' + partContainers.length + ', cần ' + expectedChunks + ').',
                'TRUNCATED_STREAM'
            );
        }

        const cipher = await createFileCipher(fileMeta);
        const decodedParts = [];

        for (let i = 0; i < expectedChunks; i++) {
            const isLast = i === expectedChunks - 1;
            decodedParts.push(await decryptChunk(partContainers[i], cipher, i, isLast));
        }

        const joined = concatBytes(decodedParts);
        if (joined.length !== Number(fileMeta.size)) {
            throw new VaultError(
                'Kích thước tệp sau giải mã (' + joined.length + ') không khớp với Manifest (' + fileMeta.size + ').',
                'SIZE_MISMATCH'
            );
        }
        return joined;
    }

    /* ------------------------------------------------------------------ */
    /* Bản đồ Kho & Cây thư mục lồng nhau (Drive Manifest: VERSION_DRIVE)  */
    /* ------------------------------------------------------------------ */

    function randomNodeId(prefix = 'n') {
        const cleanPrefix = String(prefix || 'n').replace(/[^a-zA-Z0-9]/g, '') || 'n';
        return cleanPrefix + '_' + toHex(subtle().getRandomValues(new Uint8Array(8)));
    }

    function sanitizeNodeName(rawName) {
        if (typeof rawName !== 'string') {
            throw new VaultError('Tên mục trong kho phải là chuỗi ký tự.', 'BAD_NODE_NAME');
        }
        const trimmed = rawName.trim();
        if (!trimmed || trimmed.length > 255) {
            throw new VaultError('Tên tệp hoặc thư mục phải dài từ 1 đến 255 ký tự.', 'BAD_NODE_NAME');
        }
        if (trimmed === '.' || trimmed === '..' || /[\\/\0]/.test(trimmed)) {
            throw new VaultError('Tên tệp hoặc thư mục chứa ký tự đường dẫn không hợp lệ.', 'BAD_NODE_NAME');
        }
        return trimmed;
    }

    function collectSubtreeIds(nodes, targetId) {
        const childrenMap = new Map();
        for (const n of nodes) {
            const p = n.parentId || DRIVE_ROOT_ID;
            if (!childrenMap.has(p)) childrenMap.set(p, []);
            childrenMap.get(p).push(n.id);
        }

        const result = new Set();
        const stack = [targetId];
        while (stack.length > 0) {
            const cur = stack.pop();
            if (result.has(cur)) continue;
            result.add(cur);
            const kids = childrenMap.get(cur);
            if (kids) {
                for (const k of kids) stack.push(k);
            }
        }
        return result;
    }

    async function validateDriveNodes(rawNodes) {
        if (!Array.isArray(rawNodes)) {
            throw new VaultError('Danh sách nodes của kho phải là một mảng.', 'BAD_MANIFEST');
        }

        const byId = new Map();
        const cleanNodes = [];
        const blobIdSet = new Set();
        const nowTs = Date.now();

        for (const item of rawNodes) {
            if (!item || typeof item !== 'object') {
                throw new VaultError('Phần tử node trong kho không hợp lệ.', 'BAD_MANIFEST');
            }
            const id = String(item.id || '').trim();
            if (!id || id === DRIVE_ROOT_ID || id.length > 64) {
                throw new VaultError('ID của node không hợp lệ.', 'BAD_NODE_ID');
            }
            if (byId.has(id)) {
                throw new VaultError('Trùng lặp ID node trong kho: ' + id + '.', 'DUPLICATE_NODE_ID');
            }

            const type = item.type;
            if (type !== 'folder' && type !== 'file') {
                throw new VaultError('Loại node không hợp lệ: ' + String(type) + '.', 'BAD_NODE_TYPE');
            }

            const name = sanitizeNodeName(item.name);
            const parentId = item.parentId ? String(item.parentId).trim() : DRIVE_ROOT_ID;
            const createdAt = Number.isFinite(Number(item.createdAt)) ? Number(item.createdAt) : nowTs;
            const updatedAt = Number.isFinite(Number(item.updatedAt)) ? Number(item.updatedAt) : createdAt;

            if (type === 'folder') {
                const folderNode = { id, type: 'folder', parentId, name, createdAt, updatedAt };
                byId.set(id, folderNode);
                cleanNodes.push(folderNode);
            } else {
                const size = Number(item.size);
                const chunkSize = item.chunkSize == null ? DEFAULT_CHUNK_BYTES : Number(item.chunkSize);
                const expectedChunks = countChunksForSize(size, chunkSize);
                const totalChunks = Number(item.totalChunks);

                if (totalChunks !== expectedChunks) {
                    throw new VaultError(
                        'totalChunks của tệp "' + name + '" không khớp với kích thước.',
                        'BAD_MANIFEST'
                    );
                }

                await createFileCipher({
                    fileKey: item.fileKey,
                    blobId: item.blobId,
                    noncePrefix: item.noncePrefix,
                    chunkSize
                });

                const mime = String(item.mime || 'application/octet-stream');
                const blobId = String(item.blobId);
                blobIdSet.add(blobId);

                let version = 1;
                if (item.version != null) {
                    const parsedVer = Number(item.version);
                    if (!Number.isInteger(parsedVer) || parsedVer < 1) {
                        throw new VaultError('Số phiên bản của tệp không hợp lệ.', 'BAD_VERSION_META');
                    }
                    version = parsedVer;
                }

                const cleanVersions = [];
                if (item.versions != null) {
                    if (!Array.isArray(item.versions)) {
                        throw new VaultError('Danh sách versions của tệp phải là một mảng.', 'BAD_MANIFEST');
                    }
                    if (item.versions.length > MAX_FILE_VERSIONS) {
                        throw new VaultError(
                            'Số phiên bản lịch sử vượt quá giới hạn ' + MAX_FILE_VERSIONS + '.',
                            'TOO_MANY_VERSIONS'
                        );
                    }
                    for (const v of item.versions) {
                        if (!v || typeof v !== 'object') {
                            throw new VaultError('Phần tử phiên bản trong tệp không hợp lệ.', 'BAD_MANIFEST');
                        }
                        const vVer = Number(v.version);
                        if (!Number.isInteger(vVer) || vVer < 1) {
                            throw new VaultError('Số phiên bản lịch sử không hợp lệ.', 'BAD_VERSION_META');
                        }
                        const vSize = Number(v.size);
                        const vChunkSize = v.chunkSize == null ? DEFAULT_CHUNK_BYTES : Number(v.chunkSize);
                        const vExpectedChunks = countChunksForSize(vSize, vChunkSize);
                        const vTotalChunks = Number(v.totalChunks);
                        if (vTotalChunks !== vExpectedChunks) {
                            throw new VaultError(
                                'totalChunks của phiên bản v' + vVer + ' không khớp với kích thước.',
                                'BAD_MANIFEST'
                            );
                        }
                        await createFileCipher({
                            fileKey: v.fileKey,
                            blobId: v.blobId,
                            noncePrefix: v.noncePrefix,
                            chunkSize: vChunkSize
                        });
                        const vName = v.name != null ? sanitizeNodeName(v.name) : name;
                        const vMime = String(v.mime || mime);
                        const vBlobId = String(v.blobId);
                        const vSavedAt = Number.isFinite(Number(v.savedAt)) ? Number(v.savedAt) : createdAt;
                        blobIdSet.add(vBlobId);
                        cleanVersions.push({
                            version: vVer,
                            name: vName,
                            mime: vMime,
                            size: vSize,
                            blobId: vBlobId,
                            fileKey: String(v.fileKey),
                            noncePrefix: String(v.noncePrefix),
                            chunkSize: vChunkSize,
                            totalChunks: vTotalChunks,
                            savedAt: vSavedAt
                        });
                    }
                }

                const fileNode = {
                    id,
                    type: 'file',
                    parentId,
                    name,
                    mime,
                    size,
                    blobId,
                    fileKey: String(item.fileKey),
                    noncePrefix: String(item.noncePrefix),
                    chunkSize,
                    totalChunks,
                    createdAt,
                    updatedAt
                };
                if (version > 1 || cleanVersions.length > 0) {
                    fileNode.version = version;
                }
                if (cleanVersions.length > 0) {
                    fileNode.versions = cleanVersions;
                }
                byId.set(id, fileNode);
                cleanNodes.push(fileNode);
            }
        }

        for (const node of cleanNodes) {
            let cursor = node.parentId;
            const visited = new Set([node.id]);

            while (cursor !== DRIVE_ROOT_ID) {
                if (visited.has(cursor)) {
                    throw new VaultError('Cây thư mục chứa vòng lặp cha-con không hợp lệ.', 'CYCLE_DETECTED');
                }
                const parentNode = byId.get(cursor);
                if (!parentNode || parentNode.type !== 'folder') {
                    throw new VaultError(
                        'Mục "' + node.name + '" trỏ tới thư mục cha không tồn tại.',
                        'BAD_PARENT'
                    );
                }
                visited.add(cursor);
                cursor = parentNode.parentId;
            }
        }

        return { nodes: cleanNodes, blobIds: Array.from(blobIdSet) };
    }

    function validateFolderShareBindings(rawBindings, cleanNodes) {
        if (rawBindings == null) return [];
        if (!Array.isArray(rawBindings)) {
            throw new VaultError('Danh sách folderShares trong Drive Manifest phải là một mảng.', 'BAD_MANIFEST');
        }

        const validFolderIds = new Set();
        for (const n of cleanNodes) {
            if (n && n.type === 'folder') validFolderIds.add(n.id);
        }

        const seenShareIds = new Set();
        const cleanBindings = [];
        const nowTs = Date.now();

        for (const entry of rawBindings) {
            if (!entry || typeof entry !== 'object') {
                throw new VaultError('Phần tử folderShares không hợp lệ.', 'BAD_MANIFEST');
            }
            const shareId = String(entry.shareId || '').trim();
            if (!/^[0-9a-f]{32}$/.test(shareId)) {
                throw new VaultError('shareId trong folderShares không hợp lệ.', 'BAD_MANIFEST');
            }
            const keyBytes = normalizeShareKeyBytes(entry.shareKey);
            const shareKey = bytesToBase64Url(keyBytes);
            const folderId = String(entry.folderId || '').trim();
            if (!folderId || !validFolderIds.has(folderId)) {
                continue;
            }
            if (seenShareIds.has(shareId)) continue;
            seenShareIds.add(shareId);

            const createdAt = Number.isFinite(Number(entry.createdAt)) ? Number(entry.createdAt) : nowTs;
            cleanBindings.push({ shareId, folderId, shareKey, createdAt });
        }

        return cleanBindings;
    }

    function validateRecentAccess(rawRecent, cleanNodes) {
        if (rawRecent == null) return [];
        if (!Array.isArray(rawRecent)) {
            throw new VaultError('Danh sách recentAccess trong Drive Manifest phải là một mảng.', 'BAD_MANIFEST');
        }

        const validFileIds = new Set();
        for (const n of cleanNodes) {
            if (n && n.type === 'file') validFileIds.add(n.id);
        }

        const byNodeId = new Map();
        for (const entry of rawRecent) {
            if (!entry || typeof entry !== 'object') {
                throw new VaultError('Phần tử recentAccess không hợp lệ.', 'BAD_MANIFEST');
            }
            const nodeId = String(entry.nodeId || '').trim();
            if (!nodeId || !validFileIds.has(nodeId)) continue;

            const lastOpenedAt = Number(entry.lastOpenedAt);
            const openCount = Number(entry.openCount);
            if (!Number.isFinite(lastOpenedAt) || lastOpenedAt <= 0 || !Number.isInteger(openCount) || openCount < 1) {
                throw new VaultError('Thông số recentAccess trong Drive Manifest không hợp lệ.', 'BAD_MANIFEST');
            }

            const prev = byNodeId.get(nodeId);
            if (prev) {
                prev.lastOpenedAt = Math.max(prev.lastOpenedAt, lastOpenedAt);
                prev.openCount = Math.max(prev.openCount, openCount);
            } else {
                byNodeId.set(nodeId, { nodeId, lastOpenedAt, openCount });
            }
        }

        return Array.from(byNodeId.values())
            .sort((a, b) => b.lastOpenedAt - a.lastOpenedAt)
            .slice(0, MAX_RECENT_ACCESS);
    }

    /**
     * Mã hoá gói Drive Manifest (`0x05`) lưu tại `<id>.zkv`.
     */
    async function encryptDriveManifest(drivePayload, rootKey) {
        if (!drivePayload || typeof drivePayload !== 'object') {
            throw new TypeError('encryptDriveManifest() cần một object { nodes }.');
        }

        const updatedAt = Number.isFinite(Number(drivePayload.updatedAt))
            ? Number(drivePayload.updatedAt)
            : Date.now();
        const { nodes, blobIds } = await validateDriveNodes(drivePayload.nodes || []);
        const folderShares = validateFolderShareBindings(drivePayload.folderShares, nodes);
        const recentAccess = validateRecentAccess(drivePayload.recentAccess, nodes);

        const payloadObj = {
            schema: 1,
            updatedAt,
            nodes
        };
        if (folderShares.length > 0) {
            payloadObj.folderShares = folderShares;
        }
        if (recentAccess.length > 0) {
            payloadObj.recentAccess = recentAccess;
        }

        const c = subtle();
        const derived = await deriveKeys(rootKey);
        const iv = c.getRandomValues(new Uint8Array(IV_BYTES));
        const plaintext = new TextEncoder().encode(JSON.stringify(payloadObj));

        const sealed = new Uint8Array(await c.subtle.encrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: Uint8Array.of(VERSION_DRIVE),
                tagLength: TAG_BYTES * 8
            },
            derived.encKey,
            plaintext
        ));

        const container = new Uint8Array(HEADER_BYTES + sealed.length);
        container[0] = VERSION_DRIVE;
        container.set(iv, 1);
        container.set(sealed, HEADER_BYTES);

        return {
            container,
            authKeyB64: derived.authKeyB64,
            id: derived.id,
            blobIds,
            folderShares,
            recentAccess
        };
    }

    /**
     * Giải mã gói Drive Manifest (`0x05`) thành cây thư mục & danh sách tệp tại máy khách.
     */
    async function decryptDriveManifest(container, rootKey) {
        const raw = toBytes(container, 'Dữ liệu');
        if (raw.length < MIN_CONTAINER_BYTES) {
            throw new VaultError('Dữ liệu quá ngắn để là một gói Drive Manifest.', 'BAD_CONTAINER');
        }
        if (raw[0] !== VERSION_DRIVE) {
            throw new VaultError(
                'Phiên bản định dạng không hỗ trợ: 0x' + raw[0].toString(16).padStart(2, '0') + '.',
                'BAD_VERSION'
            );
        }

        const c = subtle();
        const derived = await deriveKeys(rootKey);
        const iv = raw.slice(1, HEADER_BYTES);
        const sealed = raw.slice(HEADER_BYTES);

        let plainBuf;
        try {
            plainBuf = await c.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv,
                    additionalData: Uint8Array.of(VERSION_DRIVE),
                    tagLength: TAG_BYTES * 8
                },
                derived.encKey,
                sealed
            );
        } catch {
            throw new VaultError('Sai key hoặc dữ liệu kho đã bị thay đổi (thẻ xác thực không khớp).', 'AUTH_FAILED');
        }

        let parsed;
        try {
            parsed = JSON.parse(new TextDecoder().decode(plainBuf));
        } catch {
            throw new VaultError('Drive Manifest JSON sau giải mã không hợp lệ.', 'BAD_CONTAINER');
        }

        if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.nodes)) {
            throw new VaultError('Cấu trúc Drive Manifest không hợp lệ.', 'BAD_CONTAINER');
        }

        const { nodes, blobIds } = await validateDriveNodes(parsed.nodes);
        const folderShares = validateFolderShareBindings(parsed.folderShares, nodes);
        const recentAccess = validateRecentAccess(parsed.recentAccess, nodes);

        return {
            updatedAt: Number(parsed.updatedAt || 0),
            nodes,
            blobIds,
            folderShares,
            recentAccess
        };
    }

    /* ------------------------------------------------------------------ */
    /* Chia sẻ tệp riêng lẻ Zero-Knowledge (Share Manifest: VERSION_SHARE) */
    /* ------------------------------------------------------------------ */

    function normalizeShareKeyBytes(shareKey) {
        const keyBytes = typeof shareKey === 'string'
            ? base64UrlToBytes(shareKey)
            : toBytes(shareKey, 'shareKey');
        if (keyBytes.length !== KEY_BYTES) {
            throw new VaultError('shareKey phải dài đúng ' + KEY_BYTES + ' byte.', 'BAD_KEY');
        }
        return keyBytes;
    }

    /**
     * Dẫn xuất khoá riêng biệt cho liên kết chia sẻ (tách miền hoàn toàn với kho gốc):
     *   shareKey (32B, chỉ nằm trong URL #s=...) -> { encKey, authKey, authKeyB64, shareId, shareKeyB64 }
     */
    async function deriveShareKeys(shareKey) {
        const c = subtle();
        const keyBytes = normalizeShareKeyBytes(shareKey);

        const hkdfKey = await c.subtle.importKey('raw', keyBytes, 'HKDF', false, ['deriveBits']);
        const derive = (info) => c.subtle.deriveBits(
            {
                name: 'HKDF',
                hash: 'SHA-256',
                salt: new Uint8Array(0),
                info: new TextEncoder().encode(info)
            },
            hkdfKey,
            KEY_BYTES * 8
        );

        const [encBits, authBits] = await Promise.all([
            derive(HKDF_INFO_SHARE_ENC),
            derive(HKDF_INFO_SHARE_AUTH)
        ]);

        const authKey = new Uint8Array(authBits);
        const encKey = await c.subtle.importKey(
            'raw',
            new Uint8Array(encBits),
            { name: 'AES-GCM' },
            false,
            ['encrypt', 'decrypt']
        );

        const digest = await c.subtle.digest(
            'SHA-256',
            concatBytes([new TextEncoder().encode(SHARE_ID_DOMAIN), authKey])
        );
        const shareId = toHex(new Uint8Array(digest).slice(0, 16));

        return {
            encKey,
            authKey,
            authKeyB64: bytesToBase64Url(authKey),
            shareId,
            shareKeyB64: bytesToBase64Url(keyBytes)
        };
    }

    function buildFolderShareSubtree(allNodes, folderId) {
        if (!Array.isArray(allNodes)) {
            throw new VaultError('Danh sách nodes của kho phải là một mảng.', 'BAD_SHARE');
        }
        const rootNode = allNodes.find((n) => n && n.id === folderId && n.type === 'folder');
        if (!rootNode) {
            throw new VaultError('Không tìm thấy thư mục cần chia sẻ.', 'BAD_SHARE');
        }

        const subtreeIds = collectSubtreeIds(allNodes, folderId);
        const remappedNodes = [];
        const blobIdSet = new Set();

        for (const n of allNodes) {
            if (!n || n.id === folderId || !subtreeIds.has(n.id)) continue;
            const cloned = {
                ...n,
                parentId: (n.parentId || DRIVE_ROOT_ID) === folderId ? DRIVE_ROOT_ID : n.parentId
            };
            delete cloned.versions;
            delete cloned.version;
            if (cloned.type === 'file' && cloned.blobId) {
                blobIdSet.add(String(cloned.blobId));
            }
            remappedNodes.push(cloned);
        }

        return {
            name: rootNode.name,
            rootFolderId: rootNode.id,
            nodes: remappedNodes,
            blobIds: Array.from(blobIdSet)
        };
    }

    async function validateSharePayload(raw) {
        if (!raw || typeof raw !== 'object') {
            throw new VaultError('Dữ liệu Share Manifest không hợp lệ.', 'BAD_SHARE');
        }
        const mode = raw.mode == null ? 'ro' : String(raw.mode);
        if (!SHARE_MODES.has(mode)) {
            throw new VaultError('Chế độ chia sẻ không hợp lệ: ' + mode + '.', 'BAD_SHARE_MODE');
        }

        const kind = raw.kind == null ? 'file' : String(raw.kind);
        if (kind !== 'file' && kind !== 'folder') {
            throw new VaultError('Loại chia sẻ không hợp lệ: ' + kind + '.', 'BAD_SHARE_KIND');
        }

        const name = sanitizeNodeName(raw.name);
        const updatedAt = Number.isFinite(Number(raw.updatedAt)) ? Number(raw.updatedAt) : Date.now();

        if (kind === 'folder') {
            const rootFolderId = raw.rootFolderId ? String(raw.rootFolderId).trim().slice(0, 64) : '';
            const { nodes, blobIds } = await validateDriveNodes(Array.isArray(raw.nodes) ? raw.nodes : []);
            return {
                schema: 1,
                kind: 'folder',
                mode,
                rootFolderId,
                name,
                nodes,
                blobIds,
                updatedAt
            };
        }

        const size = Number(raw.size);
        const chunkSize = raw.chunkSize == null ? DEFAULT_CHUNK_BYTES : Number(raw.chunkSize);
        const expectedChunks = countChunksForSize(size, chunkSize);
        const totalChunks = Number(raw.totalChunks);
        if (totalChunks !== expectedChunks) {
            throw new VaultError('totalChunks trong Share Manifest không khớp với kích thước tệp.', 'BAD_SHARE');
        }

        await createFileCipher({
            fileKey: raw.fileKey,
            blobId: raw.blobId,
            noncePrefix: raw.noncePrefix,
            chunkSize
        });

        return {
            schema: 1,
            kind: 'file',
            mode,
            nodeId: raw.nodeId ? String(raw.nodeId).trim().slice(0, 64) : '',
            name,
            mime: String(raw.mime || 'application/octet-stream'),
            size,
            blobId: String(raw.blobId),
            fileKey: String(raw.fileKey),
            noncePrefix: String(raw.noncePrefix),
            chunkSize,
            totalChunks,
            updatedAt
        };
    }

    /**
     * Mã hoá gói Share Manifest (`0x06`) lưu tại `shares/<shareId>.zks`.
     */
    async function encryptShareManifest(sharePayload, shareKey) {
        const clean = await validateSharePayload(sharePayload);
        const c = subtle();
        const derived = await deriveShareKeys(shareKey);
        const iv = c.getRandomValues(new Uint8Array(IV_BYTES));
        const plaintext = new TextEncoder().encode(JSON.stringify(clean));

        const sealed = new Uint8Array(await c.subtle.encrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: Uint8Array.of(VERSION_SHARE),
                tagLength: TAG_BYTES * 8
            },
            derived.encKey,
            plaintext
        ));

        const container = new Uint8Array(HEADER_BYTES + sealed.length);
        container[0] = VERSION_SHARE;
        container.set(iv, 1);
        container.set(sealed, HEADER_BYTES);

        return {
            container,
            shareId: derived.shareId,
            authKeyB64: derived.authKeyB64,
            shareKeyB64: derived.shareKeyB64,
            kind: clean.kind,
            blobId: clean.kind === 'file' ? clean.blobId : '',
            blobIds: clean.kind === 'folder' ? clean.blobIds : [clean.blobId],
            mode: clean.mode
        };
    }

    /**
     * Giải mã gói Share Manifest (`0x06`) tại máy người nhận bằng shareKey trong URL fragment.
     */
    async function decryptShareManifest(container, shareKey) {
        const raw = toBytes(container, 'Dữ liệu chia sẻ');
        if (raw.length < MIN_CONTAINER_BYTES) {
            throw new VaultError('Gói dữ liệu chia sẻ quá ngắn.', 'BAD_CONTAINER');
        }
        if (raw[0] !== VERSION_SHARE) {
            throw new VaultError(
                'Phiên bản gói chia sẻ không hỗ trợ: 0x' + raw[0].toString(16).padStart(2, '0') + '.',
                'BAD_VERSION'
            );
        }

        const c = subtle();
        const derived = await deriveShareKeys(shareKey);
        const iv = raw.slice(1, HEADER_BYTES);
        const sealed = raw.slice(HEADER_BYTES);

        let plainBuf;
        try {
            plainBuf = await c.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv,
                    additionalData: Uint8Array.of(VERSION_SHARE),
                    tagLength: TAG_BYTES * 8
                },
                derived.encKey,
                sealed
            );
        } catch {
            throw new VaultError('Liên kết chia sẻ sai khoá hoặc dữ liệu đã bị thay đổi.', 'AUTH_FAILED');
        }

        let parsed;
        try {
            parsed = JSON.parse(new TextDecoder().decode(plainBuf));
        } catch {
            throw new VaultError('Share Manifest JSON sau giải mã không hợp lệ.', 'BAD_CONTAINER');
        }

        return validateSharePayload(parsed);
    }

    function buildFileSnapshot(fileNode, savedAt) {
        const ver = Number.isInteger(fileNode.version) && fileNode.version >= 1 ? fileNode.version : 1;
        return {
            version: ver,
            name: fileNode.name,
            mime: fileNode.mime || 'application/octet-stream',
            size: Number(fileNode.size),
            blobId: String(fileNode.blobId),
            fileKey: String(fileNode.fileKey),
            noncePrefix: String(fileNode.noncePrefix),
            chunkSize: Number(fileNode.chunkSize || DEFAULT_CHUNK_BYTES),
            totalChunks: Number(fileNode.totalChunks),
            savedAt: Number.isFinite(Number(savedAt)) ? Number(savedAt) : Date.now()
        };
    }

    function pushFileVersionSnapshot(fileNode, nextFields, options = {}) {
        if (!fileNode || fileNode.type !== 'file') {
            throw new VaultError('Chỉ hỗ trợ lưu phiên bản cho node tệp.', 'BAD_NODE_TYPE');
        }
        const maxVersions = Number.isInteger(options.maxVersions) && options.maxVersions > 0
            ? Math.min(options.maxVersions, MAX_FILE_VERSIONS)
            : MAX_FILE_VERSIONS;
        const curVer = Number.isInteger(fileNode.version) && fileNode.version >= 1 ? fileNode.version : 1;
        const prevSavedAt = Number.isFinite(Number(fileNode.updatedAt))
            ? Number(fileNode.updatedAt)
            : (Number.isFinite(Number(fileNode.createdAt)) ? Number(fileNode.createdAt) : Date.now());
        const snapshot = buildFileSnapshot(fileNode, prevSavedAt);
        const existingVersions = Array.isArray(fileNode.versions) ? fileNode.versions : [];
        const filtered = existingVersions.filter(
            (v) => v && v.blobId !== fileNode.blobId && v.blobId !== nextFields.blobId
        );
        const nextVersions = [snapshot].concat(filtered).slice(0, maxVersions);

        return {
            ...fileNode,
            ...nextFields,
            version: curVer + 1,
            versions: nextVersions,
            updatedAt: nextFields.updatedAt != null ? Number(nextFields.updatedAt) : Date.now()
        };
    }

    function restoreFileVersion(fileNode, targetBlobId, options = {}) {
        if (!fileNode || fileNode.type !== 'file') {
            throw new VaultError('Chỉ hỗ trợ khôi phục phiên bản cho node tệp.', 'BAD_NODE_TYPE');
        }
        const existingVersions = Array.isArray(fileNode.versions) ? fileNode.versions : [];
        const target = existingVersions.find((v) => v && v.blobId === targetBlobId);
        if (!target) {
            throw new VaultError('Không tìm thấy phiên bản cần khôi phục.', 'VERSION_NOT_FOUND');
        }

        const maxVersions = Number.isInteger(options.maxVersions) && options.maxVersions > 0
            ? Math.min(options.maxVersions, MAX_FILE_VERSIONS)
            : MAX_FILE_VERSIONS;
        const nowTs = Number.isFinite(Number(options.now)) ? Number(options.now) : Date.now();
        const curVer = Number.isInteger(fileNode.version) && fileNode.version >= 1 ? fileNode.version : 1;
        const prevSavedAt = Number.isFinite(Number(fileNode.updatedAt))
            ? Number(fileNode.updatedAt)
            : (Number.isFinite(Number(fileNode.createdAt)) ? Number(fileNode.createdAt) : nowTs);

        const currentSnapshot = buildFileSnapshot(fileNode, prevSavedAt);
        const remaining = existingVersions.filter(
            (v) => v && v.blobId !== targetBlobId && v.blobId !== fileNode.blobId
        );
        const nextVersions = [currentSnapshot].concat(remaining).slice(0, maxVersions);

        return {
            ...fileNode,
            mime: target.mime || fileNode.mime,
            size: Number(target.size),
            blobId: String(target.blobId),
            fileKey: String(target.fileKey),
            noncePrefix: String(target.noncePrefix),
            chunkSize: Number(target.chunkSize || DEFAULT_CHUNK_BYTES),
            totalChunks: Number(target.totalChunks),
            version: curVer + 1,
            versions: nextVersions,
            updatedAt: nowTs
        };
    }

    function deleteFileVersion(fileNode, targetBlobId) {
        if (!fileNode || fileNode.type !== 'file') {
            throw new VaultError('Chỉ hỗ trợ xoá phiên bản cho node tệp.', 'BAD_NODE_TYPE');
        }
        const existingVersions = Array.isArray(fileNode.versions) ? fileNode.versions : [];
        const idx = existingVersions.findIndex((v) => v && v.blobId === targetBlobId);
        if (idx < 0) {
            throw new VaultError('Không tìm thấy phiên bản cần xoá.', 'VERSION_NOT_FOUND');
        }
        const nextVersions = existingVersions.filter((v) => v && v.blobId !== targetBlobId);
        const nextNode = { ...fileNode };
        if (nextVersions.length > 0) {
            nextNode.versions = nextVersions;
        } else {
            delete nextNode.versions;
        }
        return nextNode;
    }

    return {
        VERSION_CHUNK_PART,
        VERSION_DRIVE,
        VERSION_SHARE,
        DRIVE_ROOT_ID,
        KEY_BYTES,
        IV_BYTES,
        NONCE_PREFIX_BYTES,
        TAG_BYTES,
        MIN_CONTAINER_BYTES,
        MIN_CHUNK_PART_BYTES,
        DEFAULT_CHUNK_BYTES,
        MAX_FILE_VERSIONS,
        MAX_RECENT_ACCESS,
        VaultError,
        randomKey,
        randomNodeId,
        sanitizeNodeName,
        collectSubtreeIds,
        buildFolderShareSubtree,
        validateDriveNodes,
        pushFileVersionSnapshot,
        restoreFileVersion,
        deleteFileVersion,
        deriveKeys,
        deriveShareKeys,
        createFileCipher,
        countChunksForSize,
        encryptChunk,
        decryptChunk,
        encryptDriveManifest,
        decryptDriveManifest,
        encryptShareManifest,
        decryptShareManifest,
        splitAndEncryptBytes,
        decryptAndJoinChunks,
        bytesToBase64Url,
        base64UrlToBytes
    };
});
