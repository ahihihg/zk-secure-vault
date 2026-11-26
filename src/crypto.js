/*!
 * crypto.js — lõi mã hoá của ZK-Vault.
 *
 * Toàn bộ việc mã hoá diễn ra trên máy người dùng. Server chỉ nhận bản mã.
 *
 * ── TỪ MỘT KEY DUY NHẤT SINH RA BA GIÁ TRỊ ──────────────────────────────
 *
 *   K (32 byte, người dùng giữ — chính là "key" ZKV1-…)
 *    │
 *    ├─ HKDF-SHA256(K, "zkv1/enc")  → encKey  32B  → AES-256-GCM, KHÔNG rời máy
 *    ├─ HKDF-SHA256(K, "zkv1/auth") → authKey 32B  → gửi server trong header
 *    └─ SHA-256("zkv1/id" ‖ authKey)[0..15] → id   → server dùng để tra cứu
 *
 * Server nhận `id` và `authKey`, KHÔNG BAO GIỜ nhận `encKey` hay `K`.
 * Vì `id` là ảnh một chiều của authKey nên biết id cũng không tải được bản mã.
 *
 * ── GÓI TIN ĐƠN (v1 = 0x01 chỉ văn bản, v2 = 0x02 văn bản + tệp nhỏ) ──
 *
 *   +---------+-----------+------------------+----------+
 *   | version | IV 12 B   | bản mã           | tag 16 B |
 *   +---------+-----------+------------------+----------+
 *
 * ── TỆP LỚN CHIA KHỐI (v3 = 0x03 manifest + v4 = 0x04 từng khối .part) ──
 *
 *   Manifest (<id>.zkv, byte đầu 0x03): mã hoá bằng encKey, giữ JSON gồm:
 *     { text, file: { name, type, size, blobId, fileKey, noncePrefix, chunkSize, totalChunks } }
 *
 *   Từng khối thứ i (<id>/<blobId>/<i>.part, byte đầu 0x04): mã hoá bằng fileKey riêng:
 *     IV_i  = noncePrefix (8B) ‖ uint32_be(i) (4B)          → 12B duy nhất cho mỗi khối
 *     AAD_i = 0x04 ‖ ASCII(blobId, 32B) ‖ uint32_be(i) ‖ isLast(0x00|0x01)
 *     → Chống tráo thứ tự khối, chống cắt cụt khối cuối và chống chép khối từ tệp khác.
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

    const VERSION = 0x01;
    const VERSION_PAYLOAD = 0x02;    // gói tin v2: văn bản + tệp đính kèm nhỏ (gộp chung 1 khối GCM)
    const VERSION_CHUNKED = 0x03;    // gói tin v3: manifest cho 1 tệp lớn chia khối
    const VERSION_CHUNK_PART = 0x04; // gói tin từng khối .part lưu trên MinIO: [0x04][ciphertext][16B tag]
    const VERSION_DRIVE = 0x05;      // gói tin v5: Kho lưu trữ đa tệp & cây thư mục lồng nhau (Zero-Knowledge Drive)
    const DRIVE_ROOT_ID = 'root';
    const KEY_BYTES = 32;            // AES-256
    const IV_BYTES = 12;             // 96 bit — kích thước nonce khuyến nghị cho GCM
    const NONCE_PREFIX_BYTES = 8;    // 8B tiền tố ngẫu nhiên + 4B chỉ số khối (uint32 BE) = 12B IV
    const TAG_BYTES = 16;            // thẻ xác thực 128 bit
    const HEADER_BYTES = 1 + IV_BYTES;
    const MIN_CONTAINER_BYTES = HEADER_BYTES + TAG_BYTES;
    const MIN_CHUNK_PART_BYTES = 1 + TAG_BYTES;
    const DEFAULT_CHUNK_BYTES = 4 * 1024 * 1024; // 4 MB bản rõ mỗi khối

    const HKDF_INFO_ENC = 'zkv1/enc';
    const HKDF_INFO_AUTH = 'zkv1/auth';
    const ID_DOMAIN = 'zkv1/id';

    class VaultError extends Error {
        constructor(message, code) {
            super(message);
            this.name = 'VaultError';
            this.code = code || 'VAULT_ERROR';
        }
    }

    /* ------------------------------------------------------------------ */
    /* Tiện ích                                                            */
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
        if (typeof ArrayBuffer !== 'undefined' && value instanceof ArrayBuffer) return new Uint8Array(value);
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

    /** Uint8Array -> Base64URL (không có '='). */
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

    /** Base64URL -> Uint8Array, kiểm tra nghiêm ngặt (không padding, không bit thừa). */
    function base64UrlToBytes(text) {
        const s = String(text).trim();
        if (s.length % 4 === 1) throw new VaultError('Chuỗi Base64URL có độ dài không hợp lệ.', 'BAD_BASE64');

        const out = new Uint8Array(Math.floor((s.length * 3) / 4));
        let acc = 0;
        let bits = 0;
        let o = 0;

        for (let i = 0; i < s.length; i++) {
            const v = LOOKUP.get(s[i]);
            if (v === undefined) throw new VaultError('Ký tự Base64URL không hợp lệ: "' + s[i] + '".', 'BAD_BASE64');
            acc = (acc << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out[o++] = (acc >> bits) & 0xff;
                acc &= (1 << bits) - 1;
            }
        }
        if (bits > 0 && acc !== 0) throw new VaultError('Base64URL không canonical.', 'BAD_BASE64');
        return out.slice(0, o);
    }

    function toHex(bytes) {
        let out = '';
        for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
        return out;
    }

    /** 32 byte ngẫu nhiên từ CSPRNG của hệ điều hành. */
    function randomKey() {
        return subtle().getRandomValues(new Uint8Array(KEY_BYTES));
    }

    /* ------------------------------------------------------------------ */
    /* Dẫn xuất khoá                                                       */
    /* ------------------------------------------------------------------ */

    /**
     * K -> { encKey, authKey, authKeyB64, id }
     *
     * @param {Uint8Array} rootKey 32 byte (chính là key người dùng giữ)
     * @returns {Promise<{encKey: CryptoKey, authKey: Uint8Array, authKeyB64: string, id: string}>}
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

        // Hai "nhánh" độc lập: lộ nhánh này không suy ra được nhánh kia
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

        // id = 16 byte đầu của SHA-256("zkv1/id" ‖ authKey)
        const digest = await c.subtle.digest(
            'SHA-256',
            concatBytes([new TextEncoder().encode(ID_DOMAIN), authKey])
        );
        const id = toHex(new Uint8Array(digest).slice(0, 16));

        return { encKey, authKey, authKeyB64: bytesToBase64Url(authKey), id };
    }

    /* ------------------------------------------------------------------ */
    /* Mã hoá / giải mã văn bản                                            */
    /* ------------------------------------------------------------------ */

    /**
     * @param {string} text văn bản cần mã hoá
     * @param {Uint8Array} rootKey 32 byte
     * @returns {Promise<{container: Uint8Array, authKeyB64: string, id: string}>}
     */
    async function encryptText(text, rootKey) {
        if (typeof text !== 'string') throw new TypeError('encryptText() cần một string.');

        const c = subtle();
        const derived = await deriveKeys(rootKey);

        const iv = c.getRandomValues(new Uint8Array(IV_BYTES));
        const plaintext = new TextEncoder().encode(text);

        // WebCrypto trả về [ciphertext ‖ tag] gộp chung
        const sealed = new Uint8Array(await c.subtle.encrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: Uint8Array.of(VERSION),
                tagLength: TAG_BYTES * 8
            },
            derived.encKey,
            plaintext
        ));

        const container = new Uint8Array(HEADER_BYTES + sealed.length);
        container[0] = VERSION;
        container.set(iv, 1);
        container.set(sealed, HEADER_BYTES);

        return { container, authKeyB64: derived.authKeyB64, id: derived.id };
    }

    /**
     * @param {Uint8Array} container gói tin tải về từ server
     * @param {Uint8Array} rootKey
     * @returns {Promise<string>} văn bản gốc
     */
    async function decryptText(container, rootKey) {
        const c = subtle();
        const raw = toBytes(container, 'Dữ liệu');

        if (raw.length < MIN_CONTAINER_BYTES) {
            throw new VaultError('Dữ liệu quá ngắn để là một gói tin ZK-Vault.', 'BAD_CONTAINER');
        }
        if (raw[0] !== VERSION) {
            throw new VaultError(
                'Phiên bản định dạng không hỗ trợ: 0x' + raw[0].toString(16).padStart(2, '0') + '.',
                'BAD_VERSION'
            );
        }

        const derived = await deriveKeys(rootKey);
        const iv = raw.slice(1, HEADER_BYTES);
        const sealed = raw.slice(HEADER_BYTES);

        let plaintext;
        try {
            plaintext = await c.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv,
                    additionalData: Uint8Array.of(VERSION),
                    tagLength: TAG_BYTES * 8
                },
                derived.encKey,
                sealed
            );
        } catch {
            // GCM không phân biệt được "sai khoá" và "bị sửa" — cả hai đều là lỗi xác thực
            throw new VaultError('Sai key hoặc dữ liệu đã bị thay đổi (thẻ xác thực không khớp).', 'AUTH_FAILED');
        }

        return new TextDecoder().decode(plaintext);
    }

    /* ------------------------------------------------------------------ */
    /* Mã hoá / giải mã gói tin đa phương tiện (Văn bản + File đính kèm)   */
    /* ------------------------------------------------------------------ */

    /**
     * Đóng gói cả văn bản và tệp đính kèm (cùng tên file, MIME type) vào một
     * khối plaintext duy nhất rồi mã hoá bằng AES-256-GCM (VERSION_PAYLOAD = 0x02).
     * Server và MinIO hoàn toàn không biết tên file hay định dạng file.
     *
     * Cấu trúc plaintext bên trong bản mã v2:
     *   [4 byte uint32 BE: độ dài JSON metadata]
     *   [JSON UTF-8: { text: string, file: { name, type, size } | null }]
     *   [Bytes nhị phân của file (nếu có)]
     *
     * @param {{ text?: string, file?: { name: string, type?: string, data: Uint8Array|ArrayBuffer } | null }} payload
     * @param {Uint8Array} rootKey 32 byte
     */
    async function encryptPayload(payload, rootKey) {
        if (!payload || typeof payload !== 'object') {
            throw new TypeError('encryptPayload() cần một object { text, file }.');
        }

        const text = typeof payload.text === 'string' ? payload.text : '';
        let fileBytes = new Uint8Array(0);
        let fileMeta = null;

        if (payload.file != null) {
            if (!payload.file.name || typeof payload.file.name !== 'string') {
                throw new TypeError('file.name phải là chuỗi tên tệp hợp lệ.');
            }
            fileBytes = toBytes(payload.file.data, 'Nội dung tệp');
            fileMeta = {
                name: payload.file.name,
                type: payload.file.type || 'application/octet-stream',
                size: fileBytes.length
            };
        }

        const c = subtle();
        const derived = await deriveKeys(rootKey);
        const iv = c.getRandomValues(new Uint8Array(IV_BYTES));

        const metaBytes = new TextEncoder().encode(JSON.stringify({ text, file: fileMeta }));
        const lenBuf = new Uint8Array(4);
        new DataView(lenBuf.buffer).setUint32(0, metaBytes.length, false);

        const plaintext = concatBytes([lenBuf, metaBytes, fileBytes]);

        const sealed = new Uint8Array(await c.subtle.encrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: Uint8Array.of(VERSION_PAYLOAD),
                tagLength: TAG_BYTES * 8
            },
            derived.encKey,
            plaintext
        ));

        const container = new Uint8Array(HEADER_BYTES + sealed.length);
        container[0] = VERSION_PAYLOAD;
        container.set(iv, 1);
        container.set(sealed, HEADER_BYTES);

        return { container, authKeyB64: derived.authKeyB64, id: derived.id };
    }

    /**
     * Giải mã gói tin v1 (chỉ văn bản), v2 (văn bản + tệp nhỏ), hoặc v3 (manifest tệp chia khối).
     *
     * @param {Uint8Array} container
     * @param {Uint8Array} rootKey
     */
    async function decryptPayload(container, rootKey) {
        const raw = toBytes(container, 'Dữ liệu');
        if (raw.length < MIN_CONTAINER_BYTES) {
            throw new VaultError('Dữ liệu quá ngắn để là một gói tin ZK-Vault.', 'BAD_CONTAINER');
        }

        if (raw[0] === VERSION) {
            const text = await decryptText(raw, rootKey);
            return { text, file: null };
        }

        if (raw[0] === VERSION_CHUNKED) {
            return decryptManifest(raw, rootKey);
        }

        if (raw[0] === VERSION_DRIVE) {
            return decryptDriveManifest(raw, rootKey);
        }

        if (raw[0] !== VERSION_PAYLOAD) {
            throw new VaultError(
                'Phiên bản định dạng không hỗ trợ: 0x' + raw[0].toString(16).padStart(2, '0') + '.',
                'BAD_VERSION'
            );
        }

        const c = subtle();
        const derived = await deriveKeys(rootKey);
        const iv = raw.slice(1, HEADER_BYTES);
        const sealed = raw.slice(HEADER_BYTES);

        let decryptedBuf;
        try {
            decryptedBuf = await c.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv,
                    additionalData: Uint8Array.of(VERSION_PAYLOAD),
                    tagLength: TAG_BYTES * 8
                },
                derived.encKey,
                sealed
            );
        } catch {
            throw new VaultError('Sai key hoặc dữ liệu đã bị thay đổi (thẻ xác thực không khớp).', 'AUTH_FAILED');
        }

        const plain = new Uint8Array(decryptedBuf);
        if (plain.length < 4) {
            throw new VaultError('Cấu trúc dữ liệu giải mã không hợp lệ.', 'BAD_CONTAINER');
        }

        const metaLen = new DataView(plain.buffer, plain.byteOffset, plain.byteLength).getUint32(0, false);
        if (4 + metaLen > plain.length) {
            throw new VaultError('Header metadata của tệp bị hỏng.', 'BAD_CONTAINER');
        }

        let meta;
        try {
            meta = JSON.parse(new TextDecoder().decode(plain.slice(4, 4 + metaLen)));
        } catch {
            throw new VaultError('Metadata JSON sau giải mã không hợp lệ.', 'BAD_CONTAINER');
        }

        const fileBytes = plain.slice(4 + metaLen);
        const file = meta.file
            ? {
                name: String(meta.file.name || 'file.bin'),
                type: String(meta.file.type || 'application/octet-stream'),
                size: fileBytes.length,
                data: fileBytes
            }
            : null;

        return {
            text: typeof meta.text === 'string' ? meta.text : '',
            file
        };
    }

    /* ------------------------------------------------------------------ */
    /* Mã hoá / giải mã tệp lớn chia khối (STREAM AEAD: v3 & v4)           */
    /* ------------------------------------------------------------------ */

    const BLOB_ID_RE = /^[0-9a-f]{32}$/;

    /**
     * Khởi tạo hoặc khôi phục bộ thông số mật mã cho một tệp chia khối:
     *   - fileKey      : khoá AES-256-GCM riêng cho tệp (32 byte)
     *   - blobId       : định danh ngẫu nhiên 32 ký tự hex trên MinIO
     *   - noncePrefix  : 8 byte tiền tố ngẫu nhiên cho bộ đếm IV 12 byte
     *   - chunkSize    : kích thước tối đa mỗi khối bản rõ (mặc định 4 MB)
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

    /**
     * Tạo cặp (IV 12B, AAD 38B) cho khối thứ `index`:
     *   IV  = noncePrefix (8B) ‖ uint32_be(index) (4B)
     *   AAD = 0x04 ‖ ASCII(blobId, 32B) ‖ uint32_be(index) (4B) ‖ (isLast ? 0x01 : 0x00)
     */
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

    /**
     * Mã hoá một khối bản rõ thành gói `.part`: [0x04 (1B)][ciphertext][16B GCM tag].
     */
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

    /**
     * Giải mã và kiểm tra tính toàn vẹn / đúng thứ tự của một gói `.part`.
     */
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

    /** Tính tổng số khối cần thiết cho tệp có độ dài `totalBytes` (tệp 0 byte vẫn có 1 khối rỗng). */
    function countChunksForSize(totalBytes, chunkSize = DEFAULT_CHUNK_BYTES) {
        if (!Number.isInteger(totalBytes) || totalBytes < 0) {
            throw new VaultError('Kích thước tệp không hợp lệ.', 'BAD_SIZE');
        }
        if (!Number.isInteger(chunkSize) || chunkSize <= 0) {
            throw new VaultError('chunkSize phải là số nguyên dương.', 'BAD_CHUNK_SIZE');
        }
        return totalBytes === 0 ? 1 : Math.ceil(totalBytes / chunkSize);
    }

    /**
     * Mã hoá gói Manifest v3 (`0x03`) lưu tại `<id>.zkv`.
     * Manifest chỉ vài trăm byte, giữ văn bản kèm thông tin giải mã tệp chia khối.
     */
    async function encryptManifest(manifestPayload, rootKey) {
        if (!manifestPayload || typeof manifestPayload !== 'object' || !manifestPayload.file) {
            throw new TypeError('encryptManifest() cần { text, file } với thông tin tệp chia khối.');
        }

        const text = typeof manifestPayload.text === 'string' ? manifestPayload.text : '';
        const f = manifestPayload.file;

        if (!f.name || typeof f.name !== 'string') {
            throw new TypeError('file.name phải là chuỗi tên tệp hợp lệ.');
        }

        const size = Number(f.size);
        const chunkSize = f.chunkSize == null ? DEFAULT_CHUNK_BYTES : Number(f.chunkSize);
        const expectedChunks = countChunksForSize(size, chunkSize);
        const totalChunks = Number(f.totalChunks);

        if (totalChunks !== expectedChunks) {
            throw new VaultError(
                'totalChunks (' + totalChunks + ') không khớp với kích thước tệp (' + expectedChunks + ').',
                'BAD_MANIFEST'
            );
        }

        // Kiểm tra định dạng fileKey, blobId, noncePrefix trước khi đóng gói
        await createFileCipher({
            fileKey: f.fileKey,
            blobId: f.blobId,
            noncePrefix: f.noncePrefix,
            chunkSize
        });

        const cleanManifest = {
            text,
            file: {
                name: f.name,
                type: f.type || 'application/octet-stream',
                size,
                blobId: String(f.blobId),
                fileKey: String(f.fileKey),
                noncePrefix: String(f.noncePrefix),
                chunkSize,
                totalChunks
            }
        };

        const c = subtle();
        const derived = await deriveKeys(rootKey);
        const iv = c.getRandomValues(new Uint8Array(IV_BYTES));
        const plaintext = new TextEncoder().encode(JSON.stringify(cleanManifest));

        const sealed = new Uint8Array(await c.subtle.encrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: Uint8Array.of(VERSION_CHUNKED),
                tagLength: TAG_BYTES * 8
            },
            derived.encKey,
            plaintext
        ));

        const container = new Uint8Array(HEADER_BYTES + sealed.length);
        container[0] = VERSION_CHUNKED;
        container.set(iv, 1);
        container.set(sealed, HEADER_BYTES);

        return { container, authKeyB64: derived.authKeyB64, id: derived.id };
    }

    /**
     * Giải mã gói Manifest v3 (`0x03`), trả về văn bản và thông số giải mã từng khối của tệp.
     */
    async function decryptManifest(container, rootKey) {
        const raw = toBytes(container, 'Dữ liệu');
        if (raw.length < MIN_CONTAINER_BYTES) {
            throw new VaultError('Dữ liệu quá ngắn để là một gói tin ZK-Vault.', 'BAD_CONTAINER');
        }
        if (raw[0] !== VERSION_CHUNKED) {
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
                    additionalData: Uint8Array.of(VERSION_CHUNKED),
                    tagLength: TAG_BYTES * 8
                },
                derived.encKey,
                sealed
            );
        } catch {
            throw new VaultError('Sai key hoặc dữ liệu đã bị thay đổi (thẻ xác thực không khớp).', 'AUTH_FAILED');
        }

        let parsed;
        try {
            parsed = JSON.parse(new TextDecoder().decode(plainBuf));
        } catch {
            throw new VaultError('Manifest JSON sau giải mã không hợp lệ.', 'BAD_CONTAINER');
        }

        const f = parsed && parsed.file;
        if (!f || typeof f !== 'object') {
            throw new VaultError('Manifest thiếu thông tin tệp đính kèm.', 'BAD_CONTAINER');
        }

        const size = Number(f.size);
        const chunkSize = Number(f.chunkSize);
        const totalChunks = Number(f.totalChunks);
        const expectedChunks = countChunksForSize(size, chunkSize);

        if (totalChunks !== expectedChunks) {
            throw new VaultError('Thông số khối trong Manifest không nhất quán.', 'BAD_CONTAINER');
        }

        await createFileCipher({
            fileKey: f.fileKey,
            blobId: f.blobId,
            noncePrefix: f.noncePrefix,
            chunkSize
        });

        return {
            text: typeof parsed.text === 'string' ? parsed.text : '',
            file: {
                chunked: true,
                name: String(f.name || 'file.bin'),
                type: String(f.type || 'application/octet-stream'),
                size,
                blobId: String(f.blobId),
                fileKey: String(f.fileKey),
                noncePrefix: String(f.noncePrefix),
                chunkSize,
                totalChunks
            }
        };
    }

    /**
     * Tiện ích cắt mảng byte thành nhiều khối và mã hoá tuần tự (hữu ích cho Node.js & kiểm thử).
     */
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

    /**
     * Tiện ích giải mã danh sách các khối `.part` và ghép lại thành mảng byte gốc,
     * đồng thời kiểm tra chặt số lượng khối và cờ `isLast` để chống cắt cụt.
     */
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
    /* Kho lưu trữ đa tệp & cây thư mục lồng nhau (Drive Manifest: v5)    */
    /* ------------------------------------------------------------------ */

    /** Sinh định danh ngẫu nhiên cho thư mục (`f_…`) hoặc tệp (`n_…`) trong cây thư mục. */
    function randomNodeId(prefix = 'n') {
        const cleanPrefix = String(prefix || 'n').replace(/[^a-zA-Z0-9]/g, '') || 'n';
        return cleanPrefix + '_' + toHex(subtle().getRandomValues(new Uint8Array(8)));
    }

    /** Kiểm tra và chuẩn hoá tên thư mục / tên tệp trong kho. */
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

    /**
     * Thu thập tập hợp ID của `targetId` cùng toàn bộ thư mục con / tệp cháu bên trong nó.
     * Dùng khi xoá đệ quy cả một nhánh thư mục hoặc chặn di chuyển thư mục cha vào thư mục con.
     */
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

    /**
     * Kiểm tra toàn bộ tính hợp lệ của mảng `nodes` trong Drive Manifest:
     *   - ID duy nhất, khác 'root'
     *   - `parentId` trỏ về 'root' hoặc một node có `type === 'folder'`
     *   - Không tồn tại chu trình cha-con (mọi nhánh đều dẫn về 'root')
     *   - Mọi node `file` đều có đầy đủ `(blobId, fileKey, noncePrefix, chunkSize, totalChunks)` hợp lệ
     */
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

                const mime = String(item.mime || item.typeMime || 'application/octet-stream');
                const blobId = String(item.blobId);
                blobIdSet.add(blobId);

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
                byId.set(id, fileNode);
                cleanNodes.push(fileNode);
            }
        }

        // Kiểm tra liên kết cha-con và phát hiện chu trình (cycle detection)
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

    /**
     * Mã hoá gói Drive Manifest v5 (`0x05`) lưu tại `<id>.zkv`.
     * Server và MinIO hoàn toàn không biết có bao nhiêu tệp, bao nhiêu thư mục hay cấu trúc cây ra sao.
     */
    async function encryptDriveManifest(drivePayload, rootKey) {
        if (!drivePayload || typeof drivePayload !== 'object') {
            throw new TypeError('encryptDriveManifest() cần một object { text, nodes }.');
        }

        const text = typeof drivePayload.text === 'string' ? drivePayload.text : '';
        const updatedAt = Number.isFinite(Number(drivePayload.updatedAt))
            ? Number(drivePayload.updatedAt)
            : Date.now();
        const { nodes, blobIds } = await validateDriveNodes(drivePayload.nodes || []);

        const payloadObj = {
            schema: 1,
            text,
            updatedAt,
            nodes
        };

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
            blobIds
        };
    }

    /**
     * Giải mã gói Drive Manifest v5 (`0x05`) thành cây thư mục & danh sách tệp tại máy khách.
     */
    async function decryptDriveManifest(container, rootKey) {
        const raw = toBytes(container, 'Dữ liệu');
        if (raw.length < MIN_CONTAINER_BYTES) {
            throw new VaultError('Dữ liệu quá ngắn để là một gói tin ZK-Vault.', 'BAD_CONTAINER');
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
            throw new VaultError('Sai key hoặc dữ liệu đã bị thay đổi (thẻ xác thực không khớp).', 'AUTH_FAILED');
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
        const files = nodes.filter((n) => n.type === 'file');
        const singleFileCompat = files.length === 1
            ? {
                chunked: true,
                name: files[0].name,
                type: files[0].mime,
                size: files[0].size,
                blobId: files[0].blobId,
                fileKey: files[0].fileKey,
                noncePrefix: files[0].noncePrefix,
                chunkSize: files[0].chunkSize,
                totalChunks: files[0].totalChunks
            }
            : null;

        return {
            isDrive: true,
            text: typeof parsed.text === 'string' ? parsed.text : '',
            updatedAt: Number(parsed.updatedAt || 0),
            nodes,
            blobIds,
            file: singleFileCompat
        };
    }

    return {
        VERSION,
        VERSION_PAYLOAD,
        VERSION_CHUNKED,
        VERSION_CHUNK_PART,
        VERSION_DRIVE,
        DRIVE_ROOT_ID,
        KEY_BYTES,
        IV_BYTES,
        NONCE_PREFIX_BYTES,
        TAG_BYTES,
        MIN_CONTAINER_BYTES,
        MIN_CHUNK_PART_BYTES,
        DEFAULT_CHUNK_BYTES,
        VaultError,
        randomKey,
        randomNodeId,
        sanitizeNodeName,
        collectSubtreeIds,
        validateDriveNodes,
        deriveKeys,
        encryptText,
        decryptText,
        encryptPayload,
        decryptPayload,
        createFileCipher,
        countChunksForSize,
        encryptChunk,
        decryptChunk,
        encryptManifest,
        decryptManifest,
        encryptDriveManifest,
        decryptDriveManifest,
        splitAndEncryptBytes,
        decryptAndJoinChunks,
        bytesToBase64Url,
        base64UrlToBytes
    };
});
