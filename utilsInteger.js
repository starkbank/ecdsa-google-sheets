let Integer = {};

Integer.modulo = function(x, n) {
    let mod = x % BigInt(n);

    if (mod < BigInt(0)) {
        mod = mod + BigInt(n);
    }

    return mod;
}


// Draws at least ceil(bits(N)/8) bytes (curve.length()), so a P-384 secret is not capped at
// 256 bits; each 32-byte block comes from its own fresh UUIDs.
Integer.secureRandomNumber = function(curve=Curve.secp256k1) {
    const N = curve.N;
    const byteLength = curve.length();

    while (true) {
        let hashBytes = [];
        while (hashBytes.length < byteLength) {
            const entropy = Utilities.getUuid() +
                           Utilities.getUuid() +
                           Utilities.getUuid() +
                           Date.now().toString();

            hashBytes = hashBytes.concat(Array.from(Utilities.computeDigest(
                Utilities.DigestAlgorithm.SHA_256,
                entropy,
                Utilities.Charset.UTF_8
            )));
        }

        const randNum = Integer._bytesToBigInt(hashBytes.slice(0, byteLength));

        if (randNum >= BigInt(1) && randNum < N) {
            return randNum;
        }
    }
};

Integer._bytesToBigInt = function(bytes) {
    let result = BigInt(0);
    for (let i = 0; i < bytes.length; i++) {
        result = (result << BigInt(8)) | BigInt(bytes[i] & 0xFF);
    }
    return result;
};

// Apps Script Byte[] parameters are Java signed bytes (-128..127); normalize
// unsigned 0..255 values (and re-normalize already-signed HMAC output) before
// handing them to computeHmacSignature.
Integer._toSignedBytes = function(bytes) {
    return bytes.map(function(byte) {
        return ((byte & 0xFF) ^ 0x80) - 0x80;
    });
};

Integer._hmac = function(mac, key, value) {
    const signature = Utilities.computeHmacSignature(
        mac,
        Integer._toSignedBytes(value),
        Integer._toSignedBytes(key)
    );

    return Array.from(signature);
};

Integer._hexStringToBytes = function(hexString) {
    const bytes = [];
    for (let i = 0; i < hexString.length; i += 2) {
        bytes.push(parseInt(hexString.substr(i, 2), 16));
    }
    return bytes;
};

// FIPS 186 / RFC 6979 bits2int: a hash wider than the order keeps only its leftmost
// orderBits bits; a narrower hash is used whole.
Integer.hashToNumber = function(hashHex, N) {
    const excessBits = hashHex.length * 4 - N.toString(2).length;
    const number = BigInt("0x" + hashHex);
    return excessBits > 0 ? number >> BigInt(excessBits) : number;
};

// RFC 6979 deterministic nonce generator. Yields successive candidates in
// [1, N) so the caller can request a fresh k when a candidate produces a
// degenerate signature (r == 0 or s == 0). N and the octet length come from
// the key's curve rather than being fixed to secp256k1.
Integer.secureRandomNonce = function* (privateKeySecret, messageHashHex, curve) {
    const N = curve.N;
    const byteLength = curve.length();
    const orderBits = N.toString(2).length;
    const mac = _algorithmsFor(curve).mac;
    const hmac = function(key, value) {
        return Integer._hmac(mac, key, value);
    };
    // RFC 6979 sizes K and V to the hash output, which is the hash the signature uses.
    const hashLength = messageHashHex.length / 2;

    const x = Integer._bigIntToBytes(privateKeySecret, byteLength);
    const h1Number = Integer.hashToNumber(messageHashHex, N);
    const h1 = Integer._bigIntToBytes(Integer.modulo(h1Number, N), byteLength);

    let K = new Array(hashLength).fill(0x00);
    let V = new Array(hashLength).fill(0x01);

    K = hmac(K, Integer._bytesConcat(V, [0x00], x, h1));
    V = hmac(K, V);
    K = hmac(K, Integer._bytesConcat(V, [0x01], x, h1));
    V = hmac(K, V);

    while (true) {
        // RFC 6979 3.2 step h: concatenate HMAC blocks until T holds at least qlen bits, so a
        // hash narrower than the order (SHA-256 on a P-384 curve) cannot cap the nonce width.
        let T = [];
        while (T.length * 8 < orderBits) {
            V = hmac(K, V);
            T = T.concat(V);
        }

        // bits2int: keep the leftmost qlen bits
        const excessBits = T.length * 8 - orderBits;
        const nonce = Integer._bytesToBigInt(T) >> BigInt(excessBits);
        if (nonce >= BigInt(1) && nonce < N) {
            yield nonce;
        }

        K = hmac(K, Integer._bytesConcat(V, [0x00]));
        V = hmac(K, V);
    }
};

Integer._bigIntToBytes = function(num, length) {
    const bytes = [];
    for (let i = length - 1; i >= 0; i--) {
        bytes.push(Number((num >> BigInt(i * 8)) & BigInt(0xFF)));
    }
    return bytes;
};

Integer._bytesConcat = function(...arrays) {
    return [].concat(...arrays);
};