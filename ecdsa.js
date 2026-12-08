function sign(message, privateKey) {
    let messageHashHex = hash(message, privateKey.curve);
    let numberMessage = BinaryAscii.numberFromHex(messageHashHex);
    let curve = privateKey.curve;
    let nonces = Integer.secureRandomNonce(privateKey.secret, messageHashHex, curve);
    let attempts = 0;

    while (attempts < 1000) {
        attempts++;
        let randNum = nonces.next().value;
        let randSignPoint = EcdsaMath.multiply(curve.G, randNum, curve.N, curve.A, curve.P);
        let r = Integer.modulo(randSignPoint.x, curve.N);
        if (r == BigInt(0)) {
            continue;
        }
        let sum = numberMessage + (r * privateKey.secret);
        let s = Integer.modulo(sum * EcdsaMath.inv(randNum, curve.N), curve.N);
        if (s == BigInt(0)) {
            continue;
        }
        return new Signature(r, s);
    }

    throw new Error("RFC 6979: failed to produce a valid signature");
};


function verify(message, signature, publicKey) {
    let numberMessage = BinaryAscii.numberFromHex(hash(message, publicKey.curve));
    let curve = publicKey.curve;
    let sigR = signature.r;
    let sigS = signature.s;
    if (sigR < BigInt(1) || sigR >= curve.N) {
        return false;
    }
    if (sigS < BigInt(1) || sigS >= curve.N) {
        return false;
    }
    let inv = EcdsaMath.inv(sigS, curve.N);
    let u1 = EcdsaMath.multiply(curve.G, Integer.modulo((numberMessage * (inv)), curve.N), curve.N, curve.A, curve.P);
    let u2 = EcdsaMath.multiply(publicKey.point, Integer.modulo((sigR * (inv)), curve.N), curve.N, curve.A, curve.P);
    let add = EcdsaMath.add(u1, u2, curve.A, curve.P);
    if (add.x == BigInt(0) && add.y == BigInt(0)) {
        return false;
    }
    return Integer.modulo(add.x, curve.N) == sigR;
};


// Digest and HMAC follow the curve: SHA-384 for secp384r1, SHA-256 for every other curve.
function _algorithmsFor(curve) {
    let digest = Utilities.DigestAlgorithm.SHA_256;
    let mac = Utilities.MacAlgorithm.HMAC_SHA_256;
    // Keyed on the OID value, null-safe: a caller-built curve may have no OID or a non-array one.
    if (curve && Array.isArray(curve._oid) && curve._oid.equals([1, 3, 132, 0, 34])) {
        digest = Utilities.DigestAlgorithm.SHA_384;
        mac = Utilities.MacAlgorithm.HMAC_SHA_384;
    }
    return {digest: digest, mac: mac};
};


function hash(message, curve){
  let signature = Utilities.computeDigest(_algorithmsFor(curve).digest, message);
  return signature.map(function(byte) {
    var v = (byte < 0) ? 256 + byte : byte;
    return ("0" + v.toString(16)).slice(-2);
  }).join("");
};
