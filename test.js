// Original test - backward compatibility
function test() {
  let keys = easyMake();
  let privateKeyPem = keys[0];
  let publicKeyPem = keys[1];

  let message = "mas que bela batata!";
  let nessage = "mas que belas batatas!";
  let signature = easySign(message, privateKeyPem);

  let right = easyVerify(message, signature, publicKeyPem);
  let wrong = easyVerify(nessage, signature, publicKeyPem);

  console.log("right: " + right);
  console.log("wrong: " + wrong);

  if (wrong || !right) {
    throw new Error(`backward-compat sign/verify failed (right=${right}, wrong=${wrong})`)
  }
}

// PHASE 1 TESTS: CSPRNG Local Implementation

function testPhase1_UniqueRandomNumbers() {
  const N = Curve.secp256k1.N;
  const numbers = new Set();
  const count = 100;
  for (let i = 0; i < count; i++) {
    const num = Integer.secureRandomNumber();
    if (num <= BigInt(0) || num >= N) {
      throw new Error(`Random number out of range: ${num}`);
    }
    numbers.add(num.toString());
  }
  if (numbers.size !== count) {
    throw new Error(`Expected ${count} unique numbers, got ${numbers.size}`);
  }
  console.log("✅ Test 1.4.1 PASSED");
}

function testPhase1_UniformDistribution() {
  const N = Curve.secp256k1.N;
  const buckets = 10;
  const samplesPerBucket = 100;
  const counts = Array(buckets).fill(0);
  const bucketSize = N / BigInt(buckets);
  for (let i = 0; i < samplesPerBucket * buckets; i++) {
    const num = Integer.secureRandomNumber();
    const rawIndex = Number(num / bucketSize);
    if (rawIndex < 0) {
      throw new Error(`Random number out of range: ${num}`);
    }
    // N is not divisible by buckets, so the top few values land at rawIndex ==
    // buckets; fold them into the last bucket instead of silently dropping them.
    counts[Math.min(rawIndex, buckets - 1)]++;
  }
  const expectedCount = samplesPerBucket;
  for (let i = 0; i < buckets; i++) {
    const variance = Math.abs(counts[i] - expectedCount) / expectedCount;
    if (variance > 0.5) {
      throw new Error(`Bucket ${i} variance too high: ${(variance * 100).toFixed(1)}%`);
    }
  }
  console.log("✅ Test 1.4.2 PASSED");
}

function testPhase1_PrivateKeyGeneration() {
  const keys = easyMake();
  const privateKeyPem = keys[0];
  const publicKeyPem = keys[1];
  if (!privateKeyPem || !publicKeyPem) {
    throw new Error("Failed to generate keys");
  }
  const message = "test message for phase 1";
  const signature = easySign(message, privateKeyPem);
  const verified = easyVerify(message, signature, publicKeyPem);
  if (!verified) {
    throw new Error("Signature verification failed");
  }
  console.log("✅ Test 1.4.3 PASSED");
}

function testPhase1_BackwardCompatibility() {
  try {
    test();
    console.log("✅ Test 1.4.4 PASSED");
  } catch (e) {
    throw new Error(`Backward compatibility broken: ${e.message}`);
  }
}

function runAllPhase1Tests() {
  console.log("PHASE 1 TESTS:");
  try {
    testPhase1_UniqueRandomNumbers();
    testPhase1_UniformDistribution();
    testPhase1_PrivateKeyGeneration();
    testPhase1_BackwardCompatibility();
    console.log("✅ ALL PHASE 1 TESTS PASSED (4/4)");
    return true;
  } catch (e) {
    console.log("❌ PHASE 1 TEST FAILED: " + e.message);
    throw e;
  }
}

function testPhase2_RFC6979Determinism() {
  const keys = easyMake();
  const privateKeyPem = keys[0];
  const message = "deterministic test message";
  const signature1 = easySign(message, privateKeyPem);
  const signature2 = easySign(message, privateKeyPem);
  if (signature1 !== signature2) {
    throw new Error("Signatures differ for same input");
  }
  console.log("✅ Test 2.3.1 PASSED");
}

function testPhase2_DifferentMessages() {
  const keys = easyMake();
  const privateKeyPem = keys[0];
  const message1 = "message number 1";
  const message2 = "message number 2";
  const signature1 = easySign(message1, privateKeyPem);
  const signature2 = easySign(message2, privateKeyPem);
  if (signature1 === signature2) {
    throw new Error("Different messages produced same signature");
  }
  console.log("✅ Test 2.3.2 PASSED");
}

function testPhase2_VerificationWorks() {
  const keys = easyMake();
  const privateKeyPem = keys[0];
  const publicKeyPem = keys[1];
  const message = "verification test for rfc 6979";
  const signature = easySign(message, privateKeyPem);
  const verified = easyVerify(message, signature, publicKeyPem);
  if (!verified) {
    throw new Error("Signature verification failed");
  }
  const signature2 = easySign(message, privateKeyPem);
  const verified2 = easyVerify(message, signature2, publicKeyPem);
  if (!verified2) {
    throw new Error("Second signature verification failed");
  }
  if (signature !== signature2) {
    throw new Error("Signatures differ for same input");
  }
  console.log("✅ Test 2.3.3 PASSED");
}

function runAllPhase2Tests() {
  console.log("PHASE 2 TESTS:");
  try {
    testPhase2_RFC6979Determinism();
    testPhase2_DifferentMessages();
    testPhase2_VerificationWorks();
    console.log("✅ ALL PHASE 2 TESTS PASSED (3/3)");
    return true;
  } catch (e) {
    console.log("❌ PHASE 2 TEST FAILED: " + e.message);
    throw e;
  }
}

// PHASE 3 TESTS: verify() must reject bad input, not accept or throw on it

function testPhase3_RejectsOutOfRangeRS() {
  const keys = easyMake();
  const publicKey = PublicKey.fromPem(keys[1]);
  const N = Curve.secp256k1.N;
  const message = "range check message";
  const good = sign(message, PrivateKey.fromPem(keys[0]));
  const badValues = [BigInt(0), N];
  for (let i = 0; i < badValues.length; i++) {
    if (verify(message, new Signature(badValues[i], good.s), publicKey)) {
      throw new Error(`verify accepted out-of-range r=${badValues[i]}`);
    }
    if (verify(message, new Signature(good.r, badValues[i]), publicKey)) {
      throw new Error(`verify accepted out-of-range s=${badValues[i]}`);
    }
  }
  console.log("✅ Test 3.1 PASSED");
}

function testPhase3_RejectsMalformedSignature() {
  const keys = easyMake();
  const message = "malformed signature message";
  const malformed = ["", "not-base64!!!", "AAAA", Utilities.base64Encode([0x02, 0x01, 0x01])];
  for (let i = 0; i < malformed.length; i++) {
    let result;
    try {
      result = easyVerify(message, malformed[i], keys[1]);
    } catch (e) {
      throw new Error(`easyVerify threw instead of returning false: ${e.message}`);
    }
    if (result !== false) {
      throw new Error(`easyVerify did not reject malformed input: ${malformed[i]}`);
    }
  }
  console.log("✅ Test 3.2 PASSED");
}

function testPhase3_RejectsForgedInfinity() {
  const keys = easyMake();
  const privateKey = PrivateKey.fromPem(keys[0]);
  const publicKey = PublicKey.fromPem(keys[1]);
  const N = publicKey.curve.N;
  const message = "forged infinity message";
  // With s = 1 and r = -h * d^-1 mod N, verify computes u1 = -u2, so
  // u1 + u2 is the point at infinity. verify() must return false, not throw.
  const h = BinaryAscii.numberFromHex(hash(message));
  const r = Integer.modulo(-h * EcdsaMath.inv(privateKey.secret, N), N);
  const s = BigInt(1);
  if (r < BigInt(1) || r >= N) {
    throw new Error("could not craft an in-range forged r");
  }
  let result;
  try {
    result = verify(message, new Signature(r, s), publicKey);
  } catch (e) {
    throw new Error(`verify threw on forged point-at-infinity signature: ${e.message}`);
  }
  if (result !== false) {
    throw new Error("verify accepted a forged point-at-infinity signature");
  }
  console.log("✅ Test 3.3 PASSED");
}

function runAllPhase3Tests() {
  console.log("PHASE 3 TESTS:");
  try {
    testPhase3_RejectsOutOfRangeRS();
    testPhase3_RejectsMalformedSignature();
    testPhase3_RejectsForgedInfinity();
    console.log("✅ ALL PHASE 3 TESTS PASSED (3/3)");
    return true;
  } catch (e) {
    console.log("❌ PHASE 3 TEST FAILED: " + e.message);
    throw e;
  }
}

function runAllTests() {
  console.log("RUNNING ALL TESTS:");
  try {
    runAllPhase1Tests();
    runAllPhase2Tests();
    runAllPhase3Tests();
    console.log("✅ ALL TESTS PASSED (10/10)");
    return true;
  } catch (e) {
    console.log("❌ TESTS FAILED: " + e.message);
    throw e;
  }
}


// P-256 and P-384 TESTS. Fixtures are OpenSSL output, embedded as literals (DER as base64).

const fixtures = {
  message: "{\n\t\"transaction\": {\n\t\t\"amount\": 50000,\n\t\t\"receiver\": \"\",\n\t\t\"description\": \"Sample transfer between workspaces\",\n\t\t\"externalId\": \"123456\",\n\t\t\"tags\": [\"john\", \"smith\"]\n\t}\n}",
  privateKeyPem: [
    "-----BEGIN EC PARAMETERS-----",
    "BgUrgQQAIg==",
    "-----END EC PARAMETERS-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "MIGkAgEBBDCls/3t9pmiYp1TqP81egol4OBnwSjazAzB2vyfCgbzGdNSDPw5h4tJ",
    "Of9eVBAKWiygBwYFK4EEACKhZANiAASh5ALkGL1lzFbelO1HPBH08++KdAe7zxS/",
    "h4Nduc7qUK/E0ZF8H8XCVG6JbBx+CGwVV3oMc86InDigaj8j6N1ugQ6Y6gAI0+HP",
    "MZoQ9vH+wR2dYU2Mz3dlmR3jwhSbLfk=",
    "-----END EC PRIVATE KEY-----",
  ].join("\n") + "\n",
  publicKeyPem: [
    "-----BEGIN PUBLIC KEY-----",
    "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEoeQC5Bi9ZcxW3pTtRzwR9PPvinQHu88U",
    "v4eDXbnO6lCvxNGRfB/FwlRuiWwcfghsFVd6DHPOiJw4oGo/I+jdboEOmOoACNPh",
    "zzGaEPbx/sEdnWFNjM93ZZkd48IUmy35",
    "-----END PUBLIC KEY-----",
  ].join("\n") + "\n",
  signatureBase64: "MGYCMQC16DkWNRZJGoCivdYcBj+mbUjBh/65r+qBYuymy6DumwrWM7HjFvDTpMQNqioMR5MCMQCcXtu7JG7FGXUJy3oxJ0vrfWLW4XCWwecJ5tmggC3Uq5TU9jGG/yvBq5bFHtcboBg=",
  signatureBase64Len101: "MGMCMFs/8qYSflngtKMDJtkLqNOol0zgyt+43S5f016FQGSXkK8bCUJpHjGQ322XBQa7TAIvfAeoqd2xjSWFVGhhZJSUs/PZi3C3u92Zo87BZYx/JDMdS9TZ3NnHPPsE4lbPzDo=",
  signatureBase64Len102: "MGQCMGcBug/PJprKxyTG5XLB1sfdXwnmXA8NXzaz3IqYwB8An8pplukJSkAWcuAbg+DyVAIwYhdeBBBGaoTN5XF4I3JBcABTynU5gZBZiDLEbgYPbkYcC5CLVNQkp5nJcIhUyoyH",
  signatureBase64Len103: "MGUCMGS7V7gmGNeQFlBQn0/c9lfUuM01aHrDlqXQp5k6jTOTEvUyOrp4Gg8lksi8eF+4lAIxALFoiKM9FiUboIdWvUHrr5aTjibqsSIPN/qW7jq1wGAnwuVqvenAjy98Qnyw4+Wong==",
  secp256k1SignatureBase64: "MEUCIDikzsVncmseP3L+9PRUFFKzcP7dfHCXe9HTFoYfe4RBAiEA+9AW5nbvNuXMRZjxVeCmBMeEfojHwlAEdIPw7ayCmwU=",
  p256PrivateKeyPem: [
    "-----BEGIN EC PARAMETERS-----",
    "BggqhkjOPQMBBw==",
    "-----END EC PARAMETERS-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "MHcCAQEEIIluykvunvvpgm7ZVSlO1BskWjARA3r2BOuBVbTwpDVNoAoGCCqGSM49",
    "AwEHoUQDQgAEfsflhuF0WbwbQuudG/8puml1ebiM3tESlmePAitkQZ/trNtpFerX",
    "3vgAgUG/KT2zbbRaXrkZAPr1nr6swZRzcw==",
    "-----END EC PRIVATE KEY-----",
  ].join("\n") + "\n",
  p256PublicKeyPem: [
    "-----BEGIN PUBLIC KEY-----",
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfsflhuF0WbwbQuudG/8puml1ebiM",
    "3tESlmePAitkQZ/trNtpFerX3vgAgUG/KT2zbbRaXrkZAPr1nr6swZRzcw==",
    "-----END PUBLIC KEY-----",
  ].join("\n") + "\n",
  p256SignatureBase64: "MEUCIQCRPevWokQJAUO2b1UXsZlQW6wnmJBlfVuCNnjSIxiB9wIgabdifKcByDK9cvgMYUfQfbsPkJfXE9hblGSp+Gf3DUE=",
};

// RFC 6979 A.2.6 (P-384 / SHA-384)
const rfc6979P384 = {
  x: BigInt("0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5"),
  ux: BigInt("0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13"),
  uy: BigInt("0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720"),
  sample: {
    r: BigInt("0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46"),
    s: BigInt("0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8"),
  },
  test: {
    r: BigInt("0x8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB"),
    s: BigInt("0xDDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5"),
  },
};

function _digestHex(algorithm, message) {
  return Utilities.computeDigest(algorithm, message).map(function(b) {
    return ("0" + (b & 0xFF).toString(16)).slice(-2);
  }).join("");
}

function _expectTrue(name, condition) {
  console.log(name + ": " + (condition === true));
  if (condition !== true) {
    throw new Error("check failed: " + name);
  }
}

function _expectThrows(name, pattern, fn) {
  let message = null;
  try {
    fn();
  } catch (e) {
    message = e.message;
  }
  _expectTrue(name, message !== null && pattern.test(message));
}

function _bitLength(number) {
  return number.toString(2).length;
}

function testP384() {
  const f = fixtures;
  const curve = Curve.secp384r1;
  const key = PrivateKey.fromPem(f.privateKeyPem);
  const publicKey = PublicKey.fromPem(f.publicKeyPem);
  const sigOf = function(base64) { return Signature.fromBase64(base64); };

  // S1: OpenSSL signature (high-s), default hash
  _expectTrue("S1 openssl signature verifies", verify(f.message, sigOf(f.signatureBase64), publicKey));

  // S3: private key PEM with EC PARAMETERS block, 167-byte DER with long-form length
  const der = key.toDer();
  _expectTrue("S3 curve is secp384r1", key.curve.name === "secp384r1");
  _expectTrue("S3 der is 167 bytes", der.length === 167);
  _expectTrue("S3 der starts 0x30 0x81", der.charCodeAt(0) === 0x30 && der.charCodeAt(1) === 0x81);
  _expectTrue("S3 der equals the OpenSSL der", der === Der.fromPem(f.privateKeyPem.split("-----BEGIN EC PRIVATE KEY-----")[1]));
  _expectTrue("S3 pem round trip keeps secret", PrivateKey.fromPem(key.toPem()).secret === key.secret);

  // S4: derived public key
  const derived = key.publicKey();
  _expectTrue("S4 derived point equals PEM point", derived.point.x === publicKey.point.x && derived.point.y === publicKey.point.y);
  _expectTrue("S4 public pem round trip", PublicKey.fromPem(derived.toPem()).toPem() === derived.toPem());

  // S5: round-trip (this port does not normalize to low-s, so no low-s assertion)
  const signature = sign(f.message, key);
  _expectTrue("S5 round trip verifies", verify(f.message, signature, publicKey));
  _expectTrue("S5 changed message fails", verify(f.message + "x", signature, publicKey) === false);

  // S16: nonce and key width. k' = s^-1 (z + r d) mod N is the nonce, or N - k where s was
  // normalized; this port does not normalize, so min() covers both anyway.
  const N = curve.N;
  for (let i = 0; i < 16; i++) {
    const message = "nonce width " + i;
    const sig = sign(message, key);
    const z = BinaryAscii.numberFromHex(hash(message, curve));
    const k = Integer.modulo(EcdsaMath.inv(sig.s, N) * (z + sig.r * key.secret), N);
    const bits = Math.min(_bitLength(k), _bitLength(N - k));
    _expectTrue("S16 nonce " + i + " has >= 320 bits (" + bits + ")", bits >= 320);
  }
  let wide = 0;
  for (let i = 0; i < 16; i++) {
    const secret = new PrivateKey(curve).secret;
    if (secret < BigInt(1) || secret >= N) {
      throw new Error("generated secret out of range");
    }
    if (_bitLength(secret) > 256) {
      wide++;
    }
  }
  _expectTrue("S16 a generated P-384 secret has more than 256 bits (" + wide + "/16)", wide >= 1);

  // S6: the default hash is SHA-384 for secp384r1 and SHA-256 for the other curves.
  // sign() and verify() take no hash argument, so the digest is checked directly.
  const sha384Hex = _digestHex(Utilities.DigestAlgorithm.SHA_384, f.message);
  const sha256Hex = _digestHex(Utilities.DigestAlgorithm.SHA_256, f.message);
  _expectTrue("S6 secp384r1 hash is SHA-384", hash(f.message, curve) === sha384Hex);
  _expectTrue("S6 secp256k1 hash is SHA-256", hash(f.message, Curve.secp256k1) === sha256Hex);
  _expectTrue("S6 prime256v1 hash is SHA-256", hash(f.message, Curve.prime256v1) === sha256Hex);
  _expectTrue("S6 no curve hash is SHA-256", hash(f.message) === sha256Hex);

  // S8: RFC 6979 A.2.6. The library's deterministic signature must equal the RFC vector,
  // which proves the nonce HMAC is HMAC-SHA-384.
  const rfcKey = new PrivateKey(curve, rfc6979P384.x);
  const rfcPublic = rfcKey.publicKey();
  _expectTrue("S8 RFC public point", rfcPublic.point.x === rfc6979P384.ux && rfcPublic.point.y === rfc6979P384.uy);
  ["sample", "test"].forEach(function(name) {
    const vector = rfc6979P384[name];
    _expectTrue("S8 " + name + " verifies", verify(name, new Signature(vector.r, vector.s), rfcPublic));
    _expectTrue("S8 " + name + " s+1 fails", verify(name, new Signature(vector.r, vector.s + BigInt(1)), rfcPublic) === false);
    const produced = sign(name, rfcKey);
    _expectTrue("S8 " + name + " signing reproduces the vector", produced.r === vector.r && produced.s === vector.s);
  });

  // S8b: RFC 6979 A.2.6 "With SHA-256" on P-384. A curve with no OID defaults to SHA-256, whose
  // 256-bit hash is narrower than the order, so this pins the multi-block nonce path (step h).
  // Values cross-checked with OpenSSL (pkeyutl -sign -rawin -digest sha256 -pkeyopt nonce-type:1).
  // The library does not normalize to low-s, so s is compared as is.
  const sha256Vectors = {
    sample: {
      r: BigInt("0x21B13D1E013C7FA1392D03C5F99AF8B30C570C6F98D4EA8E354B63A21D3DAA33BDE1E888E63355D92FA2B3C36D8FB2CD"),
      s: BigInt("0xF3AA443FB107745BF4BD77CB3891674632068A10CA67E3D45DB2266FA7D1FEEBEFDC63ECCD1AC42EC0CB8668A4FA0AB0"),
    },
    test: {
      r: BigInt("0x6D6DEFAC9AB64DABAFE36C6BF510352A4CC27001263638E5B16D9BB51D451559F918EEDAF2293BE5B475CC8F0188636B"),
      s: BigInt("0x2D46F3BECBCC523D5F1A1256BF0C9B024D879BA9E838144C8BA6BAEB4B53B47D51AB373F9845C0514EEFB14024787265"),
    },
  };
  const sha256Curve = new Curve.CurveFp(curve.A, curve.B, curve.P, curve.N, curve.G.x, curve.G.y, "secp384r1", null);
  const sha256RfcKey = new PrivateKey(sha256Curve, rfc6979P384.x);
  ["sample", "test"].forEach(function(name) {
    const vector = sha256Vectors[name];
    const produced = sign(name, sha256RfcKey);
    _expectTrue("S8b " + name + " SHA-256 signing reproduces the vector", produced.r === vector.r && produced.s === vector.s);
    _expectTrue("S8b " + name + " SHA-256 vector verifies", verify(name, new Signature(vector.r, vector.s), sha256RfcKey.publicKey()));
  });

  // S10: cross-curve verify never throws and returns false
  const k1Public = new PrivateKey().publicKey();
  const neverThrows = function(name, message, sig, pub) {
    let result = null;
    try {
      result = verify(message, sig, pub);
    } catch (e) {
      result = "threw " + e.message;
    }
    _expectTrue(name, result === false);
  };
  neverThrows("S10a P-384 signature, secp256k1 key", f.message, sigOf(f.signatureBase64), k1Public);
  neverThrows("S10b secp256k1 signature, P-384 key", f.message, sigOf(f.secp256k1SignatureBase64), publicKey);
  neverThrows("S10c prime256v1 signature, P-384 key", f.message, sigOf(f.p256SignatureBase64), publicKey);

  // S11: out of range
  const good = sigOf(f.signatureBase64);
  _expectTrue("S11 r = 0", verify(f.message, new Signature(BigInt(0), good.s), publicKey) === false);
  _expectTrue("S11 s = 0", verify(f.message, new Signature(good.r, BigInt(0)), publicKey) === false);
  _expectTrue("S11 r = N", verify(f.message, new Signature(curve.N, good.s), publicKey) === false);
  _expectTrue("S11 s = N", verify(f.message, new Signature(good.r, curve.N), publicKey) === false);

  // S12: invalid points
  const pointString = function(x, y) {
    return BinaryAscii.stringFromNumber(x, curve.length()) + BinaryAscii.stringFromNumber(y, curve.length());
  };
  _expectThrows("S12a point (Gx, Gy + 1) rejected", /is not valid for curve secp384r1/, function() {
    PublicKey.fromString(pointString(curve.G.x, curve.G.y + BigInt(1)), curve, true);
  });
  const wrongOidDer = Der.encodeSequence(
    Der.encodeSequence(Der.encodeOid([1, 2, 840, 10045, 2, 1]), Der.encodeOid(Curve.secp256k1.oid())),
    Der.encodeBitstring("\x00\x04" + publicKey.toString())
  );
  _expectThrows("S12b P-384 point under the secp256k1 OID rejected", /is not valid for curve secp256k1/, function() {
    PublicKey.fromPem(Der.toPem(wrongOidDer, "PUBLIC KEY"));
  });

  // S13: DER length classes
  [f.signatureBase64, f.signatureBase64Len101, f.signatureBase64Len102, f.signatureBase64Len103].forEach(function(b64, i) {
    const derString = Base64.decode(b64);
    _expectTrue("S13 #" + i + " verifies", verify(f.message, Signature.fromDer(derString), publicKey));
    _expectTrue("S13 #" + i + " der round trip", Signature.fromDer(derString).toDer() === derString);
  });

  // S15: existing curves keep their default hash and their signatures. The pinned secp256k1
  // signature was produced by the code before this change.
  const k1Key = new PrivateKey(Curve.secp256k1, BigInt("0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"));
  _expectTrue(
    "S15 secp256k1 signature unchanged",
    sign("pin message", k1Key).toBase64() === "MEQCIB3Hvw3ENg1QqAjCB8Lh2Kz22fYKRmC5oKCJ4fwOzGlqAiBvv8xgZuvK0rebacGKW3LGHaMrOLdPuuxMJIn7GgCEzw=="
  );
  const k1Generated = new PrivateKey();
  _expectTrue("S15 new keys default to secp256k1", k1Generated.curve.name === "secp256k1");
  _expectTrue("S15 secp256k1 round trip", verify("m", sign("m", k1Generated), k1Generated.publicKey()));

  // S17: this port signs with RFC 6979 only (no added entropy), so the same message and key
  // give the same signature; the existing test suite asserts this too.
  _expectTrue("S17 deterministic signatures", sign(f.message, key).toBase64() === sign(f.message, key).toBase64());

  // S18: lookup (only the OID lookup exists in this library; there is no p384 alias or name lookup)
  _expectTrue("S18 OID lookup returns secp384r1", Curve.getByOid([1, 3, 132, 0, 34]) === Curve.secp384r1);
  _expectTrue("S18 OID lookup returns prime256v1", Curve.getByOid([1, 2, 840, 10045, 3, 1, 7]) === Curve.prime256v1);
  _expectTrue("S18 OID lookup returns secp256k1", Curve.getByOid([1, 3, 132, 0, 10]) === Curve.secp256k1);
  _expectThrows("S18 unknown OID rejected", /Unknown curve with oid 1,3,132,0,35/, function() {
    Curve.getByOid([1, 3, 132, 0, 35]);
  });

  testCallerBuiltCurves();
  testDerLengths();
}

// S20: the default hash is keyed on the OID value, not on the library's own curve objects.
// The curves below are built by hand and never added to Curve.supportedCurves.
function testCallerBuiltCurves() {
  const message = fixtures.message;
  const secret = BigInt("0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
  const built = function(curve, oid) {
    return new Curve.CurveFp(curve.A, curve.B, curve.P, curve.N, curve.G.x, curve.G.y, curve.name, oid);
  };
  const sha384Hex = _digestHex(Utilities.DigestAlgorithm.SHA_384, message);

  // S20a: fresh secp384r1 curve with the OID, SHA-384
  const fresh = built(Curve.secp384r1, [1, 3, 132, 0, 34]);
  _expectTrue("S20a fresh curve is not the built-in one", fresh !== Curve.secp384r1 && Curve.supportedCurves.indexOf(fresh) === -1);
  _expectTrue("S20a fresh curve hashes with SHA-384", hash(message, fresh) === sha384Hex);
  const freshKey = new PrivateKey(fresh, secret);
  const freshSignature = sign(message, freshKey);
  _expectTrue("S20a default verify accepts it", verify(message, freshSignature, freshKey.publicKey()));
  const builtInSignature = sign(message, new PrivateKey(Curve.secp384r1, secret));
  _expectTrue(
    "S20a equals the built-in SHA-384 signature",
    freshSignature.r === builtInSignature.r && freshSignature.s === builtInSignature.s
  );
  const noOidP384 = built(Curve.secp384r1, null);
  const sha256Signature = sign(message, new PrivateKey(noOidP384, secret));
  _expectTrue(
    "S20a differs from a SHA-256 signature",
    sha256Signature.r !== freshSignature.r || sha256Signature.s !== freshSignature.s
  );

  // F4: a signature made with the other digest must fail verify on the same point
  _expectTrue(
    "S20a SHA-256 signature fails on the SHA-384 curve",
    verify(message, sha256Signature, freshKey.publicKey()) === false
  );
  _expectTrue(
    "S20a SHA-384 signature fails on the no-OID curve",
    verify(message, freshSignature, new PrivateKey(noOidP384, secret).publicKey()) === false
  );

  // S16b: a P-384 curve whose default hash is SHA-256 still draws nonces of the order's width
  // (RFC 6979 step h concatenates HMAC blocks). k' = s^-1 (z + r d) mod N, or N - k.
  const noOidKey = new PrivateKey(noOidP384, secret);
  for (let i = 0; i < 16; i++) {
    const nonceMessage = "narrow hash nonce " + i;
    const sig = sign(nonceMessage, noOidKey);
    const z = BinaryAscii.numberFromHex(hash(nonceMessage, noOidP384));
    const k = Integer.modulo(EcdsaMath.inv(sig.s, noOidP384.N) * (z + sig.r * secret), noOidP384.N);
    const bits = Math.min(_bitLength(k), _bitLength(noOidP384.N - k));
    _expectTrue("S16b nonce " + i + " has >= 320 bits (" + bits + ")", bits >= 320);
  }

  // A truthy non-array OID must not throw; it hashes with SHA-256 like any unknown OID
  const stringOid = built(Curve.secp384r1, "1.3.132.0.34");
  const stringOidKey = new PrivateKey(stringOid, secret);
  let stringOidResult = null;
  try {
    stringOidResult = verify(message, sign(message, stringOidKey), stringOidKey.publicKey());
  } catch (e) {
    stringOidResult = "threw " + e.message;
  }
  _expectTrue("S20 string OID signs and verifies", stringOidResult === true);
  _expectTrue("S20 string OID hashes with SHA-256", hash(message, stringOid) === _digestHex(Utilities.DigestAlgorithm.SHA_256, message));
  _expectThrows("S20 registered no-OID curve keeps the Unknown curve error", /Unknown curve with oid 1,3,132,0,35/, function() {
    Curve.supportedCurves.push(built(Curve.secp256k1, null));
    try {
      Curve.getByOid([1, 3, 132, 0, 35]);
    } finally {
      Curve.supportedCurves.pop();
    }
  });

  // S20b: secp256k1 parameters and no OID: SHA-256, never throws
  [null, undefined].forEach(function(oid) {
    const noOid = built(Curve.secp256k1, oid);
    const noOidKey = new PrivateKey(noOid, secret);
    let signature = null;
    let verified = null;
    try {
      signature = sign(message, noOidKey);
      verified = verify(message, signature, noOidKey.publicKey());
    } catch (e) {
      verified = "threw " + e.message;
    }
    _expectTrue("S20b oid " + oid + " signs and verifies", verified === true);
    const k1Signature = sign(message, new PrivateKey(Curve.secp256k1, secret));
    _expectTrue("S20b oid " + oid + " matches the SHA-256 secp256k1 signature", signature.r === k1Signature.r && signature.s === k1Signature.s);
  });
}

function testDerLengths() {
  _expectTrue("DER length 127 is short form", _encodeLength(127) === "\x7f");
  _expectTrue("DER length 128 uses 0x81", _encodeLength(128) === "\x81\x80");
  _expectTrue("DER length 255 uses 0x81", _encodeLength(255) === "\x81\xff");
  _expectTrue("DER length 256 uses 0x82 0x01 0x00", _encodeLength(256) === "\x82\x01\x00");
  _expectTrue("DER length 65535 uses 0x82", _encodeLength(65535) === "\x82\xff\xff");
}

function testP256() {
  const f = fixtures;
  const key = PrivateKey.fromPem(f.p256PrivateKeyPem);
  const publicKey = PublicKey.fromPem(f.p256PublicKeyPem);

  // S19
  _expectTrue("S19 curve is prime256v1", key.curve.name === "prime256v1");
  _expectTrue("S19 derived point equals PEM point", key.publicKey().point.x === publicKey.point.x && key.publicKey().point.y === publicKey.point.y);
  _expectTrue("S19 OpenSSL signature verifies", verify(f.message, Signature.fromBase64(f.p256SignatureBase64), publicKey));
  _expectTrue("S19 der equals the OpenSSL der", key.toDer() === Der.fromPem(f.p256PrivateKeyPem.split("-----BEGIN EC PRIVATE KEY-----")[1]));
  _expectTrue("S19 pem round trip keeps secret", PrivateKey.fromPem(key.toPem()).secret === key.secret);
  const generated = new PrivateKey(Curve.prime256v1);
  _expectTrue("S19 new key signs and verifies", verify(f.message, sign(f.message, generated), generated.publicKey()));
  _expectTrue("S19 changed message fails", verify(f.message + "x", sign(f.message, generated), generated.publicKey()) === false);
}
