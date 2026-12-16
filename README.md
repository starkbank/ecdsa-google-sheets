# ecdsa-google-sheets

Google Apps Script ECDSA library for the secp256k1, prime256v1 (P-256) and secp384r1 (P-384) curves with local CSPRNG and RFC 6979 deterministic nonces.

## Curves

| Curve | Also known as | OID | Default hash |
|---|---|---|---|
| secp256k1 | | 1.3.132.0.10 | SHA-256 |
| prime256v1 | P-256 | 1.2.840.10045.3.1.7 | SHA-256 |
| secp384r1 | P-384 | 1.3.132.0.34 | SHA-384 |

`sign` and `verify` take no hash argument: the hash, and the HMAC of the RFC 6979 nonce, follow the key's curve. New keys use secp256k1 unless you pass a curve: `new PrivateKey(Curve.secp384r1)`. Keys parsed from a PEM keep the curve they declare, and `Curve.getByOid(oid)` looks a curve up by OID.

The default hash is keyed on the curve's OID value, so a curve you build yourself with `new Curve.CurveFp(...)` follows it too: **a caller-built secp384r1 (OID 1.3.132.0.34) now signs and verifies with SHA-384** where earlier versions used SHA-256. A curve with no OID keeps SHA-256.

## Usage

### Generate Keys
```javascript
const keys = easyMake();
const privateKeyPem = keys[0];
const publicKeyPem = keys[1];
```

### Sign a Message
```javascript
const message = "Hello, world!";
const signature = easySign(message, privateKeyPem);
```
Messages are hashed as UTF-8, so non-ASCII text signs the same bytes as OpenSSL.

### Verify a Signature
```javascript
const isValid = easyVerify(message, signature, publicKeyPem);
console.log(isValid); // true or false
```

## Test Coverage

Run all tests:
```javascript
runAllTests(); // Executes 10 tests
```

Run specific suites:
```javascript
runAllPhase1Tests();  // CSPRNG validation (4 tests)
runAllPhase2Tests();  // RFC 6979 validation (3 tests)
runAllPhase3Tests();  // Negative / security cases (3 tests)
testP256();           // prime256v1: OpenSSL interop, keys, sign and verify
testP384();           // secp384r1: OpenSSL interop, RFC 6979 A.2.6, DER lengths, nonce and key width
```

Tests:
1. 100 unique random numbers in valid range
2. Uniform distribution of random numbers
3. Private key generation with CSPRNG
4. Backward compatibility
5. RFC 6979 determinism (same input = same signature)
6. Different messages produce different signatures
7. Signature verification works
8. verify rejects out-of-range r and s
9. verify rejects malformed signatures without throwing
10. verify rejects forged point-at-infinity signatures

## Architecture

```
sign(message, privateKey)
  ├─ hash(message, curve) → SHA-384 for secp384r1, SHA-256 otherwise
  ├─ Integer.secureRandomNonce(privateKey.secret, hash, curve)
  │  └─ RFC 6979 nonce, HMAC follows the hash
  └─ return Signature(r, s)

verify(message, signature, publicKey)
  ├─ reject if r or s not in [1, N)
  ├─ compute u1*G + u2*Q  (u1 = h*s⁻¹, u2 = r*s⁻¹ mod N)
  ├─ reject if the sum is the point at infinity
  └─ return (u1*G + u2*Q).x mod N == r
```

## Security Considerations

1. **Private Key Storage** — Keep PEM strings secure (treat as secrets)
2. **Message Integrity** — Verify message hasn't been modified before checking signature
3. **Nonce Determinism** — RFC 6979 eliminates nonce-reuse attacks
4. **Local Entropy** — All randomness is generated locally (no network exposure)

## License

See LICENSE file.
