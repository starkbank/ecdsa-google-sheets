// Test fixtures: key pairs and signatures produced with OpenSSL, published only for the test
// suite and never used as credentials (DER as base64). Data only: no calls into other files.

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
  // "ação" as UTF-8 bytes, signed by OpenSSL (dgst -sha256 -sign) with the P-256 key above
  acaoMessage: "a\u00e7\u00e3o",
  acaoSignatureBase64: "MEYCIQDX0EEn7zqi5NSDCMm4D262LneBLwgH72mDdw9wieflHAIhAN5eLgfA645/k6303mk4yH8fQ2QweSFLypiUpccEt+Q4",
  // prime192v1 key (custom curve in the library), SHA-256 signature by OpenSSL: the 256-bit
  // hash is truncated to the 192-bit order
  p192Secret: "0x9e7b1545dd8d5a251ab71439896cdd2b318054773df7fef3",
  p192Message: "truncate me",
  p192SignatureBase64: "MDUCGAHUeMIG2sB3obEoBD5jC1zIODicS19sAQIZAPqxVjIoF5jFdDadtGVHHcPTbg+O2UxD2Q==",
};
