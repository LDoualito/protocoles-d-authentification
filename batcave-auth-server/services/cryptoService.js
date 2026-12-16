const crypto = require('crypto')

// Code temporaire
function generateCode () {
  return crypto.randomBytes(32).toString('base64url')
}

// Même calcul que le client
function generateCodeChallenge (verifier) {
  return crypto
    .createHash('sha256')
    .update(verifier)
    .digest()
    .toString('base64url')
}

// Comparaison en temps constant
function safeEqual (a, b) {
  const bufferA = Buffer.from(String(a))
  const bufferB = Buffer.from(String(b))

  return bufferA.length === bufferB.length && crypto.timingSafeEqual(bufferA, bufferB)
}

module.exports = { generateCode, generateCodeChallenge, safeEqual }
