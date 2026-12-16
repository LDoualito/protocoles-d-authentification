const crypto = require('crypto')

// Chaîne aléatoire
function generateCodeVerifier () {
  return crypto.randomBytes(32).toString('base64url')
}

// Hash du code_verifier
function generateCodeChallenge (verifier) {
  return crypto
    .createHash('sha256')
    .update(verifier)
    .digest()
    .toString('base64url')
}

module.exports = {
  generateCodeVerifier,
  generateCodeChallenge,
  generateState: generateCodeVerifier, // anti-CSRF
  generateNonce: generateCodeVerifier // anti-rejeu
}
