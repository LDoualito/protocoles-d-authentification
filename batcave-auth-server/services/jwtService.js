const crypto = require('crypto')

function toBase64Url (object) {
  return Buffer.from(JSON.stringify(object)).toString('base64url')
}

// JWT : header.payload.signature
function createJwt (payload, secret, expiresIn) {
  const now = Math.floor(Date.now() / 1000) // en secondes

  const header = toBase64Url({ alg: 'HS256', typ: 'JWT' })
  const body = toBase64Url({ ...payload, iat: now, exp: now + expiresIn })

  const signature = crypto
    .createHmac('sha256', secret)
    .update(`${header}.${body}`)
    .digest('base64url')

  return `${header}.${body}.${signature}`
}

module.exports = { createJwt }
