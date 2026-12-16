const crypto = require('crypto')

// Vérifie la signature et l'expiration
function verifyJwt (token, secret) {
  const [header, payload, signature] = token.split('.')

  if (!header || !payload || !signature) {
    return null
  }

  // Recalcule la signature
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${header}.${payload}`)
    .digest()
  const received = Buffer.from(signature, 'base64url')

  if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) {
    return null
  }

  const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf-8'))

  // exp en secondes
  if (!data.exp || data.exp * 1000 < Date.now()) {
    return null
  }

  return data
}

// Lit l'en-tête Authorization: Bearer
function checkToken (req, res, next) {
  const header = req.headers.authorization

  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ message: 'Jeton d\'accès manquant' })
  }

  const payload = verifyJwt(header.slice('Bearer '.length), process.env.JWT_SECRET)

  if (!payload) {
    return res.status(401).json({ message: 'Jeton d\'accès invalide ou expiré' })
  }

  req.user = payload
  next()
}

// Vérifie le droit demandé
function checkScope (requiredScope) {
  return (req, res, next) => {
    if (!req.user.scope.split(' ').includes(requiredScope)) {
      return res.status(403).json({ message: `Accès refusé : droit ${requiredScope} requis` })
    }

    next()
  }
}

module.exports = { checkToken, checkScope }
