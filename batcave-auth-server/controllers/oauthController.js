const bcrypt = require('bcrypt')
const cryptoService = require('../services/cryptoService')
const { createJwt } = require('../services/jwtService')
const userModel = require('../models/userModel')
const codeModel = require('../models/codeModel')
const { buildCallbackUrl } = require('../middlewares/checkAuthorizeParams')
const renderLoginPage = require('../views/loginPage')

const TOKEN_TTL = 15 * 60 // 15 minutes
const ALLOWED_SCOPES = ['openid', 'profile', 'email', 'missions:read']

// Bouton "Annuler"
function getCancelUrl (req) {
  return buildCallbackUrl({ error: 'access_denied', state: req.query.state })
}

// GET /authorize
function showLogin (req, res) {
  res.send(renderLoginPage(getCancelUrl(req)))
}

// POST /authorize
async function login (req, res) {
  const { email, password } = req.body || {}

  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).send(renderLoginPage(getCancelUrl(req), 'Email et mot de passe requis'))
  }

  const user = userModel.findByEmail(email)

  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).send(renderLoginPage(getCancelUrl(req), 'Identifiants invalides'))
  }

  // Garde seulement les droits connus
  const requestedScopes = String(req.query.scope).split(' ')
  const scope = ALLOWED_SCOPES.filter(name => requestedScopes.includes(name)).join(' ')

  const nonce = req.query.nonce ? String(req.query.nonce) : null
  const code = cryptoService.generateCode()
  codeModel.saveCode(code, user.id, req.query.code_challenge, scope, nonce)

  res.redirect(buildCallbackUrl({ code, state: req.query.state }))
}

// POST /token
function exchangeCode (req, res) {
  const body = req.body || {}

  // Pas de cache pour les jetons
  res.set('Cache-Control', 'no-store')

  // Vérifie le client
  if (body.client_id !== process.env.CLIENT_ID ||
      !cryptoService.safeEqual(body.client_secret, process.env.CLIENT_SECRET)) {
    return res.status(401).json({ error: 'invalid_client' })
  }

  if (body.grant_type !== 'authorization_code') {
    return res.status(400).json({ error: 'unsupported_grant_type' })
  }

  if (typeof body.code !== 'string' || typeof body.code_verifier !== 'string') {
    return res.status(400).json({ error: 'invalid_request' })
  }

  // Vérifie le code
  const authCode = codeModel.consumeCode(body.code)

  if (!authCode || body.redirect_uri !== process.env.CLIENT_REDIRECT_URI) {
    return res.status(400).json({ error: 'invalid_grant' })
  }

  // Vérifie PKCE
  const codeChallenge = cryptoService.generateCodeChallenge(body.code_verifier)

  if (!cryptoService.safeEqual(codeChallenge, authCode.code_challenge)) {
    return res.status(400).json({ error: 'invalid_grant' })
  }

  const user = userModel.findById(authCode.user_id)

  // Jeton d'accès (port 5000)
  const tokens = {
    access_token: createJwt({
      iss: process.env.ISSUER,
      sub: String(user.id),
      scope: authCode.scope
    }, process.env.JWT_SECRET, TOKEN_TTL),
    token_type: 'Bearer',
    expires_in: TOKEN_TTL,
    scope: authCode.scope
  }

  // Jeton d'identité (OpenID Connect), signé avec une autre clé
  if (authCode.scope.split(' ').includes('openid')) {
    tokens.id_token = createJwt({
      iss: process.env.ISSUER,
      sub: String(user.id),
      aud: process.env.CLIENT_ID,
      nonce: authCode.nonce,
      email: user.email,
      name: user.name
    }, process.env.CLIENT_SECRET, TOKEN_TTL)
  }

  res.json(tokens)
}

module.exports = { showLogin, login, exchangeCode }
