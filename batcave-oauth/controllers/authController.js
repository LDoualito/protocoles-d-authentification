const providers = require('../config/providers')
const cryptoService = require('../services/cryptoService')
const oauthService = require('../services/oauthService')
const userModel = require('../models/userModel')
const escapeHtml = require('../utils/escapeHtml')

// Redirige vers le fournisseur
function redirectToProvider (req, res) {
  const provider = req.params.provider

  const state = cryptoService.generateState()
  const nonce = cryptoService.generateNonce()
  const codeVerifier = cryptoService.generateCodeVerifier()
  const codeChallenge = cryptoService.generateCodeChallenge(codeVerifier)

  userModel.saveOAuthSession(state, provider, codeVerifier, nonce)

  // Lie le state à ce navigateur (anti-CSRF)
  req.session.oauthState = state

  res.redirect(oauthService.getAuthUrl(provider, state, codeChallenge, nonce))
}

// Retour du fournisseur
async function handleCallback (req, res) {
  const provider = req.params.provider
  const { code, state, error } = req.query

  // Bouton "Annuler"
  if (error) {
    const reason = error === 'access_denied' ? 'access_denied' : 'provider_error'
    return res.redirect(`/error.html?reason=${reason}`)
  }

  // Vérifie le state
  if (!state || state !== req.session.oauthState) {
    return res.redirect('/error.html?reason=invalid_state')
  }

  const oauthSession = userModel.getOAuthSession(state, provider)

  // Usage unique (anti-rejeu)
  userModel.deleteOAuthSession(state)
  delete req.session.oauthState

  if (!oauthSession) {
    return res.redirect('/error.html?reason=invalid_state')
  }

  try {
    const tokens = await oauthService.exchangeCodeForTokens(
      provider,
      code,
      oauthSession.code_verifier
    )

    const userProfile = await oauthService.getUserProfile(
      provider,
      tokens,
      oauthSession.nonce
    )
    userModel.upsertUser(provider, userProfile)

    // Nouvel identifiant (fixation de session)
    req.session.regenerate(err => {
      if (err) {
        console.error(err)
        return res.redirect('/error.html?reason=server_error')
      }

      req.session.user = { ...userProfile, provider }

      // Seul le jeton de Bat-Auth resservira (port 5000)
      if (provider === 'batauth') {
        req.session.accessToken = tokens.access_token
      }

      res.redirect('/api/auth/dashboard')
    })
  } catch (error) {
    console.error(error)
    res.redirect('/error.html?reason=server_error')
  }
}

// Page protégée
function showDashboard (req, res) {
  const user = req.session.user

  // Seulement avec Bat-Auth
  const missionsLink = req.session.accessToken
    ? '<a class="btn btn-primary" href="/missions">Voir les missions</a>'
    : ''

  res.send(`
    <!DOCTYPE html>
    <html lang="fr">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>Bat-Ordinateur</title>
      <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    </head>
    <body class="container py-5">
      <h1>Bienvenue, Justicier ${escapeHtml(user.name)}</h1>
      <p class="text-muted">
        Connecté avec ${escapeHtml(providers[user.provider].label)} ·
        Email : ${escapeHtml(user.email || 'non communiqué')}
      </p>
      ${missionsLink}
      <a class="btn btn-dark" href="/api/auth/logout">Se déconnecter</a>
    </body>
    </html>
  `)
}

// Déconnexion
function logout (req, res) {
  req.session.destroy(err => {
    if (err) {
      console.error(err)
      return res.redirect('/error.html?reason=server_error')
    }

    res.clearCookie('bat_multivers')
    res.redirect('/')
  })
}

module.exports = {
  redirectToProvider,
  handleCallback,
  showDashboard,
  logout
}
