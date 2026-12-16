const providers = require('../config/providers')

// Utilisateur connecté ?
function isAuthenticated (req, res, next) {
  if (!req.session.user) {
    return res.redirect('/')
  }

  next()
}

// Fournisseur connu et configuré ?
function checkProvider (req, res, next) {
  const name = req.params.provider

  if (!Object.hasOwn(providers, name)) {
    return res.redirect('/error.html?reason=unknown_provider')
  }

  if (!providers[name].clientId || !providers[name].clientSecret) {
    console.error(`${name} : client ID ou secret manquant dans le .env`)
    return res.redirect('/error.html?reason=not_configured')
  }

  next()
}

module.exports = { isAuthenticated, checkProvider }
