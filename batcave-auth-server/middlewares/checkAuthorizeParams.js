// Vérifie la demande du client
function checkAuthorizeParams (req, res, next) {
  const query = req.query

  // Client inconnu : pas de redirection
  if (query.client_id !== process.env.CLIENT_ID ||
      query.redirect_uri !== process.env.CLIENT_REDIRECT_URI) {
    return res.status(400).send('<h1>Application cliente inconnue</h1>')
  }

  // PKCE obligatoire
  if (query.response_type !== 'code' ||
      typeof query.code_challenge !== 'string' ||
      query.code_challenge_method !== 'S256') {
    return res.redirect(buildCallbackUrl({ error: 'invalid_request', state: query.state }))
  }

  next()
}

// URL de retour vers le client
function buildCallbackUrl (params) {
  const url = new URL(process.env.CLIENT_REDIRECT_URI)

  for (const name in params) {
    if (params[name]) {
      url.searchParams.append(name, params[name])
    }
  }

  return url.toString()
}

module.exports = { checkAuthorizeParams, buildCallbackUrl }
