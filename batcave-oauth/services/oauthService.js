const providers = require('../config/providers')

// Même adresse que dans la console du fournisseur
function getRedirectUri (providerName) {
  return `${process.env.BASE_URL}/api/auth/callback/${providerName}`
}

// URL de la page de consentement
function getAuthUrl (providerName, state, codeChallenge, nonce) {
  const provider = providers[providerName]

  const url = new URL(provider.authEndpoint)
  url.searchParams.append('client_id', provider.clientId)
  url.searchParams.append('redirect_uri', getRedirectUri(providerName))
  url.searchParams.append('response_type', 'code')
  url.searchParams.append('scope', provider.scope)
  url.searchParams.append('state', state)
  url.searchParams.append('code_challenge', codeChallenge)
  url.searchParams.append('code_challenge_method', 'S256')

  // Seulement avec OpenID Connect
  if (provider.issuer) {
    url.searchParams.append('nonce', nonce)
  }

  return url.toString()
}

// Échange le code contre les jetons
async function exchangeCodeForTokens (providerName, code, codeVerifier) {
  const provider = providers[providerName]

  const response = await fetch(provider.tokenEndpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json' // sinon GitHub ne répond pas en JSON
    },
    body: new URLSearchParams({
      client_id: provider.clientId,
      client_secret: provider.clientSecret,
      code: code,
      grant_type: 'authorization_code',
      redirect_uri: getRedirectUri(providerName),
      code_verifier: codeVerifier
    })
  })

  const data = await response.json()

  // GitHub peut renvoyer une erreur avec un statut 200
  if (!response.ok || data.error) {
    throw new Error(`Échange du code refusé : ${JSON.stringify(data.error)}`)
  }

  return data
}

// Lit le payload du jeton
function decodeIdToken (idToken) {
  const payloadBase64 = idToken.split('.')[1]
  return JSON.parse(Buffer.from(payloadBase64, 'base64url').toString('utf-8'))
}

// Vérifie le contenu du jeton d'identité
// Signature non vérifiée : il arrive directement du fournisseur en HTTPS
function checkIdToken (providerName, idToken, nonce) {
  const provider = providers[providerName]
  const payload = decodeIdToken(idToken)

  if (payload.iss !== provider.issuer) {
    throw new Error('Jeton d\'identité : mauvais émetteur (iss)')
  }
  if (payload.aud !== provider.clientId) {
    throw new Error('Jeton d\'identité : mauvais destinataire (aud)')
  }
  if (payload.exp * 1000 < Date.now()) { // exp en secondes
    throw new Error('Jeton d\'identité expiré (exp)')
  }
  if (payload.nonce !== nonce) {
    throw new Error('Jeton d\'identité : mauvais nonce')
  }

  return payload
}

// Appelle une API avec le jeton d'accès
async function fetchWithToken (url, accessToken) {
  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` }
  })

  if (!response.ok) {
    throw new Error(`Erreur ${response.status} sur ${url}`)
  }

  return response.json()
}

// Google et Bat-Auth : profil dans le jeton d'identité
function getOidcProfile (providerName, tokens, nonce) {
  const payload = checkIdToken(providerName, tokens.id_token, nonce)
  return { id: payload.sub, email: payload.email, name: payload.name }
}

async function getGithubProfile (tokens) {
  const url = providers.github.userinfoEndpoint
  const user = await fetchWithToken(url, tokens.access_token)

  // user.email est vide si l'adresse est privée
  const emails = await fetchWithToken(`${url}/emails`, tokens.access_token)
  const primary = emails.find(email => email.primary && email.verified)

  return {
    id: user.id,
    email: primary ? primary.email : null,
    name: user.name || user.login // nom facultatif
  }
}

async function getFacebookProfile (tokens, nonce) {
  checkIdToken('facebook', tokens.id_token, nonce)

  // L'email doit être demandé
  const url = `${providers.facebook.userinfoEndpoint}?fields=id,name,email`
  const user = await fetchWithToken(url, tokens.access_token)

  // L'email peut être absent
  return { id: user.id, email: user.email, name: user.name }
}

// Renvoie toujours { id, email, name }
async function getUserProfile (providerName, tokens, nonce) {
  if (providerName === 'github') {
    return getGithubProfile(tokens)
  }
  if (providerName === 'facebook') {
    return getFacebookProfile(tokens, nonce)
  }
  return getOidcProfile(providerName, tokens, nonce)
}

module.exports = {
  getAuthUrl,
  exchangeCodeForTokens,
  getUserProfile
}
