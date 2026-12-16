// Réglages des fournisseurs
//
// Étape 2 : limites de l'IA (Claude), corrigées avec la doc de Meta
// 1. URL obsolète : l'IA proposait Facebook en v21.0, la doc indique v27.0
//    https://developers.facebook.com/docs/graph-api/changelog
// 2. Paramètre oublié : le nonce, obligatoire chez Facebook avec PKCE
//    https://developers.facebook.com/docs/facebook-login/guides/advanced/oidc-token

const providers = {
  // OpenID Connect
  google: {
    label: 'Google',
    authEndpoint: process.env.GOOGLE_AUTH_ENDPOINT,
    tokenEndpoint: process.env.GOOGLE_TOKEN_ENDPOINT,
    clientId: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    issuer: 'https://accounts.google.com',
    scope: 'openid profile email'
  },

  // OAuth 2.0 seulement : pas de jeton d'identité
  github: {
    label: 'GitHub',
    authEndpoint: process.env.GITHUB_AUTH_ENDPOINT,
    tokenEndpoint: process.env.GITHUB_TOKEN_ENDPOINT,
    userinfoEndpoint: process.env.GITHUB_USERINFO_ENDPOINT,
    clientId: process.env.GITHUB_CLIENT_ID,
    clientSecret: process.env.GITHUB_CLIENT_SECRET,
    scope: 'read:user user:email'
  },

  // OpenID Connect, profil lu avec l'API Graph
  facebook: {
    label: 'Facebook',
    authEndpoint: process.env.FACEBOOK_AUTH_ENDPOINT,
    tokenEndpoint: process.env.FACEBOOK_TOKEN_ENDPOINT,
    userinfoEndpoint: process.env.FACEBOOK_USERINFO_ENDPOINT,
    clientId: process.env.FACEBOOK_CLIENT_ID,
    clientSecret: process.env.FACEBOOK_CLIENT_SECRET,
    issuer: 'https://www.facebook.com',
    scope: 'openid public_profile email'
  },

  // Bonus : notre serveur (port 4000)
  batauth: {
    label: 'Bat-Auth',
    authEndpoint: process.env.BATAUTH_AUTH_ENDPOINT,
    tokenEndpoint: process.env.BATAUTH_TOKEN_ENDPOINT,
    clientId: process.env.BATAUTH_CLIENT_ID,
    clientSecret: process.env.BATAUTH_CLIENT_SECRET,
    issuer: 'http://localhost:4000',
    scope: 'openid profile email missions:read'
  }
}

module.exports = providers
