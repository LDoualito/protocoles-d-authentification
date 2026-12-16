const db = require('../config/db')

// Enregistre une connexion en cours
function saveOAuthSession (state, provider, codeVerifier, nonce) {
  // Supprime les connexions abandonnées
  db.prepare(`
    DELETE FROM oauth_sessions WHERE created_at < datetime('now', '-10 minutes')
  `).run()

  const statement = db.prepare(`
    INSERT INTO oauth_sessions (state, provider, code_verifier, nonce)
    VALUES (?, ?, ?, ?)
  `)
  return statement.run(state, provider, codeVerifier, nonce)
}

// Valable 10 minutes
function getOAuthSession (state, provider) {
  const statement = db.prepare(`
    SELECT code_verifier, nonce FROM oauth_sessions
    WHERE state = ? AND provider = ?
    AND created_at >= datetime('now', '-10 minutes')
  `)
  return statement.get(state, provider)
}

// Usage unique
function deleteOAuthSession (state) {
  const statement = db.prepare('DELETE FROM oauth_sessions WHERE state = ?')
  return statement.run(state)
}

// Crée ou met à jour l'utilisateur
function upsertUser (provider, userProfile) {
  const statement = db.prepare(`
    INSERT INTO users (provider, id, email, name)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(provider, id) DO UPDATE SET
      name = excluded.name,
      email = excluded.email
  `)
  return statement.run(
    provider,
    String(userProfile.id), // GitHub renvoie un nombre
    userProfile.email || null,
    userProfile.name
  )
}

module.exports = {
  saveOAuthSession,
  getOAuthSession,
  deleteOAuthSession,
  upsertUser
}
