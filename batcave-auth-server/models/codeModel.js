const db = require('../config/db')

const CODE_TTL = 60 * 1000 // 1 minute

function saveCode (code, userId, codeChallenge, scope, nonce) {
  // Supprime les codes expirés
  db.prepare('DELETE FROM auth_codes WHERE expires_at < ?').run(Date.now())

  const statement = db.prepare(`
    INSERT INTO auth_codes (code, user_id, code_challenge, scope, nonce, expires_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `)
  return statement.run(code, userId, codeChallenge, scope, nonce, Date.now() + CODE_TTL)
}

// Usage unique : lu puis supprimé
function consumeCode (code) {
  const row = db.prepare('SELECT * FROM auth_codes WHERE code = ?').get(code)
  db.prepare('DELETE FROM auth_codes WHERE code = ?').run(code)

  if (!row || row.expires_at < Date.now()) {
    return undefined
  }

  return row
}

module.exports = { saveCode, consumeCode }
