const path = require('path')
const Database = require('better-sqlite3')

const db = new Database(path.join(__dirname, '..', 'database.db'))

// Connexions en cours
db.prepare(`
  CREATE TABLE IF NOT EXISTS oauth_sessions (
    state TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    nonce TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`).run()

// Clé (provider, id) : le 12345 de GitHub n'est pas celui de Facebook
// Email non unique : même adresse possible chez Google et GitHub
db.prepare(`
  CREATE TABLE IF NOT EXISTS users (
    provider TEXT NOT NULL,
    id TEXT NOT NULL,
    email TEXT,
    name TEXT,
    PRIMARY KEY (provider, id)
  )
`).run()

module.exports = db
