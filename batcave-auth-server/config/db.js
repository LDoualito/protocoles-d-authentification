const path = require('path')
const Database = require('better-sqlite3')

const db = new Database(path.join(__dirname, '..', 'database.db'))

db.prepare(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    name TEXT NOT NULL
  )
`).run()

// Codes temporaires
db.prepare(`
  CREATE TABLE IF NOT EXISTS auth_codes (
    code TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    code_challenge TEXT NOT NULL,
    scope TEXT NOT NULL,
    nonce TEXT,
    expires_at INTEGER NOT NULL
  )
`).run()

module.exports = db
