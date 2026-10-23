// Ce fichier ouvre la base SQLite et crée les tables.
// Il est importé par les autres fichiers, qui partagent donc la même connexion.

const path = require('path');
const Database = require('better-sqlite3');

const db = new Database(path.join(__dirname, '..', 'database.db'));

// Sans cette option, SQLite ignore les clés étrangères (et donc ON DELETE CASCADE)
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'USER'
  )
`);

// Un refreshToken par appareil connecté. On stocke son empreinte SHA-256 et non
// le jeton lui-même : une fuite de la base ne donne aucun jeton utilisable.
// family_id : challenge 1, identifie une connexion ; tous les jetons issus de ses rotations le partagent.
// used : challenge 1, le jeton a déjà servi à un /refresh (rotation).
// is_2fa_verified : challenge 2, l'appareil a validé le code d'Alfred.
db.exec(`
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    family_id TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    is_2fa_verified INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`);

// Challenge 2 : code envoyé par Alfred, un seul en cours par utilisateur
db.exec(`
  CREATE TABLE IF NOT EXISTS codes_2fa (
    user_id INTEGER PRIMARY KEY,
    code TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`);

module.exports = { db };
