// Ce fichier ouvre la base SQLite et crée les tables.
// Il est importé par les autres fichiers, qui partagent donc la même connexion.

const path = require('path');
const Database = require('better-sqlite3');

const db = new Database(path.join(__dirname, '..', 'database.db'));

// Sans cette option, SQLite ignore les clés étrangères (et donc ON DELETE CASCADE)
db.pragma('foreign_keys = ON');

// TP4 : two_factor_secret est la clé partagée avec le téléphone (NULL au départ),
// two_factor_enabled passe à 1 quand l'utilisateur a confirmé son premier code.
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'USER',
    two_factor_secret TEXT,
    two_factor_enabled INTEGER NOT NULL DEFAULT 0
  )
`);

// Un refreshToken par appareil connecté. On stocke son empreinte SHA-256 et non
// le jeton lui-même : une fuite de la base ne donne aucun jeton utilisable.
// family_id : challenge 1, identifie une connexion ; tous les jetons issus de ses rotations le partagent.
// used : challenge 1, le jeton a déjà servi à un /refresh (rotation).
db.exec(`
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    family_id TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`);

// TP4 : utilisateurs qui ont validé leur mot de passe et doivent encore saisir leur code TOTP
db.exec(`
  CREATE TABLE IF NOT EXISTS login_2fa (
    user_id INTEGER PRIMARY KEY,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`);

module.exports = { db };
