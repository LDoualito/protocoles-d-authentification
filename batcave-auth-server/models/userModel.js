const db = require('../config/db')

function findByEmail (email) {
  return db.prepare('SELECT * FROM users WHERE email = ?').get(email)
}

function findById (id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id)
}

function createUser (email, hash, name) {
  const statement = db.prepare('INSERT INTO users (email, password, name) VALUES (?, ?, ?)')
  return statement.run(email, hash, name)
}

module.exports = { findByEmail, findById, createUser }
