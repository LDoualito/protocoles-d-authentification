// Crée deux comptes de test

const bcrypt = require('bcrypt')
const userModel = require('./models/userModel')

const comptes = [
  { email: 'batman@batcave.com', password: 'gotham123', name: 'Batman' },
  { email: 'robin@batcave.com', password: 'nightwing2024', name: 'Robin' }
]

for (const compte of comptes) {
  if (userModel.findByEmail(compte.email)) {
    console.log(`${compte.email} existe déjà, ignoré.`)
    continue
  }

  const hash = bcrypt.hashSync(compte.password, 10)
  userModel.createUser(compte.email, hash, compte.name)
  console.log(`${compte.email} créé.`)
}
