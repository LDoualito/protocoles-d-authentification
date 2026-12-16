const express = require('express')
const router = express.Router()
const { checkToken, checkScope } = require('../middlewares/checkToken')

const missions = [
  { nom: 'Surveiller le Joker', lieu: 'Asile d\'Arkham', statut: 'En cours' },
  { nom: 'Retrouver les diamants volés', lieu: 'Musée de Gotham', statut: 'En cours' },
  { nom: 'Neutraliser le Pingouin', lieu: 'Iceberg Lounge', statut: 'Terminée' }
]

router.get('/', checkToken, checkScope('missions:read'), (req, res) => {
  res.json({ missions })
})

module.exports = router
