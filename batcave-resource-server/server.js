// Serveur de ressources (port 5000)

require('dotenv').config()

const express = require('express')
const helmet = require('helmet')

const missionRoutes = require('./routes/missionRoutes')

if (!process.env.JWT_SECRET) {
  console.error('JWT_SECRET manquant : mettre la même clé que batcave-auth-server')
  process.exit(1)
}

const app = express()
const PORT = process.env.PORT

app.use(helmet())

app.use('/api/missions', missionRoutes)

app.listen(PORT, () => {
  console.log(`Serveur de ressources sur http://localhost:${PORT}`)
})
