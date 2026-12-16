// Application cliente (port 3000)

require('dotenv').config()

const express = require('express')
const session = require('express-session')
const helmet = require('helmet')
const path = require('path')

const authRoutes = require('./routes/authRoutes')
const missionRoutes = require('./routes/missionRoutes')

if (!process.env.SESSION_SECRET) {
  console.error('SESSION_SECRET manquant : copier .env.example en .env et générer une clé')
  process.exit(1)
}

const app = express()
const PORT = process.env.PORT

app.use(helmet())

app.use(session({
  name: 'bat_multivers',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    // 'strict' bloquerait le cookie au retour de Google
    sameSite: 'lax',
    maxAge: 30 * 60 * 1000, // 30 minutes
    secure: process.env.NODE_ENV === 'production'
  }
}))

// Pages HTML
app.use(express.static(path.join(__dirname, 'public')))

app.use('/api/auth', authRoutes)
app.use('/missions', missionRoutes)

app.listen(PORT, () => {
  console.log(`Application cliente sur http://localhost:${PORT}`)
})
