const express = require('express')
const router = express.Router()
const missionController = require('../controllers/missionController')
const { isAuthenticated } = require('../middlewares/authCheck')

router.get('/', isAuthenticated, missionController.showMissions)

module.exports = router
