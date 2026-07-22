require('dotenv').config();

const express = require('express');
const path = require('path');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');

const authRouter = require('./routes/auth');
const oauthRouter = require('./routes/oauth');
const batcomputerRouter = require('./routes/batcomputer');

const app = express();
const PORT = process.env.PORT || 4200;

// Helmet en premier : en-têtes de sécurité (CSP, nosniff, X-Frame-Options...)
// et masque la signature Express, sur toutes les routes.
app.use(helmet());

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser()); // permet de lire les cookies (token / refreshToken)
app.use(express.static(path.join(__dirname, 'public')));

app.get('/', (req, res) => {
  res.redirect('/auth/login');
});

// Routes OAuth2 (Google, GitHub, Discord) montées avant /auth
app.use('/auth/oauth', oauthRouter);
app.use('/auth', authRouter);
app.use('/', batcomputerRouter);

app.listen(PORT, () => {
  console.log(`Bat-Serveur démarré sur http://localhost:${PORT}`);
});
