const express = require('express');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { authenticator } = require('@otplib/preset-v11');
const qrcode = require('qrcode');
const db = require('../config/db');

const router = express.Router();
const SALT_ROUNDS = 10;

router.get('/login', (req, res) => {
  // Si un JWT valide est déjà présent :
  // il envoie directement l'utilisateur au Bat-Ordinateur.
  const token = req.cookies && req.cookies.token;
  if (token) {
    try {
      jwt.verify(token, process.env.JWT_SECRET);
      return res.redirect('/bat-computer'); // déjà connecté
    } catch (e) {
      // jeton invalide ou expiré -> on affiche la page de login normalement
    }
  }
  res.sendFile(path.join(__dirname, '..', 'views', 'login.html'));
});

router.get('/register', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'register.html'));
});

router.post('/register', async (req, res) => {
  const username = (req.body.username || '').trim();
  const password = req.body.password || '';

  if (!username || username.includes(' ')) {
    return res.status(400).json({ error: "Le nom d'utilisateur est invalide" });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Le mot de passe doit faire au moins 8 caractères' });
  }

  try {
    const hash = await bcrypt.hash(password, SALT_ROUNDS);
    const count = db.prepare('SELECT COUNT(*) AS total FROM users').get().total;
    const role = count === 0 ? 'ADMIN' : 'USER';
    const result = db
      .prepare('INSERT INTO users (username, password, role) VALUES (?, ?, ?)')
      .run(username, hash, role);
    return res.status(201).json({ id: result.lastInsertRowid, username, role });
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: "Ce nom d'utilisateur est déjà utilisé" });
    }
    return res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Enrôlement 2FA : on génère le secret TOTP et le QR code à scanner
router.post('/setup-2fa', async (req, res) => {
  const { username } = req.body;

  // clé secrète unique, racine des futurs codes à 6 chiffres
  const secret = authenticator.generateSecret();
  const otpauth = authenticator.keyuri(username, 'Batcave', secret);

  // secret stocké mais two_factor_enabled reste à 0 tant que l'utilisateur n'a pas confirmé
  db.prepare('UPDATE users SET two_factor_secret = ? WHERE username = ?').run(secret, username);

  const qrCodeImage = await qrcode.toDataURL(otpauth);
  res.json({ qrCode: qrCodeImage, secret });
});

// Confirmation 2FA : on active définitivement avec le premier code valide
router.post('/confirm-2fa', (req, res) => {
  const { username, code } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

  // authenticator.check rejoue l'algorithme TOTP (secret en attente + temps serveur)
  const isValid = authenticator.check(code, user.two_factor_secret);

  if (!isValid) {
    return res.status(401).json({ error: 'Code incorrect. Activation avortée.' });
  }

  // Code valide -> on verrouille définitivement l'activation
  db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE username = ?').run(username);
  res.json({ success: true, message: 'La 2FA est désormais activée sur votre compte !' });
});

// Premier facteur : mot de passe. On ne délivre aucun jeton ici, la 2FA est obligatoire.
router.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: 'Identifiants incorrects' });
    }

    // mot de passe correct mais 2FA jamais activée : on bloque, aucun jeton distribué
    if (user.two_factor_enabled === 0 || !user.two_factor_secret) {
      return res.status(403).json({
        error: 'Accès refusé. La double authentification est obligatoire.'
      });
    }

    // 2FA active : on réclame le code TOTP avant de délivrer le JWT
    if (user.two_factor_enabled === 1) {
      return res.json({
        requires2FA: true,
        message: 'Mot de passe validé. Veuillez fournir votre code TOTP.',
        username: user.username
      });
    }
  } catch (error) {
    console.error('Erreur lors du login :', error);
    return res.status(500).json({ error: 'Erreur interne du serveur' });
  }
});

// Second facteur : le code TOTP validé, on délivre enfin les jetons
router.post('/verify-2fa', (req, res) => {
  const { username, code } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user) {
    return res.status(404).json({ error: 'Utilisateur introuvable' });
  }

  // Vérifie le code par rapport au temps actuel du serveur
  const isValid = authenticator.check(code, user.two_factor_secret);
  if (!isValid) {
    return res.status(401).json({ error: 'Code 2FA invalide ou expiré' });
  }

  // Authentification complète -> on génère le jeton d'accès (15m)
  const token = jwt.sign(
    { id: user.id, username: user.username },
    process.env.JWT_SECRET,
    { expiresIn: '15m' }
  );

  // ... et le refresh token (chaîne opaque de 80 caractères, stockée en base 7 jours)
  const refreshToken = crypto.randomBytes(40).toString('hex');
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  db.prepare('INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)')
    .run(refreshToken, user.id, expiresAt);

  // On dépose les deux jetons dans des cookies verrouillés (httpOnly + sameSite strict)
  res.cookie('token', token, { httpOnly: true, sameSite: 'strict', maxAge: 15 * 60 * 1000 });
  res.cookie('refreshToken', refreshToken, { httpOnly: true, sameSite: 'strict', maxAge: 7 * 24 * 60 * 60 * 1000 });
  res.json({ success: true, message: 'Authentification double facteur réussie !' });
});

// Renouvellement du jeton d'accès grâce au refresh token 
router.post('/refresh', (req, res) => {
  const refreshToken = req.cookies.refreshToken;
  if (!refreshToken) return res.status(401).json({ error: 'Accès refusé' });

  const storedToken = db.prepare('SELECT * FROM refresh_tokens WHERE token = ?').get(refreshToken);

  // Le token doit exister en base ET ne pas avoir dépassé sa date d'expiration
  if (!storedToken || new Date() > new Date(storedToken.expires_at)) {
    return res.status(401).json({ error: 'Session expirée, reconnectez-vous' });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(storedToken.user_id);
  const newToken = jwt.sign(
    { id: user.id, username: user.username },
    process.env.JWT_SECRET,
    { expiresIn: '15m' }
  );

  res.cookie('token', newToken, { httpOnly: true, sameSite: 'strict', maxAge: 15 * 60 * 1000 });
  res.json({ message: "Jeton d'accès rafraîchi." });
});

// Déconnexion : révocation du refresh token en base + nettoyage des cookies
router.post('/logout', (req, res) => {
  const refreshToken = req.cookies.refreshToken;
  if (refreshToken) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken);
  }
  res.clearCookie('token');
  res.clearCookie('refreshToken');
  res.json({ message: 'Déconnexion et révocation réussies.' });
});

module.exports = router;
