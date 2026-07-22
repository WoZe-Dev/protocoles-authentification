const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const db = require('../config/db');
const { providers, getRedirectUri } = require('../config/oauth');

const router = express.Router();

// Départ : on redirige l'utilisateur vers la page de connexion du fournisseur.
router.get('/:provider', (req, res) => {
  const name = req.params.provider;
  const provider = providers[name];
  if (!provider) return res.status(404).send('Fournisseur inconnu');

  // "state" = valeur aléatoire anti-CSRF. On la stocke dans un cookie
  // et on vérifiera qu'elle revient identique au retour.
  // sameSite 'lax' car le retour vient d'un autre site (le fournisseur).
  const state = crypto.randomBytes(16).toString('hex');
  res.cookie('oauth_state', state, { httpOnly: true, sameSite: 'lax', maxAge: 10 * 60 * 1000 });

  // On construit l'URL d'autorisation avec les paramètres standards OAuth2.
  const params = new URLSearchParams({
    client_id: provider.clientId,
    redirect_uri: getRedirectUri(name),
    response_type: 'code',
    scope: provider.scope,
    state
  });
  res.redirect(`${provider.authUrl}?${params.toString()}`);
});

// Retour : le fournisseur nous renvoie ici avec un "code" à échanger.
router.get('/:provider/callback', async (req, res) => {
  const name = req.params.provider;
  const provider = providers[name];
  if (!provider) return res.status(404).send('Fournisseur inconnu');

  const { code, state } = req.query;

  // Vérif anti-CSRF : le state reçu doit être celui qu'on avait posé.
  if (!state || state !== req.cookies.oauth_state) {
    return res.status(403).send('State invalide (protection CSRF)');
  }
  res.clearCookie('oauth_state');

  try {
    // on échange le "code" contre un jeton d'accès du fournisseur
    const tokenRes = await fetch(provider.tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams({
        client_id: provider.clientId,
        client_secret: provider.clientSecret,
        code,
        grant_type: 'authorization_code',
        redirect_uri: getRedirectUri(name)
      })
    });
    const tokenData = await tokenRes.json();
    const accessToken = tokenData.access_token;
    if (!accessToken) return res.status(401).send("Échec de l'échange du code");

    // avec ce jeton, on récupère l'identité de l'utilisateur
    const userRes = await fetch(provider.userUrl, {
      headers: { Authorization: `Bearer ${accessToken}`, 'User-Agent': 'Batcave' }
    });
    const profile = provider.getProfile(await userRes.json());

    let user = db
      .prepare('SELECT * FROM users WHERE oauth_provider = ? AND oauth_id = ?')
      .get(name, profile.id);

    // compte inconnu : on le crée. Pas de mot de passe côté OAuth,
    // on en met un aléatoire et inutilisable pour respecter la contrainte NOT NULL.
    if (!user) {
      let username = profile.name || `${name}-${profile.id}`;
      if (db.prepare('SELECT id FROM users WHERE username = ?').get(username)) {
        username = `${username}-${profile.id}`;
      }
      const randomPassword = await bcrypt.hash(crypto.randomBytes(16).toString('hex'), 10);
      const result = db
        .prepare('INSERT INTO users (username, password, role, oauth_provider, oauth_id) VALUES (?, ?, ?, ?, ?)')
        .run(username, randomPassword, 'USER', name, profile.id);
      user = { id: result.lastInsertRowid, username };
    }

    // le fournisseur a déjà authentifié l'utilisateur : on délivre
    // nos propres jetons, comme après une 2FA réussie
    const token = jwt.sign(
      { id: user.id, username: user.username },
      process.env.JWT_SECRET,
      { expiresIn: '15m' }
    );
    const refreshToken = crypto.randomBytes(40).toString('hex');
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
    db.prepare('INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)')
      .run(refreshToken, user.id, expiresAt);

    // sameSite 'lax' (et non 'strict') : le retour vient de Google (site externe).
    // En 'strict', le navigateur ne joindrait pas le cookie sur cette 1re navigation
    // et l'accès serait refusé. 'lax' reste sûr : le cookie n'est pas envoyé sur un POST tiers.
    res.cookie('token', token, { httpOnly: true, sameSite: 'lax', maxAge: 15 * 60 * 1000 });
    res.cookie('refreshToken', refreshToken, { httpOnly: true, sameSite: 'lax', maxAge: 7 * 24 * 60 * 60 * 1000 });
    res.redirect('/bat-computer');
  } catch (error) {
    console.error('Erreur OAuth :', error);
    res.status(500).send('Erreur pendant la connexion OAuth');
  }
});

module.exports = router;
