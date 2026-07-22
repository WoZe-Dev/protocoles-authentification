const path = require('path');
const Database = require('better-sqlite3');

const db = new Database(path.join(__dirname, '..', 'database.db'));

db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'USER'
  );

  CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    timestamp TEXT NOT NULL DEFAULT (datetime('now'))
  );

  -- Table qui suit les refresh tokens : permet de révoquer une session à distance
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

// Ajout des colonnes 2FA sur la table users (uniquement si elles n'existent pas déjà)
const userColumns = db.prepare('PRAGMA table_info(users)').all().map((col) => col.name);

if (!userColumns.includes('two_factor_secret')) {
  // Secret TOTP de l'utilisateur, NULL tant que la 2FA n'est pas initialisée
  db.exec('ALTER TABLE users ADD COLUMN two_factor_secret TEXT');
}

if (!userColumns.includes('two_factor_enabled')) {
  // Drapeau d'activation : 0 = 2FA inactive, 1 = 2FA active
  db.exec('ALTER TABLE users ADD COLUMN two_factor_enabled INTEGER DEFAULT 0');
}

// Colonnes OAuth2 : identifient un compte créé via un fournisseur externe
// (Google, GitHub, Discord). NULL pour un compte classique avec mot de passe.
if (!userColumns.includes('oauth_provider')) {
  // Nom du fournisseur utilisé pour se connecter (ex. 'google')
  db.exec('ALTER TABLE users ADD COLUMN oauth_provider TEXT');
}

if (!userColumns.includes('oauth_id')) {
  // Identifiant unique de l'utilisateur chez ce fournisseur
  db.exec('ALTER TABLE users ADD COLUMN oauth_id TEXT');
}

module.exports = db;
