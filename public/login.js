// on garde le nom d'utilisateur entre le mot de passe et la saisie du code 2FA
let currentUsername = '';
const message = document.getElementById('message');

// premier facteur : envoi du mot de passe
async function login() {
  currentUsername = document.getElementById('username').value.trim();
  const res = await fetch('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: currentUsername,
      password: document.getElementById('password').value
    })
  });
  const data = await res.json();

  if (data.requires2FA) {
    // 2FA active : on affiche le champ du code TOTP
    document.getElementById('zone2FA').style.display = 'block';
    message.textContent = data.message;
  } else if (data.success) {
    window.location.href = '/bat-computer';
  } else {
    // textContent neutralise tout code injecté (parade XSS)
    message.textContent = data.error;
  }
}

// second facteur : envoi du code TOTP
async function verify2FA() {
  const res = await fetch('/auth/verify-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: currentUsername,
      code: document.getElementById('code2FA').value.trim()
    })
  });
  const data = await res.json();

  if (data.success) {
    window.location.href = '/bat-computer';
  } else {
    message.textContent = data.error;
  }
}

// enrôlement 2FA : on demande le QR code au serveur et on l'affiche
async function generateQR() {
  currentUsername = document.getElementById('username').value.trim();
  const res = await fetch('/auth/setup-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: currentUsername })
  });
  const data = await res.json();

  const qrZone = document.getElementById('qrZone');
  qrZone.replaceChildren();
  if (!data.qrCode) {
    qrZone.textContent = data.error || 'Erreur';
    return;
  }

  // On construit l'affichage via le DOM (pas d'injection HTML)
  const info = document.createElement('p');
  info.className = 'small';
  info.textContent = "Scannez ce QR Code avec votre application d'authentification :";

  const img = document.createElement('img');
  img.src = data.qrCode; // image générée par le serveur (data URL sûre)
  img.className = 'd-block mb-3';

  const input = document.createElement('input');
  input.type = 'text';
  input.id = 'confirmCode';
  input.className = 'form-control mb-2';
  input.placeholder = 'Code à 6 chiffres';

  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn btn-bat w-100';
  btn.textContent = "Confirmer l'activation";
  btn.addEventListener('click', confirmActivation);

  qrZone.append(info, img, input, btn);
}

// confirmation de l'enrôlement avec le premier code généré par l'app
async function confirmActivation() {
  const res = await fetch('/auth/confirm-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: currentUsername,
      code: document.getElementById('confirmCode').value.trim()
    })
  });
  const data = await res.json();
  alert(data.message || data.error);
}

// Branchement des boutons (addEventListener plutôt que onclick, bloqué par la CSP)
document.getElementById('login-btn').addEventListener('click', login);
document.getElementById('verify-btn').addEventListener('click', verify2FA);
document.getElementById('qr-btn').addEventListener('click', generateQR);
