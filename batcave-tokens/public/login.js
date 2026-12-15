function postJson(url, body) {
    return fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
}

function showMessage(text, type) {
    const message = document.getElementById('message');
    message.textContent = text;
    message.className = `mt-3 text-${type}`;
}

// Affiche un seul des trois formulaires à la fois
function showForm(id) {
    document.getElementById('login-form').hidden = id !== 'login-form';
    document.getElementById('verify-form').hidden = id !== 'verify-form';
    document.getElementById('confirm-form').hidden = id !== 'confirm-form';
}

// Première connexion : demande le QR code à l'API et l'affiche
async function setup2FA(username, password) {
    const res = await postJson('/api/setup-2fa', { username, password });
    const data = await res.json();

    if (!res.ok) {
        showMessage(data.message, 'danger');
        return;
    }

    document.getElementById('qrcode').src = data.qrCode;
    document.getElementById('secret').textContent = data.secret;
    showForm('confirm-form');
}

// Étape 1 : le mot de passe
document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();

    const username = document.getElementById('username').value;
    const password = document.getElementById('password').value;

    const res = await postJson('/api/auth/login', { username, password });
    const data = await res.json();

    if (data.requires2FA) {
        showForm('verify-form');
        showMessage(data.message, 'success');
        return;
    }

    showMessage(data.message, 'danger');

    if (data.code === '2FA_SETUP_REQUIRED') {
        await setup2FA(username, password);
    }
});

// Activation : le premier code confirme que le téléphone est synchronisé
document.getElementById('confirm-form').addEventListener('submit', async (e) => {
    e.preventDefault();

    const res = await postJson('/api/confirm-2fa', {
        username: document.getElementById('username').value,
        code: document.getElementById('confirm-code').value
    });
    const data = await res.json();

    if (!res.ok) {
        showMessage(data.message, 'danger');
        return;
    }

    showForm('login-form');
    showMessage(data.message, 'success');
});

// Étape 2 : le code TOTP. Les deux jetons arrivent dans des cookies httpOnly : ce script
// ne les voit jamais, le navigateur les renverra tout seul aux requêtes suivantes.
document.getElementById('verify-form').addEventListener('submit', async (e) => {
    e.preventDefault();

    const res = await postJson('/api/verify-2fa', {
        username: document.getElementById('username').value,
        code: document.getElementById('verify-code').value
    });

    if (res.ok) {
        window.location.href = '/dashboard.html';
        return;
    }

    const data = await res.json();
    showMessage(data.message, 'danger');
});
