// Une seule demande de rafraîchissement à la fois : si plusieurs requêtes
// reçoivent un 401 en même temps, elles attendent toutes la même réponse.
// Sans ça, avec la rotation (challenge 1), le second /refresh présenterait un
// jeton déjà utilisé et le serveur déconnecterait tous les appareils.
let refreshPromise = null;

function refreshAccessToken() {
    if (!refreshPromise) {
        console.log('[auth] accessToken expiré : appel de POST /api/auth/refresh en arrière-plan');

        refreshPromise = fetch('/api/auth/refresh', { method: 'POST' })
            .then(res => res.ok)
            .catch(() => false)
            .finally(() => { refreshPromise = null; });
    }

    return refreshPromise;
}

// Retry Pattern : remplace fetch() pour tous les appels à l'API.
// Sur un 401, la requête est mise en pause le temps du /refresh, puis rejouée.
async function apiFetch(url, options = {}) {
    const res = await fetch(url, options);

    if (res.status !== 401) {
        return res;
    }

    const refreshed = await refreshAccessToken();

    // refreshToken expiré ou supprimé de la base (déconnexion, vol détecté)
    if (!refreshed) {
        console.warn('[auth] rafraîchissement refusé : retour à la connexion');
        window.location.href = '/login.html';
        throw new Error('Session expirée');
    }

    console.log(`[auth] rafraîchissement réussi : rejeu de ${options.method || 'GET'} ${url}`);
    return fetch(url, options);
}

function postJson(url, body) {
    return apiFetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
}

// textContent et non innerHTML : une donnée contenant du HTML reste du texte (anti-XSS)
function showStatus(message, type) {
    const status = document.getElementById('status');
    status.textContent = message;
    status.className = `text-${type}`;
}

async function loadProfile() {
    const res = await apiFetch('/api/user/me');
    const user = await res.json();

    document.getElementById('username').textContent = user.username;
    document.getElementById('role').textContent = user.role;
    document.getElementById('twofa').textContent = user.is2FAVerified ? 'validee' : 'non validee';
    document.getElementById('expires').textContent = new Date(user.expiresAt).toLocaleTimeString();
}

async function openBatmobile() {
    const res = await apiFetch('/api/user/secret-batmobile');
    const data = await res.json();

    if (res.status === 403 && data.code === '2FA_REQUIRED') {
        document.getElementById('twofa-form').hidden = false;
        showStatus(data.message, 'warning');
        return;
    }

    showStatus(`${data.message} : ${data.commandes.join(', ')}`, 'success');
}

document.getElementById('reload-profile').addEventListener('click', loadProfile);

document.getElementById('batmobile').addEventListener('click', openBatmobile);

document.getElementById('twofa-form').addEventListener('submit', async (e) => {
    e.preventDefault();

    const res = await postJson('/api/auth/verify-2fa', { code: document.getElementById('code').value });
    const data = await res.json();

    if (!res.ok) {
        showStatus(data.message, 'danger');
        return;
    }

    e.target.hidden = true;
    e.target.reset();
    await loadProfile();
    await openBatmobile();
});

document.getElementById('password-form').addEventListener('submit', async (e) => {
    e.preventDefault();

    const res = await postJson('/api/auth/change-password', {
        oldPassword: document.getElementById('old-password').value,
        newPassword: document.getElementById('new-password').value
    });
    const data = await res.json();

    const message = document.getElementById('password-message');
    message.textContent = data.message;
    message.className = res.ok ? 'mt-3 text-success' : 'mt-3 text-danger';

    if (res.ok) {
        e.target.reset();
    }
});

// Pas d'apiFetch ici : la déconnexion doit marcher même avec un accessToken expiré
document.getElementById('logout').addEventListener('click', async () => {
    await fetch('/api/auth/logout', { method: 'POST' });
    window.location.href = '/login.html';
});

loadProfile();
