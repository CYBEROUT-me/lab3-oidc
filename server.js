const https = require('https');
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');

// TLS сертифікати для нашого сервера (з Лаб.2)
const serverOptions = {
    key: fs.readFileSync('key.pem'),
    cert: fs.readFileSync('cert.pem'),
};

// Casdoor OIDC конфігурація
const CASDOOR = {
    authEndpoint: 'http://localhost:8000/login/oauth/authorize',
    tokenEndpoint: 'http://localhost:8000/api/login/oauth/access_token',
    userEndpoint: 'http://localhost:8000/api/get-account',
    clientId: 'c5f43e508a608b03e965',
    clientSecret: '02558ab907658c527c987f66f3fa7ed7cf6ef464',
    redirectUri: 'https://localhost:3000/callback',
};

// Тимчасове сховище state → для CSRF захисту
const stateStore = new Map();

function parseBody(req) {
    return new Promise((res) => {
        let data = '';
        req.on('data', chunk => data += chunk);
        req.on('end', () => {
            try { res(JSON.parse(data)); } catch { res({}); }
        });
    });
}

function getCookies(req) {
    const cookies = {};
    (req.headers.cookie || '').split(';').forEach(c => {
        const [k, v] = c.trim().split('=');
        if (k) cookies[k.trim()] = v?.trim();
    });
    return cookies;
}

// Запит до Casdoor без перевірки TLS (self-signed)
function casdoorRequest(url, options, postData) {
    return new Promise((resolve, reject) => {
        const req = http.request(url, options, (res) => {
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                try { resolve(JSON.parse(data)); }
                catch { resolve(data); }
            });
        });
        req.on('error', reject);
        if (postData) req.write(postData);
        req.end();
    });
}

const server = https.createServer(serverOptions, async (req, res) => {
    const url = new URL(req.url, `https://localhost:3000`);

    // Відкриваємо CORS для фронтенду
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    // --- GET /login ---
    if (req.method === 'GET' && url.pathname === '/login') {
        const state = crypto.randomBytes(16).toString('hex');
        stateStore.set(state, true);

        const authUrl = new URL(CASDOOR.authEndpoint);
        authUrl.searchParams.set('client_id', CASDOOR.clientId);
        authUrl.searchParams.set('response_type', 'code');
        authUrl.searchParams.set('redirect_uri', CASDOOR.redirectUri);
        authUrl.searchParams.set('scope', 'openid profile email');
        authUrl.searchParams.set('state', state);

        res.writeHead(302, { Location: authUrl.toString() });
        res.end();
        return;
    }

    // --- GET /callback ---
    if (req.method === 'GET' && url.pathname === '/callback') {
        console.log('CALLBACK HIT:', url.search);
        const code = url.searchParams.get('code');
        const state = url.searchParams.get('state');
        console.log('code:', code, 'state:', state);

        if (!stateStore.has(state)) {
            res.writeHead(400);
            res.end('Invalid state');
            return;
        }
        stateStore.delete(state);

        // Обмін code → token
        const params = new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: CASDOOR.clientId,
            client_secret: CASDOOR.clientSecret,
            code,
            redirect_uri: CASDOOR.redirectUri,
        });

        try {
            const tokenUrl = new URL(CASDOOR.tokenEndpoint);
            console.log('Requesting token...');
            const tokenData = await casdoorRequest(
                CASDOOR.tokenEndpoint,
                {
                    hostname: tokenUrl.hostname,
                    port: tokenUrl.port || 8000,
                    path: tokenUrl.pathname,
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/x-www-form-urlencoded',
                    }
                },
                params.toString()
            );
            console.log('Token response:', JSON.stringify(tokenData));

            const accessToken = tokenData.access_token;
            console.log('Access token received, redirecting...');
            res.writeHead(302, {
                Location: 'https://localhost:3000',
                'Set-Cookie': `token=${accessToken}; Path=/; HttpOnly; SameSite=Lax`,
            });
            res.end();
        } catch (err) {
            console.error('TOKEN ERROR:', err);
            res.writeHead(500);
            res.end('Token exchange failed: ' + err.message);
        }
        return;
    }

    // --- GET /user-info ---
    if (req.method === 'GET' && url.pathname === '/user-info') {
        const cookies = getCookies(req);
        const token = cookies['token'];

        if (!token) {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Unauthorized: no token' }));
            return;
        }

        try {
            const userUrl = new URL(CASDOOR.userEndpoint);
            const userInfo = await casdoorRequest(
                CASDOOR.userEndpoint,
                {
                    hostname: userUrl.hostname,
                    port: userUrl.port || 8000,
                    path: userUrl.pathname,
                    method: 'GET',
                    headers: { Authorization: `Bearer ${token}` }
                }
            );

            if (userInfo.status === 'error') {
                res.writeHead(401, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'Unauthorized: invalid token' }));
                return;
            }

            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(userInfo));
        } catch (err) {
            res.writeHead(500);
            res.end('User info failed: ' + err.message);
        }
        return;
    }

    // --- Статичний фронтенд ---
    if (req.method === 'GET' && url.pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(fs.readFileSync('./public/index.html'));
        return;
    }

    res.writeHead(404);
    res.end('Not found');
});

server.listen(3000, () => {
    console.log('Server: https://localhost:3000');
});