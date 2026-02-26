const http = require('http');

const clientId = 'client_8d4e9bb411c3166676079e697b862e52';
const clientSecret = 'secret_5bc8c3ee1ff822e09520ba207bc59ed8777d24571b8804571e4d9ff81d7be32a';

async function testBasicAuth() {
    console.log('Testing /oauth/token with Basic Auth header...');

    const authHeader = 'Basic ' + Buffer.from(`${clientId}:${clientSecret}`).toString('base64');
    const data = JSON.stringify({
        grant_type: 'authorization_code',
        code: 'invalid_code', // We expect 400 invalid_grant, not 401 invalid_client
        redirect_uri: 'http://localhost:3000/callback'
    });

    const options = {
        hostname: 'localhost',
        port: 3001,
        path: '/oauth/token',
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Content-Length': data.length,
            'Authorization': authHeader
        }
    };

    const req = http.request(options, (res) => {
        let responseData = '';
        res.on('data', (chunk) => {
            responseData += chunk;
        });

        res.on('end', () => {
            const result = JSON.parse(responseData);
            console.log('Status Code:', res.statusCode);
            console.log('Response:', result);

            if (res.statusCode === 400 && result.error === 'invalid_grant') {
                console.log('✅ Success: Identified client via Basic Auth, but code was invalid as expected.');
            } else if (res.statusCode === 401) {
                console.log('❌ Failure: 401 Unauthorized - Client not identified.');
            } else {
                console.log('❓ Unexpected response:', res.statusCode, result);
            }
        });
    });

    req.on('error', (error) => {
        console.error('Error:', error.message);
    });

    req.write(data);
    req.end();
}

testBasicAuth();
