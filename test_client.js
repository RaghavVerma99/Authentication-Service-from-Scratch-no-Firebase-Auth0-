import http from 'http';

const BASE_URL = 'http://localhost:8080';

// Helper to make HTTP requests using native Node.js HTTP module
function makeRequest(method, path, body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const url = `${BASE_URL}${path}`;
    const payload = body ? JSON.stringify(body) : '';
    
    const options = {
      method,
      headers: {
        'Content-Type': 'application/json',
        ...headers
      }
    };

    if (body) {
      options.headers['Content-Length'] = Buffer.byteLength(payload);
    }

    const req = http.request(url, options, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        let jsonResponse = {};
        try {
          jsonResponse = JSON.parse(data);
        } catch {
          jsonResponse = { text: data };
        }
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body: jsonResponse
        });
      });
    });

    req.on('error', (err) => reject(err));
    if (body) {
      req.write(payload);
    }
    req.end();
  });
}

async function runTests() {
  console.log('🏁 Starting Auth Service Integration Tests...');

  const testUser = {
    email: `test_${Date.now()}@example.com`,
    password: 'SuperSecurePassword123!'
  };

  try {
    // 1. Register User
    console.log('\n1. Registering user...');
    const registerRes = await makeRequest('POST', '/api/register', testUser);
    console.log(`Response Code: ${registerRes.statusCode}`);
    console.log('Response Body:', registerRes.body);
    if (registerRes.statusCode !== 201) throw new Error('Registration failed');

    // 2. Login User
    console.log('\n2. Logging in...');
    const loginRes = await makeRequest('POST', '/api/login', testUser);
    console.log(`Response Code: ${loginRes.statusCode}`);
    console.log('Response Body:', loginRes.body);
    if (loginRes.statusCode !== 200) throw new Error('Login failed');

    const accessToken = loginRes.body.access_token;
    
    // Extract refresh token from cookie header
    const cookies = loginRes.headers['set-cookie'] || [];
    const refreshTokenCookie = cookies.find(c => c.startsWith('refresh_token='));
    const refreshTokenValue = refreshTokenCookie ? refreshTokenCookie.split(';')[0].split('=')[1] : null;
    
    console.log(`Access Token: ${accessToken.substring(0, 20)}...`);
    console.log(`Refresh Token (Cookie): ${refreshTokenValue ? `${refreshTokenValue.substring(0, 10)}...` : 'None'}`);

    if (!accessToken || !refreshTokenValue) throw new Error('Tokens not returned');

    // 3. Access Protected Profile
    console.log('\n3. Accessing Protected Profile...');
    const profileRes = await makeRequest('GET', '/api/profile', null, {
      'Authorization': `Bearer ${accessToken}`
    });
    console.log(`Response Code: ${profileRes.statusCode}`);
    console.log('Response Body:', profileRes.body);
    if (profileRes.statusCode !== 200) throw new Error('Profile access failed');

    // 4. Refresh Tokens
    console.log('\n4. Refreshing access token...');
    const refreshRes = await makeRequest('POST', '/api/refresh', null, {
      'Cookie': `refresh_token=${refreshTokenValue}`
    });
    console.log(`Response Code: ${refreshRes.statusCode}`);
    console.log('Response Body:', refreshRes.body);
    if (refreshRes.statusCode !== 200) throw new Error('Refresh failed');

    const newAccessToken = refreshRes.body.access_token;
    const newCookies = refreshRes.headers['set-cookie'] || [];
    const newRefreshTokenCookie = newCookies.find(c => c.startsWith('refresh_token='));
    const newRefreshTokenValue = newRefreshTokenCookie ? newRefreshTokenCookie.split(';')[0].split('=')[1] : null;

    // 5. Test Compromise Detection (Reusing the old revoked refresh token)
    console.log('\n5. Reusing older revoked refresh token (Testing Compromise Detection)...');
    const compromiseRes = await makeRequest('POST', '/api/refresh', null, {
      'Cookie': `refresh_token=${refreshTokenValue}`
    });
    console.log(`Response Code: ${compromiseRes.statusCode} (Expected: 403 Forbidden)`);
    console.log('Response Body:', compromiseRes.body);
    if (compromiseRes.statusCode !== 403) throw new Error('Compromise detection failed to catch token reuse');

    // 6. Test that newer access token was also revoked as part of the compromise response
    console.log('\n6. Verifying newer access token is now invalid...');
    const invalidProfileRes = await makeRequest('GET', '/api/profile', null, {
      'Authorization': `Bearer ${newAccessToken}`
    });
    console.log(`Response Code: ${invalidProfileRes.statusCode} (Expected: 401 Unauthorized)`);
    if (invalidProfileRes.statusCode !== 401) throw new Error('Revocation verification failed');

    console.log('\n✅ All integration tests completed successfully!');
  } catch (error) {
    console.error('\n❌ Tests failed:', error.message);
  }
}

// Small delay to ensure the server starts before running tests
setTimeout(runTests, 1000);
