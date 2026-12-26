// With the server running: node test.js <login_id> <password> <new_password>
const [loginId, password, newPassword] = process.argv.slice(2);
let cookie = '';

async function call(path, body) {
  const res = await fetch('http://localhost:3000' + path, {
    method: body ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: body && JSON.stringify(body)
  });
  const set = res.headers.get('set-cookie');
  if (set) cookie = set.split(';')[0];
  console.log(path, res.status, await res.json());
}

(async () => {
  await call('/api/login', { loginId, password });
  await call('/api/admin/ping'); // blocked until password is changed
  await call('/api/change-password', { oldPassword: password, newPassword });
  await call('/api/admin/ping'); // now allowed
})();
