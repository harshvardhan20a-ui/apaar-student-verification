// Run once: npm run create-admin -- admin YourStrongPassword
const bcrypt = require('bcrypt');
const db = require('./db');

(async () => {
  const [loginId, password] = process.argv.slice(2);
  if (!loginId || !password || password.length < 8) {
    console.log('Usage: npm run create-admin -- <login_id> <password of 8+ characters>');
  } else {
    const hash = await bcrypt.hash(password, 12);
    await db.execute(
      "INSERT INTO users (login_id, password_hash, role) VALUES (?, ?, 'admin')",
      [loginId, hash]
    );
    console.log('Admin created:', loginId);
  }
  await db.end();
})().catch(async (err) => {
  console.error(err.message);
  await db.end();
  process.exit(1);
});
