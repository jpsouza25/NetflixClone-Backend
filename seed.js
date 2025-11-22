require('dotenv').config();
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const fs = require('fs');
const DB_FILE = process.env.DB_FILE || './database.sqlite';

if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, '');

const db = new sqlite3.Database(DB_FILE);

async function seed() {
  const email = 'user@test.com';
  const password = 'password123';
  const hashed = await bcrypt.hash(password, 10);

  db.run('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, name TEXT);', () => {
    db.get('SELECT * FROM users WHERE email = ?', [email], (err, row) => {
      if (row) {
        console.log('User already exists:', email);
        process.exit(0);
      } else {
        const stmt = db.prepare('INSERT INTO users (email, password, name) VALUES (?, ?, ?)');
        stmt.run(email, hashed, 'Teste', function (err) {
          if (err) { console.error(err); process.exit(1); }
          console.log('Seed user created:', email, 'password:', password);
          process.exit(0);
        });
      }
    });
  });
}

seed();
