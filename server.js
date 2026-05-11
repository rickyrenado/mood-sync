const express = require('express');
const session = require('express-session');
const logger = require('morgan');
const path = require('path');
const bcrypt = require('bcrypt');
const { DatabaseSync } = require('node:sqlite');

// Initialize Express app
const app = express();
const PORT = 3000;

// Middleware for logging and parsing JSON
app.use(logger('dev'));
app.use(express.json());

// Session setup
app.use(session({
  secret: 'secret-key',
  resave: false,
  saveUninitialized: false
}));

// Serve public static files
app.use(express.static('public'));

// SQLite database (Node built-in)
const db = new DatabaseSync('database.db');

// -----------------------------------------------------------------------------
// Database initialization & Seeding
// << ADD YOUR CODE BELOW TO CREATE TABLES AND SEED USERS >>

// Step 1: Create users table if it doesn't exist
// ...

// Step 2: Seed initial users (admin + member)
// ...

// -----------------------------------------------------------------------------

// Middleware

function requireLogin(req, res, next) {
  if (!req.session.user) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (req.session.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
}

// Authentication routes

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;

  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);

  if (!user) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  const valid = bcrypt.compareSync(password, user.password_hash);

  if (!valid) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  // Store session
  req.session.user = {
    id: user.id,
    username: user.username,
    role: user.role
  };

  res.json({ message: 'Login successful' });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ message: 'Logged out' });
  });
});

// API Route to Register new user
app.post('/api/register', (req, res) => {
  const { username, password } = req.body;

  // Basic validation
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  // Check if user already exists
  const existingUser = db
    .prepare("SELECT * FROM users WHERE username = ?")
    .get(username);

  if (existingUser) {
    return res.status(400).json({ error: 'Username already exists' });
  }

  // Hash password
  const passwordHash = bcrypt.hashSync(password, 10);

  // Insert new user (default role = member)
  db.prepare(`
    INSERT INTO users (username, password_hash, role)
    VALUES (?, ?, ?)
  `).run(username, passwordHash, 'member');

  res.json({ message: 'Registered and logged in' });
});

// API route to get current user
app.get('/api/user', requireLogin, (req, res) => {
  res.json({ user: req.session.user });
});


// Protected Pages

// Members page (any logged-in user)
app.get('/members', requireLogin, (req, res) => {
  res.sendFile(path.join(__dirname, 'public/members.html'));
});

// Admin-only profile page
app.get('/profile', requireLogin, requireAdmin, (req, res) => {
  res.sendFile(path.join(__dirname, 'views/profile.html'));
});


// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'Not Found' });
});

// Error handler
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Internal Server Error' });
});

// Start server
app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
  console.log('Type Ctrl+C to stop the server');
});