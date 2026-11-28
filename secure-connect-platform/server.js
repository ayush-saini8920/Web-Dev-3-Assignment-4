require("dotenv").config();

const express = require("express");
const http = require("http");
const path = require("path");
const fs = require("fs");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { Server } = require("socket.io");
const EventEmitter = require("events");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const events = new EventEmitter();

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "1h";
const DATA_DIR = path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "store.json");

if (!JWT_SECRET || JWT_SECRET.length < 24) {
  console.error("Set JWT_SECRET in .env (at least 24 characters).");
  process.exit(1);
}

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

function loadStore() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify({ users: [], notes: [] }, null, 2));
  }
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}
function saveStore(store) {
  fs.writeFileSync(DB_FILE, JSON.stringify(store, null, 2));
}
function safeUser(user) {
  return { id: user.id, name: user.name, email: user.email, role: user.role };
}
function createToken(user) {
  return jwt.sign(
    { sub: user.id, email: user.email, role: user.role },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
}

// Authentication middleware: verifies the JWT and loads the current user.
function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");
  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ message: "Access denied. Bearer token required." });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const store = loadStore();
    const user = store.users.find((item) => item.id === payload.sub);
    if (!user) return res.status(401).json({ message: "User no longer exists." });
    req.user = user;
    next();
  } catch (error) {
    return res.status(401).json({ message: "Invalid or expired token." });
  }
}
function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ message: "Forbidden: insufficient permissions." });
    }
    next();
  };
}

// Event-driven audit log. The listener is intentionally separate from route handlers.
events.on("user:signup", (user) => console.log(`[EVENT] New user registered: ${user.email}`));
events.on("note:created", (note) => console.log(`[EVENT] Note created: ${note.id}`));
events.on("chat:message", ({ username, message }) =>
  console.log(`[EVENT] Chat message from ${username}: ${message}`)
);

app.get("/api/health", (req, res) => res.json({ status: "ok", service: "Secure Connect API" }));

// Signup: passwords are never stored in plain text.
app.post("/api/auth/signup", async (req, res) => {
  try {
    const { name, email, password } = req.body || {};
    if (!name || !email || !password) {
      return res.status(400).json({ message: "name, email and password are required." });
    }
    if (String(password).length < 8) {
      return res.status(400).json({ message: "Password must contain at least 8 characters." });
    }
    const normalizedEmail = String(email).trim().toLowerCase();
    const store = loadStore();
    if (store.users.some((user) => user.email === normalizedEmail)) {
      return res.status(409).json({ message: "An account with this email already exists." });
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const user = {
      id: require("crypto").randomUUID(),
      name: String(name).trim(),
      email: normalizedEmail,
      passwordHash,
      role: normalizedEmail === String(process.env.ADMIN_EMAIL || "").trim().toLowerCase()
        ? "admin" : "user",
      createdAt: new Date().toISOString()
    };
    store.users.push(user);
    saveStore(store);
    events.emit("user:signup", user);
    return res.status(201).json({
      message: "Signup successful.",
      user: safeUser(user),
      token: createToken(user)
    });
  } catch (error) {
    console.error("Signup error:", error);
    res.status(500).json({ message: "Internal server error." });
  }
});

// Login: compare submitted password with bcrypt hash.
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ message: "email and password are required." });
    const store = loadStore();
    const user = store.users.find((item) => item.email === String(email).trim().toLowerCase());
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      return res.status(401).json({ message: "Invalid email or password." });
    }
    res.json({ message: "Login successful.", user: safeUser(user), token: createToken(user) });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ message: "Internal server error." });
  }
});

app.get("/api/auth/me", authenticate, (req, res) => {
  res.json({ user: safeUser(req.user) });
});

// Example protected resource and role-based endpoint.
app.get("/api/protected", authenticate, (req, res) => {
  res.json({ message: `Welcome, ${req.user.name}. You accessed a protected route.`, user: safeUser(req.user) });
});
app.get("/api/admin", authenticate, requireRole("admin"), (req, res) => {
  const store = loadStore();
  res.json({ message: "Admin access granted.", totalUsers: store.users.length, totalNotes: store.notes.length });
});

// Notes CRUD. Users can only read/update/delete their own notes.
app.post("/api/notes", authenticate, (req, res) => {
  const { title, content } = req.body || {};
  if (!title || !content) return res.status(400).json({ message: "title and content are required." });
  const store = loadStore();
  const note = {
    id: require("crypto").randomUUID(),
    userId: req.user.id,
    title: String(title).trim(),
    content: String(content),
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };
  store.notes.push(note);
  saveStore(store);
  events.emit("note:created", note);
  res.status(201).json({ message: "Note created.", note });
});
app.get("/api/notes", authenticate, (req, res) => {
  const store = loadStore();
  res.json({ notes: store.notes.filter((note) => note.userId === req.user.id) });
});
app.get("/api/notes/:id", authenticate, (req, res) => {
  const store = loadStore();
  const note = store.notes.find((item) => item.id === req.params.id && item.userId === req.user.id);
  if (!note) return res.status(404).json({ message: "Note not found." });
  res.json({ note });
});
app.put("/api/notes/:id", authenticate, (req, res) => {
  const { title, content } = req.body || {};
  const store = loadStore();
  const note = store.notes.find((item) => item.id === req.params.id && item.userId === req.user.id);
  if (!note) return res.status(404).json({ message: "Note not found." });
  if (title !== undefined) note.title = String(title).trim();
  if (content !== undefined) note.content = String(content);
  note.updatedAt = new Date().toISOString();
  saveStore(store);
  res.json({ message: "Note updated.", note });
});
app.delete("/api/notes/:id", authenticate, (req, res) => {
  const store = loadStore();
  const index = store.notes.findIndex((item) => item.id === req.params.id && item.userId === req.user.id);
  if (index === -1) return res.status(404).json({ message: "Note not found." });
  store.notes.splice(index, 1);
  saveStore(store);
  res.json({ message: "Note deleted." });
});

// Socket.IO: clients must present a valid JWT during the handshake.
io.use((socket, next) => {
  try {
    const token = socket.handshake.auth && socket.handshake.auth.token;
    if (!token) return next(new Error("Authentication token required"));
    const payload = jwt.verify(token, JWT_SECRET);
    const user = loadStore().users.find((item) => item.id === payload.sub);
    if (!user) return next(new Error("User not found"));
    socket.user = safeUser(user);
    next();
  } catch (error) {
    next(new Error("Invalid or expired token"));
  }
});
io.on("connection", (socket) => {
  console.log(`[SOCKET] ${socket.user.email} connected (${socket.id})`);
  socket.emit("chat:system", { message: `Connected as ${socket.user.name}` });

  socket.on("chat:message", (payload) => {
    const message = String((payload && payload.message) || "").trim();
    if (!message || message.length > 500) return;
    const chatMessage = {
      id: require("crypto").randomUUID(),
      username: socket.user.name,
      message,
      sentAt: new Date().toISOString()
    };
    events.emit("chat:message", chatMessage);
    io.emit("chat:message", chatMessage);
  });

  socket.on("disconnect", (reason) => {
    console.log(`[SOCKET] ${socket.user.email} disconnected: ${reason}`);
  });
});

app.use((req, res) => res.status(404).json({ message: "Route not found." }));

server.listen(PORT, () => {
  console.log(`Secure Connect server running at http://localhost:${PORT}`);
  console.log("API ready. Open the URL in your browser for the demo client.");
});
