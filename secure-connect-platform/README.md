# Lab 4 — Secure Connect and Communication Platform

A Node.js + Express practical demonstrating signup/login, bcrypt password hashing, JWT authentication, protected routes, role-based access control, a secure Notes CRUD API, Socket.IO chat, EventEmitter events, and dotenv configuration.

## 1. Requirements

- Node.js 18 or later
- npm
- Postman (optional, for API testing)

This starter uses a small JSON-file datastore (`data/store.json`) so it runs without a MongoDB installation. The data file is created automatically on first run. For a production deployment, replace this simple datastore with MongoDB and add database-level validation and backups.

## 2. Installation (Windows PowerShell)

1. Extract the ZIP.
2. Open the extracted `secure-connect-platform` folder in VS Code.
3. Open Terminal in that folder.
4. Install dependencies:

   ```powershell
   npm install
   ```

5. Create your environment file:

   ```powershell
   Copy-Item .env.example .env
   ```

6. Open `.env` and set `JWT_SECRET` to a long random value (at least 24 characters). Set `ADMIN_EMAIL` to the email you want to use for the admin account.
7. Start the server:

   ```powershell
   npm start
   ```

8. Visit `http://localhost:3000`.

If PowerShell blocks `npm.ps1`, run `npm.cmd install` and `npm.cmd start`.

## 3. Demo through browser

- Sign up with a name, email and password (minimum 8 characters).
- Log in with the same account.
- Create and refresh notes. Notes are private to the logged-in user.
- Open the page in another browser/incognito window, create another account and send chat messages to see real-time broadcast.
- To test RBAC, set `ADMIN_EMAIL` before signing up with that email. Then call `GET /api/admin` with that account's token.

## 4. API endpoints

All request bodies are JSON. For protected endpoints, send:

`Authorization: Bearer YOUR_JWT_TOKEN`

| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| GET | `/api/health` | No | Server health |
| POST | `/api/auth/signup` | No | Register user |
| POST | `/api/auth/login` | No | Login and receive JWT |
| GET | `/api/auth/me` | Yes | Current user |
| GET | `/api/protected` | Yes | Example protected resource |
| GET | `/api/admin` | Admin | RBAC example |
| POST | `/api/notes` | Yes | Create note |
| GET | `/api/notes` | Yes | List own notes |
| GET | `/api/notes/:id` | Yes | Read own note |
| PUT | `/api/notes/:id` | Yes | Update own note |
| DELETE | `/api/notes/:id` | Yes | Delete own note |

### Signup example

`POST http://localhost:3000/api/auth/signup`

```json
{
  "name": "Sambhav",
  "email": "sambhav@example.com",
  "password": "Pass@12345"
}
```

### Login example

`POST http://localhost:3000/api/auth/login`

```json
{
  "email": "sambhav@example.com",
  "password": "Pass@12345"
}
```

Copy the `token` from the response and use it as a Bearer token in Postman.

### Create note example

`POST http://localhost:3000/api/notes`

```json
{
  "title": "Lab 4",
  "content": "JWT protected notes API is working."
}
```

## 5. Socket.IO chat

The included browser demo connects to Socket.IO using the JWT in the handshake:

```javascript
const socket = io({ auth: { token: jwtToken } });
socket.emit("chat:message", { message: "Hello everyone!" });
socket.on("chat:message", (data) => console.log(data));
```

A missing or invalid token is rejected by the Socket.IO authentication middleware.

## 6. EventEmitter

The server emits `user:signup`, `note:created`, and `chat:message` events. Separate listeners log these events to the server console, demonstrating event-driven design.

## 7. Expected behaviour

- Successful signup returns HTTP 201 and a JWT.
- Successful login returns HTTP 200 and a JWT.
- Missing/invalid JWT on a protected route returns HTTP 401.
- A regular user requesting `/api/admin` receives HTTP 403.
- Notes can only be accessed by their owner.
- Authenticated Socket.IO clients can exchange real-time messages.
- Server console displays signup, note creation and chat events.

## 8. Security notes

- Passwords are stored as bcrypt hashes, never as plain text.
- JWT secret is read from `.env`, not committed to source control.
- JWTs have an expiry configured by `JWT_EXPIRES_IN`.
- The client cannot choose its own role; admin role is assigned only when the signup email matches `ADMIN_EMAIL`.
- This is an educational lab implementation. Before production use, add HTTPS, rate limiting, stronger input validation, persistent database storage, token revocation strategy, and security monitoring.
