# Marginalia – Blog Platform with Comments

Full-stack blog: Node.js + Express REST API, SQLite database, JWT authentication, and a single-page frontend (vanilla JS).

## Run
```bash
npm install
npm start            # http://localhost:3000
# optional: JWT_SECRET=your-secret PORT=4000 npm start
```
Requires Node 18+.

## Features
- Register / login (bcrypt-hashed passwords, JWT bearer tokens)
- Create, edit, delete posts (owner only)
- Comments on posts; delete by comment author or post owner
- SQLite with foreign keys and cascading deletes

## REST API
| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| POST | /api/auth/register | – | Create account `{username,email,password}` |
| POST | /api/auth/login | – | Log in `{identifier,password}` |
| GET | /api/auth/me | ✔ | Current user |
| GET | /api/posts | – | List posts |
| GET | /api/posts/:id | – | Post with comments |
| POST | /api/posts | ✔ | Create `{title,body}` |
| PUT | /api/posts/:id | owner | Edit |
| DELETE | /api/posts/:id | owner | Delete |
| POST | /api/posts/:id/comments | ✔ | Add `{body}` |
| DELETE | /api/comments/:id | author/post owner | Delete comment |

## Structure
```
server.js         API + database schema
index.html        Frontend (routes: #/, #/post/:id, #/new, #/edit/:id, #/login, #/register)
blog.db           Created on first run
```
