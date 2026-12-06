# CampusRoster — Student Management REST API (5-File Edition)

Full-stack Student Management System built with **Node.js**, **Express.js**, **MySQL 8.4**, **React 18**, and **Postman / Newman**.

## Project Files (5 Total)

1. `server.js` — Express REST API, MySQL connection pool, automatic database/table initialization & seeding, validation, error handling, and frontend serving
2. `index.html` — Combined CampusRoster UI (HTML, CSS, and React app connected to `/api/students`)
3. `package.json` — Dependencies and npm scripts
4. `postman_collection.json` — Self-contained Postman Collection v2.1 with built-in variables and assertions
5. `README.md` — Setup, database, and API reference

## Database Configuration

Defaults to local MySQL (`127.0.0.1:3306`, user `root`, empty password, database `student_management`), configurable via environment variables: `PORT`, `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`.

Table `students`: `id` (PK), `full_name`, `student_id` (unique), `email` (unique), `phone`, `course`, `dob`, `created_at`, `updated_at`.

## Commands

- Verify DB & schema: `npm.cmd run db:check`
- Start server & UI (`http://127.0.0.1:5000`): `npm.cmd start`
- Run Postman test suite: `npm.cmd run test:postman`

## REST Endpoints

- `GET /api/health` — Database & server health check
- `GET /api/students` — Retrieve all students (`?search=`, `?course=`)
- `GET /api/students/:id` — Retrieve student by ID
- `POST /api/students` — Register new student
- `PUT /api/students/:id` & `PATCH /api/students/:id` — Update student
- `DELETE /api/students/:id` — Delete student
