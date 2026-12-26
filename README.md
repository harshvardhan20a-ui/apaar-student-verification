# APAAR ID-Based Student Data Management and Verification Platform

A web app for managing student records and verification requests at AICTE-approved institutions, based on a Smart India Hackathon (SIH) problem statement.

This is a prototype. It uses made-up data and is not connected to any official APAAR or AICTE system.

## Features

| Role | What they can do |
|---|---|
| Admin | Add institutes and view the list |
| Institute | Add students, approve or reject their verification requests |
| Student | View their record, request verification, track the status |

Security:

- Passwords stored as bcrypt hashes
- Temporary password that must be changed at first login
- Account locked for 15 minutes after 5 wrong passwords
- Sessions that expire after 30 minutes of inactivity
- Role checks on the server, and institutes see only their own students
- Parameterised SQL queries

## Tech stack

HTML, CSS, JavaScript, Node.js, Express, MySQL

## Setup

You need Node.js 18 or newer and MySQL 8.0.16 or newer.

1. Run `apaar_schema.sql` in MySQL Workbench.
2. Install packages: `npm install`
3. Copy `.env.example` to `.env` and fill in your database password and a long random session secret.
4. Create the first admin: `npm run create-admin -- admin <temporary-password>`
5. Start the server: `npm start`
6. Open http://localhost:3000

If you see a "public key" authentication error on a local database, add `allowPublicKeyRetrieval: true` to the pool settings in `db.js`. Use TLS for a remote database.

## How to try it

1. Log in as admin and add an institute. Copy its temporary password.
2. Log in as the institute (login ID is the AICTE code) and add a student.
3. Log in as the student (login ID is the APAAR ID) and send a verification request.
4. Log in as the institute and approve or reject it.

## Project structure

```
server.js           API routes and access control
db.js               Database connection
create-admin.js     Creates the first admin account
apaar_schema.sql    Database tables
public/             Login page and the three dashboards
```

## Limitations and future work

- Runs locally; deployment needs HTTPS, secure cookies and a persistent session store
- No password reset
- No document upload

## Screenshots

_Add screenshots of the login page and the three dashboards here._
