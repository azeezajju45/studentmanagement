# CampusLedger — Student Management System

A responsive **HTML, CSS, and JavaScript** Student Management System built to run directly in any browser and deploy seamlessly on **GitHub Pages** (only 4 files, zero build tools or dependencies required).

## Files
1. `index.html` — Semantic HTML5 entry page.
2. `style.css` — Responsive CSS design system (desktop sidebar/table, mobile drawer/cards, modals, and status banners).
3. `app.js` — Client-side routing, validation, sanitization, salted SHA-256 password hashing, `localStorage` persistence, and a built-in pure JavaScript PDF 1.4 report generator.
4. `README.md` — Setup and GitHub Pages deployment guide.

## Features
- **Student Portal (`#/student/register`, `#/student/login`, `#/student/dashboard`, `#/student/profile`):**
  - Student registration with full name, email, and strong password validation.
  - Sign in and add or update profile details (`student_id`, `date_of_birth`, `phone`, `address`, `course`, `year_of_study`).
  - View saved details and profile completion progress bar.
- **Admin Console (`#/admin/login`, `#/admin/dashboard`, `#/admin/students`):**
  - **Initial Admin Setup:** No credentials are hard-coded; the first time you open the Admin Console, you create your own admin account securely, and you can update your admin name, email, or password anytime from **Admin Credentials**.
  - Dashboard with summary counts, year/course breakdown bars, and recent registrations.
  - Full student CRUD (View, Add, Edit, Delete) with search (name, email, student ID), filters (course, year, status), sorting, and pagination.
  - **Live PDF Export:** Queries the latest student records from browser storage when requested and downloads a formatted A4 landscape PDF (`students-report-YYYY-MM-DD.pdf`) with export date and summary counts.

## How to Run Locally
Double-click `index.html` (or open it in Chrome/Edge/Firefox).

## How to Deploy on GitHub Pages
1. Push these files to your GitHub repository (`git push -u origin main`).
2. In your GitHub repository, go to **Settings → Pages**.
3. Under **Build and deployment**, select **Deploy from a branch**, choose `main` and `/ (root)`, then click **Save**.
4. Your live site URL (`https://<your-username>.github.io/<your-repo-name>/`) will be ready in ~1 minute.
