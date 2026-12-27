# Fresh Veges — owner-managed store

A full-stack starter project with a private owner dashboard, SQLite database, product/image management, area-wise delivery fees, customer orders, order status management, owner password change, and scheduled browser push reminders at 7:00 PM Asia/Kolkata.

## Important: this is a deployable project, not a live hosted store yet

The project must be deployed to an HTTPS hosting provider and configured with an owner email/password and VAPID push keys before real customers can use it. Do not share your password or secret keys in chat. Keep `.env` private and never upload it to GitHub.

## Requirements

- Node.js 20+
- HTTPS domain for production push notifications and secure cookies
- Persistent disk/volume for `data/` and `uploads/` (SQLite and product images)

## Run locally

1. Extract the ZIP and open a terminal in this folder.
2. Run `npm install`.
3. Copy `.env.example` to `.env`.
4. Generate a long random `JWT_SECRET` (at least 32 characters).
5. Set `OWNER_EMAIL` and a strong `OWNER_PASSWORD` (12+ characters).
6. Run `npm run vapid` and copy the generated `publicKey` and `privateKey` into `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` in `.env`.
7. Set `VAPID_SUBJECT=mailto:your-real-email@example.com` and `BASE_URL`.
8. Run `npm start`, then open `http://localhost:3000` for the shop and `http://localhost:3000/admin` for owner login.

The owner account is created on first startup from the `.env` values. The default values in `.env.example` are examples only; replace them before running.

## Owner features

- Email/password login; HTTP-only session cookie, rate-limited login, bcrypt password hash, JWT validation on every admin API route.
- Add/edit/hide products, upload JPG/PNG/WebP images (max 4 MB), set unit, price and stock.
- Add/edit/disable delivery areas and charges.
- Review orders and update statuses.
- Change owner password from Settings.
- Set reminder copy and send a test push. Scheduled daily 7 PM push runs only when VAPID keys are configured.

## Customer features

- Browse active products and area charges.
- Cart and checkout; server calculates product prices and delivery fee (never trusts the browser's total).
- Opt in to web push reminders. Notifications can be delivered when the site is closed on supported browsers/devices, subject to browser/OS notification settings. Customers must explicitly grant permission.

## Production deployment checklist

- Deploy on a Node.js host with HTTPS and persistent storage.
- Set all environment variables in the hosting dashboard; never commit `.env`.
- Ensure only one scheduled worker/server instance runs the 7 PM cron job, otherwise duplicate reminders may be sent.
- Configure backups for `data/fresh-veges.db` and `uploads/`.
- Configure a custom domain and test push on Android Chrome and supported desktop browsers. iOS web push requires the site to be added to the Home Screen on supported iOS versions.
- Add privacy policy, terms, customer support details, delivery/return rules, and verify local legal/tax requirements before accepting real orders.

## Notes / next production hardening

This is a practical starter implementation, not a substitute for a security review. Before launch, add CSRF protection for cookie-authenticated mutations, stronger validation and audit logs, automated database backups, a proper image storage service/CDN, transactional order notifications, and monitoring. For high availability or multiple server instances, move SQLite and scheduled jobs to managed services/one dedicated worker.
