# CRYPTEX — Zero-Trust Encrypted Blog & Discussion Platform

![Node.js](https://img.shields.io/badge/Node.js-v20%2B-339933?style=flat-square&logo=node.js&logoColor=white)
![Express](https://img.shields.io/badge/Express-v5.x-000000?style=flat-square&logo=express&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Encrypted%20Payloads-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Encryption](https://img.shields.io/badge/Cipher-AES--256--GCM-790B13?style=flat-square)
![Integrity](https://img.shields.io/badge/URL%20Signing-HMAC--SHA256-A67C52?style=flat-square)

**CRYPTEX** is a security-hardened, zero-dependency frontend blogging and discussion platform built on Node.js, Express, and SQLite. Unlike conventional CRUD blog implementations that store plaintext content and expose sequential database IDs, CRYPTEX enforces **authenticated encryption at rest**, **cryptographically signed per-user URLs**, **strict session-gated read/write endpoints**, and **immutable forensic audit logging**.

---

## Table of Contents

1. [Architectural Overview](#1-architectural-overview)
2. [Cryptographic & Security Specifications](#2-cryptographic--security-specifications)
3. [Threat Model & Mitigations](#3-threat-model--mitigations)
4. [Database Schema Design](#4-database-schema-design)
5. [Project Directory Structure](#5-project-directory-structure)
6. [Local Installation & Configuration](#6-local-installation--configuration)
7. [RESTful API Reference](#7-restful-api-reference)
8. [Security Verification & Testing Protocol](#8-security-verification--testing-protocol)
9. [Production Deployment (Render / Cloud)](#9-production-deployment-render--cloud)

---

## 1. Architectural Overview

CRYPTEX follows a **Zero-Trust, Defense-in-Depth** architecture where no route—including read endpoints—trusts unauthenticated requests or unsigned resource identifiers.

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                        CLIENT (Vanilla JS + CSS)                        │
│  • Zero third-party frontend frameworks or external script bundles      │
│  • Strict .textContent DOM rendering (prevents Stored/Reflected XSS)    │
│  • Hash-router monitoring (detects manual URL tampering immediately)    │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ HTTPS / JSON + HttpOnly Cookie + X-CSRF-Token
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     EXPRESS SECURITY MIDDLEWARE GATE                    │
│  1. Helmet HTTP Security Headers & 50KB JSON Payload Cap                │
│  2. IP-Based Auth Rate Limiter (15 requests / 15 minutes)               │
│  3. requireAuth(): Verifies JWT Signature + Double-Submit CSRF Header   │
│  4. verifyUrlSignature(): Constant-Time HMAC-SHA256 URL Verification    │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │
                    ┌────────────────┴────────────────┐
                    ▼                                 ▼
┌───────────────────────────────────────┐ ┌───────────────────────────────┐
│        CRYPTOGRAPHIC ENGINE           │ │    SQLITE RELATIONAL STORE    │
│           (crypto-utils.js)           │ │       (secure_blog.db)        │
│  • AES-256-GCM Encrypt / Decrypt      │ │  • UUIDv4 Primary Keys        │
│  • 96-bit Random IV per Record        │ │  • Encrypted Title & Body     │
│  • 128-bit GCM Integrity AuthTag      │ │  • Parameterized Queries (?)  │
│  • HMAC-SHA256 User-Bound Signatures  │ │  • Immutable Audit Trail      │
└───────────────────────────────────────┘ └───────────────────────────────┘
Key CapabilitiesAuthenticated Encryption at Rest: All blog headlines, post bodies, and comment payloads are encrypted via AES-256-GCM before touching disk. Raw database inspection yields only IV:AuthTag:Ciphertext hex strings.Anti-Tamper Signed URLs: Every post and comment identifier is a non-sequential UUIDv4 paired with an HMAC-SHA256 signature bound to the authenticated user's ID. Modifying a single character in a URL or sharing a signed link across user accounts invalidates the signature, terminates the session, and logs a security alert.Role-Based Access Control (RBAC): Automatic first-user admin promotion with full moderation privileges and access to the real-time Security Audit Log terminal.Visibility & Tag Indexing: Supports public (authenticated network) and private (author-only) post clearances alongside tag-based filtering.2. Cryptographic & Security SpecificationsMechanismAlgorithm / StandardKey Length / ParametersImplementation DetailData-at-Rest EncryptionAES-256-GCM256-bit Symmetric Key, 96-bit random IV, 128-bit AuthTagUnique IV generated via crypto.randomBytes(12) per write operation; detects ciphertext tampering on decryption.URL & Link IntegrityHMAC-SHA256256-bit Signing SecretComputes HMAC(URL_SIGNING_SECRET, "${resourceUUID}:${userId}") and verifies via crypto.timingSafeEqual.Password Hashingbcrypt (bcryptjs)Cost Factor = 12Salted adaptive hashing; enforces minimum 10-character passphrases.Session ManagementJWT (HS256)256-bit Secret, 1h TTLDelivered exclusively via HttpOnly, SameSite=Strict, Secure (production) cookies.CSRF MitigationSynchronizer / Embedded Token192-bit Random HexEmbedded inside the signed JWT payload and required in the X-CSRF-Token request header for POST, PUT, and DELETE.3. Threat Model & MitigationsAttack VectorHow CRYPTEX Mitigates ItInsecure Direct Object Reference (IDOR)Sequential integer IDs are replaced with UUIDv4 identifiers, and every resource route validates an HMAC-SHA256 signature tied specifically to req.user.id.URL & Parameter ManipulationBoth the client hash-router and server middleware reject altered URLs, immediately revoking the active session cookie and logging URL_TAMPER_DETECTED.Database File ExfiltrationEven if secure_blog.db is downloaded by an attacker, post titles, post contents, and comments remain encrypted under ENCRYPTION_KEY (stored strictly in environment variables).Cross-Site Scripting (XSS)User-supplied strings are never interpolated into HTML markup; all dynamic DOM nodes are populated using .textContent and document.createTextNode().Cross-Site Request Forgery (CSRF)State-changing HTTP methods (POST, PUT, DELETE) fail with 403 Forbidden unless the custom X-CSRF-Token header matches the verified session token.SQL InjectionAll database interactions use better-sqlite3 prepared statements with bound ? placeholders and PRAGMA foreign_keys = ON.Brute-Force & Credential StuffingAuthentication routes (/api/auth/*) are throttled to 15 attempts per 15-minute window per IP address.Timing Side-Channel AttacksHMAC signature comparisons convert hex digests into fixed-length Buffer instances and compare them with crypto.timingSafeEqual().4. Database Schema DesignCRYPTEX uses SQLite with foreign key enforcement enabled (PRAGMA foreign_keys = ON).SQLCREATE TABLE users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT DEFAULT 'user' CHECK(role IN ('user', 'admin')),
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE posts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  title_enc TEXT NOT NULL,      -- Format: <iv_hex>:<authtag_hex>:<ciphertext_hex>
  content_enc TEXT NOT NULL,    -- Format: <iv_hex>:<authtag_hex>:<ciphertext_hex>
  tags TEXT DEFAULT '',
  visibility TEXT DEFAULT 'public' CHECK(visibility IN ('public', 'private')),
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE comments (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  content_enc TEXT NOT NULL,    -- Format: <iv_hex>:<authtag_hex>:<ciphertext_hex>
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT,
  action TEXT NOT NULL,
  ip_address TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
5. Project Directory StructurePlaintextsecure-encrypted-blog/
├── .env                  # Local cryptographic keys (ignored by Git)
├── .gitignore            # Excludes node_modules/, .env, and secure_blog.db
├── package.json          # Project metadata, scripts, and dependencies
├── package-lock.json     # Deterministic dependency lockfile
├── README.md             # Technical documentation
├── crypto-utils.js       # AES-256-GCM encryption & HMAC-SHA256 URL signing engine
├── server.js             # Express REST API, RBAC, CSRF middleware, & SQLite layer
└── public/
    └── index.html          # Zero-dependency Deep Crimson (#790B13) & Ivory (#FFF0DC) UI
6. Local Installation & ConfigurationPrerequisitesNode.js v20.0.0 or highernpm v10.0.0 or higherStep-by-Step SetupInstall dependencies:Bashnpm install
Generate isolated 256-bit cryptographic secrets in .env:Bashnode -e "console.log('JWT_SECRET=' + require('crypto').randomBytes(32).toString('hex') + '\nENCRYPTION_KEY=' + require('crypto').randomBytes(32).toString('hex') + '\nURL_SIGNING_SECRET=' + require('crypto').randomBytes(32).toString('hex') + '\nPORT=3000')" > .env
Warning: Do not rotate or delete ENCRYPTION_KEY after creating posts without migrating existing database records, as previously encrypted payloads cannot be decrypted without the original key.Launch the server:Bashnpm start
Access the application:Open http://localhost:3000 in your browser. Register your first account (minimum 10-character passphrase) to claim the admin role.7. RESTful API ReferenceAll endpoints except /api/auth/register and /api/auth/login require a valid session_token cookie. All POST, PUT, and DELETE endpoints additionally require the X-CSRF-Token header.Authentication EndpointsMethodEndpointAuth RequiredDescriptionPOST/api/auth/registerNoCreates a new user (role = 'admin' if first user, otherwise 'user').POST/api/auth/loginNoValidates credentials, sets HttpOnly JWT cookie, and returns user profile + csrfToken.POST/api/auth/logoutYesLogs event to audit_logs and clears session_token cookie.GET/api/auth/meYesReturns active session identity, role, and CSRF token.Encrypted Blog Post EndpointsMethodEndpointSigned URL (?sig=)DescriptionGET/api/posts?tag=&page=NoDecrypts and returns paginated posts visible to the caller, attaching fresh per-user HMAC sig tokens.GET/api/posts/:id?sig=YesVerifies HMAC signature and returns a single decrypted post.POST/api/postsNoEncrypts title and content via AES-256-GCM and stores a new post.PUT/api/posts/:id?sig=YesVerifies signature and ownership (author or admin), re-encrypts updated fields, and updates record.DELETE/api/posts/:id?sig=YesVerifies signature and ownership, permanently deleting the post and cascading comments.Encrypted Comment & Audit EndpointsMethodEndpointSigned URL (?sig=)DescriptionGET/api/posts/:id/comments?sig=YesVerifies post signature and returns decrypted comments with individual comment signatures.POST/api/posts/:id/comments?sig=YesVerifies post signature, encrypts comment text, and appends it to the thread.DELETE/api/comments/:id?sig=YesVerifies comment signature and ownership (author or admin) and deletes the comment.GET/api/admin/logsNo (admin only)Returns the 25 most recent security and tamper audit log entries.8. Security Verification & Testing ProtocolVerify Ciphertext Storage at Rest:Bashnode -e "const db = require('better-sqlite3')('secure_blog.db'); console.log(db.prepare('SELECT id, title_enc, content_enc FROM posts').all());"
Confirm that title_enc and content_enc output three colon-separated hex segments (iv:authTag:ciphertext) with unique IVs per record.Verify URL Anti-Tampering Defense:Click any post title to navigate to #/post/<uuid>?sig=<hmac>.Alter a single character in either <uuid> or <hmac> in the browser address bar and press Enter.Confirm that the session immediately terminates, redirects to the login screen, and logs URL_TAMPER_DETECTED in the audit_logs table.Verify Cross-User Link Isolation:Copy a signed post URL from User A's session and open it while logged in as User B.Because HMAC signatures incorporate userId, User B's request is rejected with 403 URL_TAMPERED.9. Production Deployment (Render / Cloud)Configure Cloud Web Service:Build Command: npm installStart Command: npm startPersistent Disk (Optional): Mount a persistent volume at /var/data so SQLite data persists across deployments.Environment Variables:NODE_ENV=production (enables Secure HTTPS-only cookie flag)DB_PATH=/var/data/secure_blog.db (only if using a persistent disk)JWT_SECRET=<64-char-hex>ENCRYPTION_KEY=<64-char-hex>URL_SIGNING_SECRET=<64-char-hex>
