# CloudVault

CloudVault is a Flask-based encrypted cloud file-storage web application built on **AWS S3** and **SQLite**, designed to reduce risks from S3 misconfigurations, exposed raw objects, and single-factor account compromise.

## What It Does
- **In-Memory Envelope Encryption (AES-256-GCM):** Encrypts uploaded files in memory before they leave the application so only ciphertext is stored in S3. Each file uses a unique Data Encryption Key (DEK), and each DEK is wrapped with a 256-bit master key (`MASTER_KEY_B64`) before metadata is persisted.
- **Randomized Object Storage:** Stores ciphertexts in S3 under UUID object keys rather than original filenames, keeping bucket listings opaque.
- **Step-Up Verification & Separate Credentials:** Combines email-confirmed onboarding (via SMTP) and collision-checked `vault_xxxxxx` user IDs with separate secrets for login, encryption/decryption, and deletion (`delete_pin`).
- **Cloud Bucket Inspector:** Surfaces S3 object inventory along with truncated hex and lossy text previews of stored ciphertext so reviewers can verify objects are unreadable at rest without exposing plaintext.
- **Integrity & Audit Logging:** Tracks file metadata (including `sha256_hex`, MIME type, nonces, and wrapped DEKs) alongside immutable `AuditLog` records for uploads, downloads, deletions, and failed cryptographic or authorization attempts.

## Data & Security Boundaries
- **Storage Split:** S3 holds encrypted object payloads; SQLite holds user accounts, wrapped DEKs, nonces, file metadata, and audit history.
- **Size & Lifecycle Constraints:** Uploads are capped at 16 MB and processed in memory rather than written to persistent local file shares.
- **Key Continuity:** Recovering existing files depends on retaining the active master key (or rewrapping stored DEKs prior to rotation); losing it renders stored ciphertexts unrecoverable.
