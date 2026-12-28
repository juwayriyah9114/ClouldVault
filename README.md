# CloudVault

CloudVault is a Flask application for storing files in AWS S3 after encrypting them in memory with AES-256-GCM. Each upload receives a fresh data-encryption key (DEK); the DEK is itself encrypted with the configured 256-bit master key before its metadata is stored in SQLite.

## Local setup

The local `.env` file is generated with random development keys and is excluded from version control. To set up the app in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run.py
```

Open `http://127.0.0.1:5000`. Configure `S3_BUCKET` (or `S3_BUCKET_NAME`), `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_REGION` in `.env` for AWS S3 access. The app verifies the bucket at startup and creates it if it does not exist.

New accounts confirm their email before setting a Login Password and separate 4-to-6 digit Delete PIN. Configure `MAIL_SERVER`, `MAIL_PORT`, `MAIL_USERNAME`, and `MAIL_PASSWORD` in `.env` for Gmail SMTP; use a Gmail app password for `MAIL_PASSWORD`.

Uploads are limited to 16 MB. Files are held in memory during encryption and decryption; only ciphertext is sent to object storage. The SQLite database stores account data, encrypted DEKs, nonces, filenames, MIME types, and audit events.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

The test suite mocks SMTP and uses Moto's in-process S3 mock, so it does not send email or connect to AWS. For deployment, supply strong, persistent `SECRET_KEY` and base64-encoded 32-byte `MASTER_KEY_B64` values through an appropriate secret-management mechanism. Losing or rotating the master key without rewrapping stored DEKs will make stored files unrecoverable.
