# CloudVault project guide

## Project structure

- `app/__init__.py`: Flask application factory, extensions, and S3 client.
- `app/auth.py`: registration, login, logout, and account audit events.
- `app/routes.py`: authenticated dashboard, encrypted upload, and download routes.
- `app/crypto_utils.py`: master-key validation and AES-256-GCM file/key operations.
- `app/storage_utils.py`: S3-compatible bucket and encrypted-object operations.
- `app/models.py`: users, encrypted-file metadata, and audit history.
- `app/templates/` and `app/static/`: responsive Jinja2 UI and styles.
- `tests/test_app.py`: isolated integration and encryption verification using Moto.
- `run.py`: local Flask entry point.

## Security rules

- Never write plaintext file contents or unwrapped encryption keys to disk.
- Never log keys, passwords, plaintext file contents, or credentials.
- Encrypt file bytes in memory using a fresh 256-bit DEK and 96-bit nonce before object storage.
- Wrap each DEK with the 256-bit `MASTER_KEY_B64` key. Do not store an unwrapped DEK.
- Use a unique random object key; do not use a user-provided filename as an object key.
- Verify file ownership before reading ciphertext or decrypting a file.
- Keep `.env`, the virtual environment, and SQLite instance data out of version control.
- Production deployments must supply strong `SECRET_KEY` and `MASTER_KEY_B64` values through a secret manager or environment; rotate encryption keys using a migration plan.

## Configuration and running

Copy the ignored local `.env` pattern into the deployment environment. `MASTER_KEY_B64` must be base64 for exactly 32 random bytes. S3-compatible storage defaults to MinIO at `http://127.0.0.1:9000`. Configure `S3_ENDPOINT_URL`, `S3_BUCKET`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_REGION` as needed.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run.py
```

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Tests use Moto and do not require a running MinIO server.
