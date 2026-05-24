# Secure Login System

A compact Flask + SQLite login app with:

- User registration and login
- Password hashing with bcrypt
- Input validation
- Parameterized SQLite queries to prevent SQL injection
- Session-based authentication with logout
- CSRF protection for form posts
- Optional TOTP two-factor authentication

## Run locally

```powershell
python -m pip install -r requirements.txt
$env:SECRET_KEY = "replace-with-a-long-random-secret"
python app.py
```

Open `http://127.0.0.1:5000`.

By default, the SQLite database is stored in the system temp directory for easy local testing. Set `DATABASE_URL` to use a persistent custom SQLite file path.

For HTTPS deployments, also set:

```powershell
$env:SESSION_COOKIE_SECURE = "1"
```

## Test

```powershell
python -m unittest discover -s tests
```
