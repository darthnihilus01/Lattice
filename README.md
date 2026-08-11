# Personal Memory Engine — Week 1 Backend

FastAPI + PostgreSQL foundation for provenance-tracked, field-level-encrypted
observation storage.

---

## Architecture at a glance

```
┌──────────┐   JWT    ┌─────────────────────────────────┐
│  Client  │ ────────► │  FastAPI (uvicorn)               │
└──────────┘          │                                 │
                      │  POST /auth/register             │
                      │  POST /auth/token                │
                      │  POST /observations              │
                      │  GET  /observations              │
                      │  GET  /observations/{id}         │
                      │  DELETE /observations/{id}       │
                      └──────────────┬──────────────────┘
                                     │ asyncpg
                      ┌──────────────▼──────────────────┐
                      │  PostgreSQL 16                   │
                      │  tables: users, observations     │
                      └─────────────────────────────────┘
```

### Envelope encryption

```
Master key (env var, never in DB)
    │
    ├─ wraps ──► per-user data key (stored encrypted in users.encryption_key_encrypted)
    │
    └─ per-user data key unwrapped per-request (local var only)
              │
              ├─ encrypts raw_content_encrypted
              └─ encrypts normalized_content_encrypted  (null until Week 2)
```

---

## Required environment variables

| Variable | Description |
|---|---|
| `DATABASE_URL` | `postgresql+asyncpg://user:pass@host:5432/dbname` |
| `MASTER_ENCRYPTION_KEY` | 32-byte master key, **hex-encoded** (64 hex chars) |
| `JWT_SECRET` | Any long random string |
| `JWT_ALGORITHM` | Default `HS256` |
| `JWT_EXPIRE_DAYS` | Default `7` |

### Generate secrets quickly

```bash
# 32-byte master encryption key (64 hex chars):
python -c "import secrets; print(secrets.token_hex(32))"

# JWT secret (URL-safe, 48 bytes):
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

---

## Local setup (two options)

### Option A — Docker Compose (recommended, zero local Postgres install)

```bash
# 1. Clone and enter the repo
cd Lattice

# 2. Create your .env from the example
cp .env.example .env
# Edit .env — fill in MASTER_ENCRYPTION_KEY and JWT_SECRET

# 3. Start everything
docker compose up --build

# App:      http://localhost:8000
# Docs:     http://localhost:8000/docs
# Postgres: localhost:5432 (user=lattice, pass=lattice, db=lattice)
```

### Option B — Local Python + existing Postgres

```bash
# 1. Create a virtualenv
python -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Create the database in Postgres
createdb lattice    # or use psql

# 4. Configure environment
cp .env.example .env
# Edit DATABASE_URL, MASTER_ENCRYPTION_KEY, JWT_SECRET

# 5. Run
uvicorn app.main:app --reload
```

Tables are auto-created on first startup (`CREATE TABLE IF NOT EXISTS`).
No migration tooling is needed yet.

---

## Interactive API docs

Once the server is running:

- **Swagger UI** — http://localhost:8000/docs  
- **ReDoc**      — http://localhost:8000/redoc

---

## curl walkthrough

All examples assume the server is at `http://localhost:8000`.

### 1 — Register

```bash
curl -s -X POST http://localhost:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com", "password": "supersecret123"}' \
  | jq .
```

Response:
```json
{
  "access_token": "<JWT>",
  "token_type": "bearer"
}
```

### 2 — Login (obtain a fresh token)

```bash
# OAuth2 password form — note: username field holds the email
curl -s -X POST http://localhost:8000/auth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=alice@example.com&password=supersecret123" \
  | jq .
```

Response:
```json
{
  "access_token": "<JWT>",
  "token_type": "bearer"
}
```

### 3 — Store your token

```bash
TOKEN="<paste the access_token value here>"
```

### 4 — Create an observation

```bash
curl -s -X POST http://localhost:8000/observations \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "raw_content": "Noticed I focus best between 06:00 and 09:00.",
    "source_type": "manual",
    "confidence": 0.85
  }' | jq .
```

Response (decrypted, ready to use — nothing is stored in plaintext):
```json
{
  "id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "user_id": "...",
  "captured_at": "2026-08-11T05:00:00Z",
  "source_type": "manual",
  "source_reference": null,
  "raw_content": "Noticed I focus best between 06:00 and 09:00.",
  "normalized_content": null,
  "confidence": 0.85,
  "processing_status": "captured",
  "created_at": "...",
  "updated_at": "..."
}
```

### 5 — List observations

```bash
curl -s http://localhost:8000/observations \
  -H "Authorization: Bearer $TOKEN" \
  | jq .
```

Returns an array of `ObservationOut` objects, most-recent `captured_at` first.

### 6 — Fetch one observation

```bash
OBS_ID="<paste id from step 4>"

curl -s http://localhost:8000/observations/$OBS_ID \
  -H "Authorization: Bearer $TOKEN" \
  | jq .
```

### 7 — Hard-delete an observation

```bash
curl -s -X DELETE http://localhost:8000/observations/$OBS_ID \
  -H "Authorization: Bearer $TOKEN" \
  -o /dev/null -w "%{http_code}\n"
# → 204

# Confirm it's gone:
curl -s http://localhost:8000/observations/$OBS_ID \
  -H "Authorization: Bearer $TOKEN" \
  -o /dev/null -w "%{http_code}\n"
# → 404
```

### 8 — Verify ciphertext in the database

```bash
# Connect to Postgres directly and inspect the raw row:
docker compose exec postgres psql -U lattice -d lattice \
  -c "SELECT id, source_type, LEFT(raw_content_encrypted, 60) AS enc_preview FROM observations;"
```

You'll see something like:
```
enc_preview: dGhpcyBpcyBub3QgcGxhaW50ZXh0:...
```

The plaintext "Noticed I focus best…" never appears there.

---

## Security notes

| Property | Mechanism |
|---|---|
| Passwords | bcrypt via passlib — never stored plaintext |
| JWT | HS256, 7-day expiry, `JWT_SECRET` in env |
| Per-user data isolation | Each user has a unique AES-256 data key |
| Master key scope | Only wraps/unwraps per-user keys; never encrypts content |
| Data key lifetime | Unwrapped in-request local var only — not cached |
| `raw_content` immutability | No UPDATE path exists in this layer |
| Hard deletes | `DELETE FROM` — no soft-delete flag |

---

## Out of scope (Week 1)

- ASR / voice transcription
- LLM entity/event extraction
- normalized_content population (filled by Week 2+ extractor)
- Migration tooling (tables auto-created)
- Rate limiting, refresh tokens, email verification
