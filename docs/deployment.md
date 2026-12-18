# SOC Insight AI — Deployment Guide

## Prerequisites

- Python 3.10+ (3.12 recommended)
- pip
- (Optional) A Groq API key for AI-generated insights — the platform works fully without one, using rule-based fallbacks

## 1. Local Development Setup (Windows / VS Code)

### Clone or place the project

```cmd
cd C:\Users\<you>\Desktop
mkdir SOC_Insight_AI_Platform
cd SOC_Insight_AI_Platform
```

Place all `app/`, `frontend/`, `scripts/`, `tests/`, `data/` folders and root files (`requirements.txt`, `run.py`, `.env.example`, `pytest.ini`) here.

### Create and activate a virtual environment

```cmd
python -m venv venv
venv\Scripts\activate
```

You should see `(venv)` prefixed in your terminal prompt.

### Install dependencies

```cmd
pip install -r requirements.txt
```

> **Known compatibility note:** newer `bcrypt` releases (5.x) break `passlib`'s version detection. `requirements.txt` pins `bcrypt==4.0.1` to avoid this — do not upgrade bcrypt independently without testing login.

### Configure environment variables

```cmd
copy .env.example .env
```

Edit `.env` and set at minimum:

```
SECRET_KEY=<generate a long random string>
GROQ_API_KEY=<your key, or leave blank to use rule-based fallbacks>
```

Generate a strong `SECRET_KEY` with:

```cmd
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### Initialize the database

```cmd
python scripts\init_database.py
```

This creates all 11 tables and verifies storage directories under `data/`.

### Create an administrator account

```cmd
python scripts\create_admin_user.py
```

Follow the interactive prompts (or use `--non-interactive` with `--username`, `--email`, `--full-name`, `--password` flags for scripted setup).

### Seed MITRE ATT&CK reference data

```cmd
python scripts\seed_mitre_data.py
```

### (Optional) Generate sample data for testing

```cmd
python scripts\generate_sample_data.py --count 500
```

Then upload the generated files in `data/samples/` via the API or frontend to populate the database with realistic incidents.

### Run the backend

```cmd
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Verify it's running: open `http://localhost:8000/api/docs` in a browser.

### Run the frontend (separate terminal)

```cmd
venv\Scripts\activate
streamlit run frontend\app.py
```

Frontend will be available at `http://localhost:8501`.

### Run via the single entry point (optional)

If `run.py` is implemented to launch both processes:

```cmd
python run.py
```

## 2. Running Tests

```cmd
pytest
```

Configuration is in `pytest.ini` at the project root. Expect 229+ tests covering parsers, metrics, AI services, report generation, and full API integration.

## 3. Production Considerations

### Switch from SQLite to PostgreSQL

SQLite is fine for evaluation and small deployments. For production:

```
DATABASE_URL=postgresql://user:password@host:5432/soc_insight
```

Install the driver:

```cmd
pip install psycopg2-binary
```

No code changes needed — `app/database/session.py` uses `settings.DATABASE_URL` directly via SQLAlchemy.

### Run with a production ASGI setup

Do not use `--reload` in production. Run multiple workers behind a reverse proxy:

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4
```

Or use Gunicorn with the Uvicorn worker class:

```bash
pip install gunicorn
gunicorn app.main:app -w 4 -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:8000
```

### Reverse proxy (Nginx example)

```nginx
server {
    listen 80;
    server_name soc-insight.yourdomain.com;

    location /api/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location / {
        proxy_pass http://127.0.0.1:8501;
        proxy_set_header Host $host;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
```

Enable TLS (Let's Encrypt / Certbot) in front of this — never expose JWT-authenticated APIs over plain HTTP in production.

### Environment variables checklist for production

| Variable | Production guidance |
|---|---|
| `SECRET_KEY` | Long random value, stored in a secrets manager, never committed |
| `DEBUG` | `False` |
| `DATABASE_URL` | PostgreSQL connection string |
| `GROQ_API_KEY` | Set if AI features are required; otherwise leave blank |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Lower for higher-security environments (e.g., 60) |
| `CORS_ORIGINS` | Restrict to your actual frontend domain(s), not `localhost` |

### File storage at scale

`UPLOAD_DIR`, `REPORTS_DIR`, and `EXPORTS_DIR` default to local paths under `data/`. For multi-instance deployments, point these to a shared network volume or migrate the upload/report storage logic to S3-compatible object storage.

### Process management

Use a process supervisor (systemd, Supervisor, or a container orchestrator) to keep the Uvicorn/Gunicorn and Streamlit processes running and to handle restarts on failure. Example `systemd` unit for the backend:

```ini
[Unit]
Description=SOC Insight AI Backend
After=network.target

[Service]
User=socinsight
WorkingDirectory=/opt/soc-insight-ai
Environment="PATH=/opt/soc-insight-ai/venv/bin"
ExecStart=/opt/soc-insight-ai/venv/bin/gunicorn app.main:app -w 4 -k uvicorn.workers.UvicornWorker --bind 127.0.0.1:8000
Restart=always

[Install]
WantedBy=multi-user.target
```

### Logging

The app logs via Python's standard `logging` module to stdout (see `app/main.py` and `app/utils/logger.py`). In production, redirect stdout/stderr to a log aggregation system (CloudWatch, ELK, Loki) rather than relying on local files.

### Backups

Back up the database regularly. For SQLite, this is simply copying `soc_insight.db`. For PostgreSQL, use `pg_dump` on a schedule. Also back up `data/reports/` if generated reports must be retained beyond their in-app lifecycle.

## 4. Docker (Optional Reference Setup)

```dockerfile
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN python scripts/init_database.py

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4"]
```

Build and run:

```bash
docker build -t soc-insight-ai .
docker run -d -p 8000:8000 --env-file .env -v soc_data:/app/data soc-insight-ai
```

Mount a named volume for `/app/data` so uploads, reports, and the SQLite file persist across container restarts.

## 5. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `ModuleNotFoundError: No module named 'app'` | Running uvicorn from the wrong directory | Run from the project root, not inside `app/` |
| Login always returns 401 with correct password | `bcrypt`/`passlib` version mismatch | `pip install bcrypt==4.0.1` |
| Routes return 404 for everything except `/`, `/health`, `/info` | Stale FastAPI version or routers not registered | `pip install -r requirements.txt` to get the pinned FastAPI version; confirm `app/main.py` has all 8 `include_router` calls |
| Reports stuck in `generating` status | Background task exception | Check server logs; the `Report.error_message` field also stores the failure reason |
| AI insights return generic/rule-based text only | `GROQ_API_KEY` not set | This is expected fallback behavior, not a bug — set the key in `.env` to enable LLM-generated insights |