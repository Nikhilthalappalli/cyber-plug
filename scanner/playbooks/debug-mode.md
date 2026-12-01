# Disable debug features outside development

**Why it matters.** Debug modes expose stack traces, settings and, for Werkzeug, an interactive console.

**Fix**
- Read debug flags from the environment and default them to off.
- Django: `DEBUG = os.environ.get("DJANGO_DEBUG") == "1"`, and list real hosts in `ALLOWED_HOSTS`.
- Flask: never call `app.run(debug=True)` in deployed code; serve with gunicorn/uvicorn.

```python
app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
```

**References:** CWE-489, CWE-644.
