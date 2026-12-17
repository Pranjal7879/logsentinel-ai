FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY logsentinel ./logsentinel
COPY samples ./samples

RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"
# Default: run the API. Override to use the CLI, e.g.
#   docker run --rm -v /var/log:/logs:ro logsentinel-ai python -m logsentinel analyze /logs/auth.log
CMD ["uvicorn", "logsentinel.api:app", "--host", "0.0.0.0", "--port", "8000"]
