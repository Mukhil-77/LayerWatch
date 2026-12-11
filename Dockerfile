FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 LW_DATA_DIR=/data
WORKDIR /app
RUN useradd --create-home --uid 10001 layerwatch && mkdir /data && chown layerwatch /data
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend backend
COPY frontend frontend
USER layerwatch
WORKDIR /app/backend
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/health')" || exit 1
CMD ["python", "run.py", "--host", "0.0.0.0", "--port", "8000"]
