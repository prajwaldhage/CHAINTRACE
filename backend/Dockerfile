FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CHAINTRACE_DATA=/data
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data /app/backend && chown 10001:10001 /data /app/backend
COPY base.json head.json ./
COPY examples/ examples/
COPY backend/*.py backend/
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
