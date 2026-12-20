FROM node:24-bookworm-slim AS web
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY base.json head.json ./
COPY --chown=10001:10001 backend/ backend/
RUN chown 10001:10001 backend
COPY examples/ examples/
COPY --from=web /app/frontend/out frontend/out
ENV CHAINTRACE_DATA=/data PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
CMD ["python","-m","uvicorn","backend.main:app","--host","0.0.0.0","--port","8790"]
