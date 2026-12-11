FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /app
COPY app/ ./

RUN useradd --system --uid 10001 --home /nonexistent appuser \
    && mkdir -p /data/tmp \
    && chown -R appuser:appuser /data

USER appuser
EXPOSE 8080
VOLUME ["/data"]

CMD ["python", "/app/server.py"]
