FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY sia_guard /app/sia_guard
COPY services /app/services
COPY config /app/config
COPY demo_environment /app/demo_environment

EXPOSE 8000
