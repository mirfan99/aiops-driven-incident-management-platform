FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
COPY incident_api.py analytics.py start.sh ./
RUN chmod 755 /app/start.sh && chown -R 10001:10001 /app
USER 10001:10001
EXPOSE 8080 8082
CMD ["/app/start.sh"]
