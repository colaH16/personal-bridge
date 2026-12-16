FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --disable-pip-version-check --no-cache-dir -r requirements.txt && pip check
COPY bridge ./bridge
USER 65532:65532
EXPOSE 8080
CMD ["python","-m","uvicorn","bridge.app:build","--factory","--host","0.0.0.0","--port","8080","--no-access-log","--no-proxy-headers","--workers","1"]
