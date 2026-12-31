FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

COPY pyproject.toml README.md ./
COPY policies ./policies
COPY artifacts ./artifacts
COPY benchmarks ./benchmarks
COPY src ./src

RUN pip install --no-cache-dir -e .

EXPOSE 8000

CMD ["python", "-m", "trustsoc", "serve", "--host", "0.0.0.0"]
