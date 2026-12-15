FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends make && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir -e ".[dev]"
COPY . .
# Mock mode only by default; no network needed.
ENV KUBECONTAIN_ALLOW_NETWORK=0
CMD ["make", "test", "smoke"]
