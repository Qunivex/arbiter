# Arbiter — a single, dependency-light image. PyYAML is the only extra.
FROM python:3.12-slim

WORKDIR /app
COPY arbiter ./arbiter
COPY pyproject.toml README.md ./

RUN pip install --no-cache-dir pyyaml

ENV ARBITER_HOST=0.0.0.0
EXPOSE 8000 8001 9000

# Runs PDP (8000) + admin console (8001) + MCP proxy (9000) in one process.
CMD ["python", "-m", "arbiter", "run"]
