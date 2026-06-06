FROM python:3.11-slim
WORKDIR /app
COPY pyproject.toml ./
COPY sre_autopilot ./sre_autopilot
RUN pip install --no-cache-dir .
ENTRYPOINT ["python", "-m", "sre_autopilot.cli"]
