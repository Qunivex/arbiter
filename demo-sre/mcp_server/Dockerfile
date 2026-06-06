FROM python:3.11-slim
WORKDIR /app
COPY pyproject.toml ./
COPY devops_mcp ./devops_mcp
RUN pip install --no-cache-dir .
EXPOSE 9001
CMD ["uvicorn", "devops_mcp.main:app", "--host", "0.0.0.0", "--port", "9001"]
