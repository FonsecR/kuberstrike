FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY kuberstrike ./kuberstrike

RUN pip install --no-cache-dir . && useradd -m -u 1000 auditor
USER auditor

ENTRYPOINT ["kuberstrike"]
CMD ["--help"]
