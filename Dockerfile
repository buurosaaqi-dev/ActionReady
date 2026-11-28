FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/actionready
COPY pyproject.toml README.md LICENSE ./
COPY actionready ./actionready
RUN python -m pip install --no-cache-dir . && useradd --uid 10001 --create-home scanner
USER 10001
WORKDIR /repo
ENTRYPOINT ["actionready"]
CMD ["."]
