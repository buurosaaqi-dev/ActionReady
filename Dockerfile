FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY actionready ./actionready
RUN python -m venv /opt/actionready \
    && /opt/actionready/bin/python -m pip install --no-cache-dir . \
    && /opt/actionready/bin/python -m pip uninstall -y setuptools wheel pip

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -y setuptools wheel pip \
    && python -c "import ensurepip, pathlib, shutil; shutil.rmtree(pathlib.Path(ensurepip.__file__).parent)" \
    && useradd --uid 10001 --create-home scanner
COPY --from=build /opt/actionready /opt/actionready
USER 10001
WORKDIR /repo
ENTRYPOINT ["/opt/actionready/bin/python", "-I", "-m", "actionready"]
CMD ["."]
