# syntax=docker/dockerfile:1
#
# The gatehouse-issuer server.
#
#   docker build -t gatehouse-issuer .
#   docker run -p 8000:8000 \
#     -v $PWD/issuer.yaml:/etc/gatehouse-issuer/issuer.yaml:ro \
#     -v gatehouse-issuer-data:/var/lib/gatehouse-issuer \
#     gatehouse-issuer
#
# The config is mounted read-only. Keys and the session store live in the
# /var/lib/gatehouse-issuer volume, owned by an unprivileged user. Create
# the signing key once, before the first start:
#
#   docker run --rm -v ...same mounts... gatehouse-issuer keys init
#
# Dev mode (generated keys, the fake upstream, tokens marked dev):
#
#   docker run ... gatehouse-issuer serve --dev --host 0.0.0.0
#
# The image installs the [server] extra. For the store in Postgres or keys
# in Cloud KMS, name the extras when you build (decision B44):
#
#   docker build --build-arg EXTRAS=server,postgres,gcp-kms -t gatehouse-issuer .

FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY spec ./spec
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.13-slim
ARG EXTRAS=server
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    GATEHOUSE_ISSUER_CONFIG=/etc/gatehouse-issuer/issuer.yaml \
    GATEHOUSE_ISSUER_DATA_DIR=/var/lib/gatehouse-issuer
COPY --from=build /wheels /wheels
RUN case "$EXTRAS" in *[!a-z0-9,-]*|"") echo "EXTRAS is a comma-separated list of extras" >&2; exit 1;; esac \
 && pip install "$(ls /wheels/*.whl)[$EXTRAS]" && rm -rf /wheels \
 && useradd --system --uid 10001 --user-group --home-dir /var/lib/gatehouse-issuer --no-create-home issuer \
 && mkdir -p /var/lib/gatehouse-issuer && chown issuer:issuer /var/lib/gatehouse-issuer && chmod 700 /var/lib/gatehouse-issuer \
 && mkdir -p /etc/gatehouse-issuer
USER issuer
WORKDIR /var/lib/gatehouse-issuer
VOLUME /var/lib/gatehouse-issuer
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status != 200)"]
ENTRYPOINT ["gatehouse-issuer"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
