# syntax=docker/dockerfile:1
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml LICENSE NOTICE THIRD_PARTY_NOTICES.md README.md ./
COPY src ./src

RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.12-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 gatedagent \
    && useradd --system --uid 10001 --gid gatedagent --home /var/lib/gatedagent --shell /usr/sbin/nologin gatedagent \
    && mkdir -p /etc/gatedagent /var/lib/gatedagent /config /data \
    && chown -R gatedagent:gatedagent /etc/gatedagent /var/lib/gatedagent /config /data

COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir /wheels/*.whl \
    && rm -rf /wheels

USER gatedagent
WORKDIR /var/lib/gatedagent

ENTRYPOINT ["gatedagent"]
CMD ["--help"]
