FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

# Alpine links against musl, for which an upstream project may ship no wheel.
# The toolchain is here so such a dependency builds from source; it stays in
# this stage and never reaches the runtime image.
RUN apk add --no-cache \
      build-base \
      libffi-dev \
      openssl-dev \
      postgresql-dev \
      cargo

WORKDIR /build
COPY requirements.lock requirements-audit.lock ./
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes -r requirements.lock

# The audit gate fails the build, it does not warn. The tool has an environment
# of its own, so that none of its dependencies reach the runtime image.
RUN python -m venv /opt/audit \
 && /opt/audit/bin/pip install --require-hashes -r requirements-audit.lock \
 && /opt/audit/bin/pip-audit --strict --progress-spinner off --disable-pip -r requirements.lock \
 && rm -rf /opt/audit

# Compiled artefacts and test suites of the dependencies are dead weight at
# runtime, and the C sources left by a source build are the largest part of it.
RUN find /opt/venv -name "*.pyc" -delete \
 && find /opt/venv -name "__pycache__" -type d -prune -exec rm -rf {} + \
 && find /opt/venv -name "tests" -type d -prune -exec rm -rf {} + \
 && find /opt/venv -name "*.c" -delete \
 && find /opt/venv -name "*.h" -delete \
 && find /opt/venv -name "*.pyx" -delete


# The suite runs against the same resolved dependency set as production, with
# the development extras on top. Declared here rather than assembled in the
# CI file so that running the tests locally and running them on a runner are
# the same command.
FROM builder AS test

COPY requirements-dev.lock ./
RUN /opt/venv/bin/pip install --require-hashes -r requirements-dev.lock

ENV PATH="/opt/venv/bin:$PATH"     PYTHONPATH=/src     PYTHONDONTWRITEBYTECODE=1
WORKDIR /src


# Security scan runner: same dependency set as the backend, plus the scanners.
# `docker build --target scan ./backend` fails on any finding (bandit on the
# source, pip-audit on the resolved dependencies), so it works as a gate in CI
# as well as by hand. The source is copied in only here, not in `test`.
FROM test AS scan

COPY bandit.yaml requirements-dev.lock ./
COPY app ./app
RUN bandit -r app -c bandit.yaml -ll --exit-zero -f txt -o /tmp/bandit-report.txt \
 && cat /tmp/bandit-report.txt \
 && bandit -r app -c bandit.yaml -ll \
 && pip-audit --strict --progress-spinner off --disable-pip -r requirements-dev.lock


# The runtime copies this environment: pip has no use once the packages are in.
FROM builder AS venv

RUN /opt/venv/bin/pip uninstall -y pip


FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH=/app \
    HOME=/tmp

# libseccomp backs the in-process filter that denies process creation;
# libpq is what asyncpg needs at runtime. Nothing else is added, and the
# package manager's index is not kept. The upgrade brings the fixes published
# since the pinned base was built.
RUN apk upgrade --no-cache \
 && apk add --no-cache libseccomp libpq \
 && addgroup -g 10001 -S xenoproxy \
 && adduser -u 10001 -G xenoproxy -S -H -s /sbin/nologin xenoproxy

# No shell, package manager or pip is left for injected code to call. The apk
# database stays, so that image scanners still see what is installed. Nothing can
# use the shell form of RUN after this line.
RUN rm -rf /usr/local/bin/pip* /usr/local/lib/python3.13/ensurepip \
      /usr/local/lib/python3.13/site-packages/pip* \
 && rm -f /sbin/apk /usr/sbin/apk /usr/bin/ssl_client \
      $(busybox --list-full | sed 's|^|/|') /bin/busybox /usr/bin/busybox

COPY --from=venv /opt/venv /opt/venv
WORKDIR /app
COPY --chown=10001:10001 alembic.ini ./
COPY --chown=10001:10001 migrations ./migrations
COPY --chown=10001:10001 app ./app
COPY --chown=10001:10001 entrypoint.py ./entrypoint.py

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"]

ENTRYPOINT ["python", "/app/entrypoint.py"]
CMD ["api"]
