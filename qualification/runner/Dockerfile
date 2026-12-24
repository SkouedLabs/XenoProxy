# Qualification test runner: Playwright for Python with its browsers, plus the
# HTTP and scanning tools. Tools are installed at build time only: the qa
# networks have no route to the Internet.
ARG RUNNER_BASE
FROM ${RUNNER_BASE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    SSL_CERT_FILE=/qa/ca/ca.crt \
    REQUESTS_CA_BUNDLE=/qa/ca/ca.crt

# certutil adds the test CA to the browser trust store: certificate errors are never ignored.
USER root
RUN apt-get update && apt-get install -y --no-install-recommends libnss3-tools && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN SSL_CERT_FILE= REQUESTS_CA_BUNDLE= pip install --break-system-packages --require-hashes -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt

WORKDIR /qa
USER 10001:10001
CMD ["pytest", "--version"]
