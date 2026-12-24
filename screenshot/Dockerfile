# Headless Chromium for the screenshot service.
#
# The base is Microsoft's Playwright image: Chromium and its system libraries
# come pinned with the matching Python package. Alpine (musl) is not an option
# for this, since Playwright's browser builds are glibc only. The tag must match
# the version of the Python package installed below.
#
# This image is deliberately not the backend image: it has no XenoProxy code,
# no database driver and no secret. The process-creation guard of the backend
# cannot run here, because Chromium starts child processes by design.
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

# The base ships the browsers and their libraries, not the Python package that
# drives them. The version must equal the image tag, or Playwright looks for a
# browser build that is not on disk. The system Python is externally managed
# (PEP 668), and this image holds nothing else to protect.
# The installers and download tools go with the last use of them.
COPY requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --break-system-packages --require-hashes -r /tmp/requirements.lock \
 && rm /tmp/requirements.lock \
 && pip uninstall -y --break-system-packages setuptools \
 && rm -rf /usr/bin/pip* /usr/local/bin/pip* /usr/lib/python3/dist-packages/pip* \
      /usr/local/lib/python3.12/dist-packages/pip* \
      /usr/bin/apt* /usr/bin/dpkg* /usr/bin/curl /usr/bin/wget

WORKDIR /app
COPY --chown=1000:1000 guard.py service.py ./

# The image's own unprivileged account; the container also runs with no
# capability and no-new-privileges from the compose file.
USER 1000:1000

EXPOSE 8080

HEALTHCHECK --interval=20s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"]

ENTRYPOINT ["python", "/app/service.py"]
