FROM node:26.13.1-alpine3.23@sha256:39d8c143e60e99ae98f014bebea1e72fc96d3c9bdf9504bc3a27af5c05bfa39f AS builder

ENV NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false \
    CI=true

WORKDIR /build
COPY package.json package-lock.json ./

# Install scripts are disabled: a dependency must not run code at install time.
RUN npm config set ignore-scripts true \
 && npm ci \
 && npm audit --audit-level=high

COPY tsconfig.json vite.config.ts tailwind.config.js postcss.config.js index.html ./
COPY public ./public
COPY src ./src

RUN npm run build


FROM nginxinc/nginx-unprivileged:1.31-alpine-slim@sha256:a8cb0f33d51fa107c96fd2bd3a71aaf564ec131e9d2bdf8700944f0ed8b170d7 AS runtime

USER root
# The package manager goes once the fixes published since the pinned base are in.
# The shell stays: the image's entrypoint and the health probe need it.
RUN apk upgrade --no-cache \
 && rm -f /sbin/apk /usr/sbin/apk \
 && rm -rf /usr/share/nginx/html/* \
 && mkdir -p /tmp/nginx \
 && chown -R 101:101 /tmp/nginx
COPY --from=builder --chown=101:101 /build/dist /usr/share/nginx/html
COPY --chown=101:101 nginx-site.conf /etc/nginx/conf.d/default.conf

USER 101:101

EXPOSE 8081

HEALTHCHECK --interval=15s --timeout=4s --start-period=10s --retries=4 \
  CMD ["/bin/sh", "-c", "wget -q -O /dev/null http://127.0.0.1:8081/healthz || exit 1"]

CMD ["nginx", "-g", "daemon off;"]
