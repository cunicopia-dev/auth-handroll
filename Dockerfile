# handroll, standalone: one process, one port, Postgres behind it.
#
#   docker build -t handroll .
#   docker run --env-file .env -p 8788:8788 handroll
#
# The runtime image carries dist/, migrations/ and the production dependency
# tree. h3 and postgres are peer dependencies of the library — a Nuxt app
# brings its own — so the image installs them at the versions package.json
# declares, which is what makes this image a server rather than a library.

# ── build ─────────────────────────────────────────────────────────────
FROM node:22-alpine AS build
WORKDIR /app

# --ignore-scripts because the `prepare` script builds, and it cannot run
# before the sources are here.
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY tsconfig.json ./
COPY src ./src
COPY migrations ./migrations
RUN npm run build

# ── runtime dependencies ──────────────────────────────────────────────
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts \
 && npm install --no-save --no-package-lock --ignore-scripts \
      "h3@$(node -p "require('/app/package.json').peerDependencies.h3")" \
      "postgres@$(node -p "require('/app/package.json').peerDependencies.postgres")" \
 && npm cache clean --force

# ── runtime ───────────────────────────────────────────────────────────
FROM node:22-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production \
    HANDROLL_HOST=0.0.0.0 \
    HANDROLL_PORT=8788

COPY --from=deps /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
COPY migrations ./migrations

# `handroll` and `handroll-conform` on PATH, so
# `docker compose exec handroll handroll user create kc` is the obvious thing.
RUN chmod +x dist/cli/bin.js dist/conformance/bin.js \
 && ln -s /app/dist/cli/bin.js /usr/local/bin/handroll \
 && ln -s /app/dist/conformance/bin.js /usr/local/bin/handroll-conform

# node:22-alpine ships a `node` user (uid 1000). Nothing here is written to
# at runtime; the only state is in Postgres.
USER node

EXPOSE 8788

# /healthz is 200 only when the database answered, so this is a readiness
# check as much as a liveness one.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.HANDROLL_PORT||8788)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "dist/cli/bin.js", "serve"]
