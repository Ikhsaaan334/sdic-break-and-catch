# Pinned by digest: every build starts from the same, supported base image (node:24-alpine).
FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4

WORKDIR /app

COPY package*.json ./
# The application needs only the node binary at run time. npm, corepack and yarn are removed
# together with the npm cache, so nothing in the running container can install a package.
RUN npm ci --omit=dev --ignore-scripts \
    && rm -rf /root/.npm /usr/local/lib/node_modules /opt/yarn* \
    && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg

COPY src ./src

USER node

EXPOSE 3000

# The image reports whether the application still answers, so a container that hangs can be restarted.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT:-3000}/health" || exit 1

CMD ["node", "src/server.js"]
