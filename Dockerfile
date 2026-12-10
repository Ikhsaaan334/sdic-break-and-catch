# Pinned by digest: every build starts from the same, supported base image (node:24-alpine).
FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts

COPY src ./src

USER node

EXPOSE 3000
CMD ["node", "src/server.js"]
