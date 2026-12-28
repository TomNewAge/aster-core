FROM node:22.18-bookworm-slim
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev=false
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev
USER 10001:10001
ENV NODE_ENV=production
CMD ["node", "dist/peer-audit-receipt-server.js", "/run/aster/config/operator.json"]
