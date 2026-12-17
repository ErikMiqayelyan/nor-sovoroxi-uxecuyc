FROM node:20-alpine
WORKDIR /app
COPY . .
ENV NODE_ENV=production DATA_DIR=/data PORT=10000
RUN mkdir -p /data && chown -R node:node /data /app
USER node
EXPOSE 10000
HEALTHCHECK CMD wget -qO- http://127.0.0.1:10000/healthz || exit 1
CMD ["node","server.js"]
