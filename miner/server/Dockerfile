# Build from miner/ after copying the .wasm into web/:  docker build -f server/Dockerfile .
FROM node:22-alpine
WORKDIR /app
COPY web web
COPY server server
ENV CHAIN_FILE=/data/chain.jsonl
VOLUME /data
EXPOSE 8080
CMD ["node", "server/server.js"]
