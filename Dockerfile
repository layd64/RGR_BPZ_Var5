# RGR fix: supported Node.js runtime (node:12 is end-of-life), reproducible install, non-root user
FROM node:20-alpine
ENV NODE_ENV=production
WORKDIR /home/node/app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY --chown=node:node . .
USER node
EXPOSE 4000
CMD ["node", "server.js"]
