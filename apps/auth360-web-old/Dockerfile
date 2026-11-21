FROM node:26.13.1-bookworm-slim AS build
WORKDIR /workspace
RUN npm install --global vite-plus@1.3.0
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .node-version ./
COPY apps/auth360-web-old/package.json apps/auth360-web-old/package.json
COPY apps/auth360-ui/package.json apps/auth360-ui/package.json
COPY packages/api-client/package.json packages/api-client/package.json
COPY packages/identity-core-ui/package.json packages/identity-core-ui/package.json
COPY packages/auth360-platform-api-client/package.json packages/auth360-platform-api-client/package.json
RUN vp install --frozen-lockfile
COPY vite.config.ts tsconfig.json ./
COPY apps/auth360-web-old apps/auth360-web-old
COPY packages/identity-core-ui packages/identity-core-ui
COPY packages/api-client packages/api-client
RUN vp run --filter @auth360/web-old build

FROM node:26.13.1-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000 SERVER_SHUTDOWN_TIMEOUT=25
COPY --from=build --chown=node:node /workspace/apps/auth360-web-old/.output ./.output
USER node
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", ".output/server/index.mjs"]
