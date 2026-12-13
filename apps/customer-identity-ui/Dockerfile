FROM node:24.22.0-bookworm-slim AS build
WORKDIR /workspace
RUN npm install --global vite-plus@1.3.0
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .node-version ./
COPY apps/auth360-ui/package.json apps/auth360-ui/package.json
COPY apps/customer-identity-ui/package.json apps/customer-identity-ui/package.json
COPY packages/api-client/package.json packages/api-client/package.json
COPY packages/customer-identity/customer-identity-api-client/package.json packages/customer-identity/customer-identity-api-client/package.json
COPY packages/identity-core-ui/package.json packages/identity-core-ui/package.json
COPY packages/customer-identity-console/package.json packages/customer-identity-console/package.json
COPY packages/auth360-platform-api-client/package.json packages/auth360-platform-api-client/package.json
COPY packages/auth360-ui-localization/package.json packages/auth360-ui-localization/package.json
COPY vendor/accord360-ui-0.7.0-833854b318cd.tgz vendor/accord360-ui-0.7.0-833854b318cd.tgz
RUN vp install --frozen-lockfile
COPY packages/auth360-ui-localization packages/auth360-ui-localization
COPY vite.config.ts tsconfig.json ./
COPY apps/customer-identity-ui apps/customer-identity-ui
COPY packages/customer-identity/customer-identity-api-client packages/customer-identity/customer-identity-api-client
COPY packages/identity-core-ui packages/identity-core-ui
COPY packages/customer-identity-console packages/customer-identity-console
RUN vp run --filter @auth360/customer-identity-ui build

FROM node:24.22.0-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3012 SERVER_SHUTDOWN_TIMEOUT=10
COPY --from=build --chown=node:node /workspace/apps/customer-identity-ui/.output ./.output
COPY --from=build --chown=node:node /workspace/apps/customer-identity-ui/scripts ./scripts
COPY --from=build --chown=node:node /workspace/apps/customer-identity-ui/src/server/config/config.server.ts ./src/server/config/config.server.ts
USER node
EXPOSE 3012
HEALTHCHECK --interval=10s --timeout=4s --start-period=10s CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/health/ready').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "scripts/start.mjs"]
