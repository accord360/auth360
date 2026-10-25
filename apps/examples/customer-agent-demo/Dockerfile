FROM node:24.22.0-alpine
WORKDIR /app
RUN apk add --no-cache su-exec
COPY apps/examples/customer-agent-demo/server.mjs ./
COPY apps/examples/customer-agent-demo/entrypoint.sh /usr/local/bin/demo-entrypoint
RUN chmod 755 /usr/local/bin/demo-entrypoint
EXPOSE 3022
ENTRYPOINT ["demo-entrypoint"]
CMD ["node", "server.mjs"]
