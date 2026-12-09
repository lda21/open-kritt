FROM node:24.1.0-alpine3.20

WORKDIR /app

# git is used only for `git ls-remote` (branch/tag listing and ref resolution for GitHub and
# Azure DevOps, src/lib/repositoryRefs.js). No repository is cloned here.
RUN apk add --no-cache git
# Accounts sign-in for Google (Gemini CLI) needs a pseudo-terminal (util-linux `script`).
# Cursor's agent ships a glibc Node build, so it runs through gcompat on Alpine.
RUN apk add --no-cache util-linux-misc gcompat libstdc++ curl

# Install deps + generate the Prisma client at build time. (The compose file also
# bind-mounts the source for live editing, with an anonymous volume keeping
# node_modules, so deps are installed again on first start to be safe.)
COPY package*.json ./
RUN npm install
RUN npm install --global --no-audit --no-fund @openai/codex@0.174.0 \
    && codex --version \
    && npm install --global --no-audit --no-fund --allow-scripts=@anthropic-ai/claude-code @anthropic-ai/claude-code@2.1.332 \
    && npm install --global --no-audit --no-fund @google/gemini-cli@0.73.0 \
    && gemini --version
# Same pinned, checksummed Cursor Agent as the engine image (used only for `login`/`status`).
ARG TARGETARCH
ARG CURSOR_AGENT_VERSION=2026.07.09-a3815c0
RUN case "${TARGETARCH:-amd64}" in \
      amd64) cursor_arch=x64; cursor_sha256=c7c1f32249cedb99cc20cd4eed1f9308dc2299a78c283bbc6efd6d658cd4977e ;; \
      arm64) cursor_arch=arm64; cursor_sha256=11b2b6801136a11a3632a4b1080ea3bfc7d97d0a68382be9ede1faf5333207fb ;; \
      *) echo "unsupported Cursor Agent architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://downloads.cursor.com/lab/${CURSOR_AGENT_VERSION}/linux/${cursor_arch}/agent-cli-package.tar.gz" -o /tmp/cursor-agent.tar.gz \
    && echo "${cursor_sha256}  /tmp/cursor-agent.tar.gz" | sha256sum -c - \
    && mkdir -p "/opt/cursor-agent/versions/${CURSOR_AGENT_VERSION}" \
    && tar --strip-components=1 -xzf /tmp/cursor-agent.tar.gz -C "/opt/cursor-agent/versions/${CURSOR_AGENT_VERSION}" \
    && ln -s "/opt/cursor-agent/versions/${CURSOR_AGENT_VERSION}/cursor-agent" /usr/local/bin/cursor-agent \
    && rm /tmp/cursor-agent.tar.gz
COPY . .
RUN npx prisma generate

EXPOSE 3002

# On start: ensure deps + client are present (handles the mounted-volume case),
# apply the schema idempotently (covers a persisted-but-empty DB), then launch.
CMD ["sh", "-c", "npm install && npx prisma generate && npm run migrate && node src/server.js"]
