# One image holds the server and the built web UI. It runs as the distroless
# nonroot user and has no shell. Build from the repository root:
#   docker build -f Dockerfile -t pentagi-backend:local .
# Compose's bake build asks for an fs.read grant, so it is not used here.

FROM node:24.22.3-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS web
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts
COPY frontend/ ./
RUN npm run build

FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS server
WORKDIR /src
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/pentagi ./cmd/pentagi

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=server /out/pentagi /app/pentagi
COPY --from=web /src/dist /app/web
EXPOSE 8443
ENTRYPOINT ["/app/pentagi"]
