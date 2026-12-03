# syntax=docker/dockerfile:1
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags='-s -w' -o /out/devguard-mcp ./cmd/mcp-server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/devguard-mcp /devguard-mcp
ENV MCP_TRANSPORT=http
ENV MCP_HTTP_ADDR=0.0.0.0:8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/devguard-mcp"]
