FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /devoidc ./cmd/devoidc

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /devoidc /devoidc
EXPOSE 3010
ENTRYPOINT ["/devoidc"]
CMD ["-addr", ":3010"]
