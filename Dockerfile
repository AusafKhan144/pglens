# Static pglens binary in an empty image (about 10 MB).
#   docker build -t pglens .
#   docker run --rm -v /var/log/postgresql:/logs pglens /logs/postgresql.log -o /logs/report.html
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev build-base
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && strip target/release/pglens

FROM scratch
COPY --from=build /src/target/release/pglens /pglens
ENTRYPOINT ["/pglens"]
