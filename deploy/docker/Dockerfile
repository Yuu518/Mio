FROM alpine:3.25

RUN apk add --no-cache ca-certificates tzdata
ARG TARGETARCH
COPY --chmod=0755 mio-linux-${TARGETARCH} /usr/local/bin/mio
USER 0:0
WORKDIR /opt/mio
ENTRYPOINT ["/usr/local/bin/mio", "-D", "."]
CMD ["run"]
