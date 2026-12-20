FROM gcr.io/distroless/static-debian13:nonroot

ARG TARGETARCH
COPY --chmod=0755 mio-linux-${TARGETARCH} /usr/local/bin/mio
WORKDIR /opt/mio
ENTRYPOINT ["/usr/local/bin/mio", "-D", "."]
CMD ["run"]
