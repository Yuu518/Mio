FROM gcr.io/distroless/static-debian13:nonroot

COPY --chmod=0755 mio-linux-amd64 /usr/local/bin/mio
WORKDIR /opt/mio
ENTRYPOINT ["/usr/local/bin/mio", "-D", "."]
CMD ["run"]
