FROM gcr.io/distroless/static-debian12
COPY verinom /usr/local/bin/verinom
ENTRYPOINT ["/usr/local/bin/verinom"]
CMD ["-config", "/etc/verinom/verinom.yaml"]
