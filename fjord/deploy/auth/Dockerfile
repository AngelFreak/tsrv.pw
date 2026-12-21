FROM alpine:3.23 AS build
COPY release.tar.gz /tmp/
RUN cd /tmp && echo "ce2526b633ce3eec06680fae2f26060dc8cef3a92cdbc376410b28bcca6c97e1  release.tar.gz" | sha256sum -c - && tar xzf release.tar.gz authelia && chmod 755 authelia
FROM alpine:3.23
COPY --from=build /tmp/authelia /usr/local/bin/authelia
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/authelia"]
CMD ["--config","/config/configuration.yml"]
