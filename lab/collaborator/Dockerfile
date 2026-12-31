FROM python:3.12-slim
WORKDIR /app
COPY server.py .
# HTTP always; DNS (udp) and SMTP too. Map 53/udp to 5353 to catch lookups for a delegated zone.
ENV HOST=0.0.0.0 PORT=8099 DNS_PORT=5353 SMTP_PORT=2525
EXPOSE 8099 5353/udp 2525
RUN mkdir -p /data && chown nobody /data
USER nobody
CMD ["python", "server.py"]
