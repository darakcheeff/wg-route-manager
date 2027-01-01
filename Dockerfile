FROM python:3.12-alpine

RUN apk add --no-cache iproute2 wireguard-tools curl

WORKDIR /app
COPY app.py /app/app.py

ENV BIND_HOST=127.0.0.1 \
    BIND_PORT=8085 \
    WG_IFACE=wg0 \
    DATA_FILE=/data/routes.json \
    DNS_REFRESH_SEC=300

CMD ["python3", "/app/app.py"]
