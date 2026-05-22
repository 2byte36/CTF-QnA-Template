FROM python:3.12-slim
WORKDIR /app
RUN groupadd -r ctf && useradd -r -g ctf -d /app -s /usr/sbin/nologin ctf
COPY --chown=ctf:ctf ./server.py ./server.py
COPY --chown=ctf:ctf ./qna.json ./qna.json
ENV CTF_HOST=0.0.0.0
ENV CTF_PORT=3636
# Idle timeout per recv in seconds. Empty = no timeout.
ENV CTF_TIMEOUT=
# Sliding-window rate limit per IP: max CTF_RATE_LIMIT connections per CTF_RATE_WINDOW seconds.
ENV CTF_RATE_LIMIT=10
ENV CTF_RATE_WINDOW=60
# CTF_FLAG must be supplied at runtime (docker-compose or `-e CTF_FLAG=...`).
USER ctf
EXPOSE 3636
CMD ["python3", "server.py"]
