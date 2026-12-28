FROM python:3.12-slim

WORKDIR /app
COPY db.py safenest_server.py ./

ENV HOST=0.0.0.0
ENV PORT=8765
ENV SAFENEST_DB=/data/safenest.db

VOLUME ["/data"]
EXPOSE 8765

CMD ["python3", "safenest_server.py"]
