FROM python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir Flask==3.1.3 waitress==3.0.2
COPY app.py index.html ui.css ui.js ./
USER 19438:19438
EXPOSE 8080
CMD ["waitress-serve","--listen=0.0.0.0:8080","--max-request-body-size=10000","app:app"]
