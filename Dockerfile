FROM python:3.15-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 1000 kaged
WORKDIR /app
COPY pyproject.toml requirements.txt ./
COPY kaged ./kaged
RUN pip install --no-cache-dir --no-deps .
USER kaged
EXPOSE 8792
CMD ["kaged", "serve", "--host", "0.0.0.0", "--port", "8792"]
