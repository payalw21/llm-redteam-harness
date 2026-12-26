FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && useradd --uid 10001 lab && chown lab /app
# The app itself, unmodified, from the commit pinned in compose.yaml.
COPY --from=dvla --chown=lab . /app
COPY server.py /srv/server.py
USER lab
CMD ["python", "/srv/server.py"]
