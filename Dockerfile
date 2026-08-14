FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    LURITH_TS_GRAMMAR_DIR=/opt/lurith/tree-sitter \
    LURITH_DATA_DIR=/data \
    PORT=8080

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir --no-compile -r requirements.txt
COPY . .

# Grammar downloads happen only during the image build. Runtime parser loading uses
# the verified shared objects directly and has no network fallback.
RUN python scripts/bake_tree_sitter.py --cache-dir "$LURITH_TS_GRAMMAR_DIR" \
    && python -c "from lurith.syntax import verify_parser_readiness; print(verify_parser_readiness())" \
    && groupadd --gid 10001 botuser \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin botuser \
    && mkdir -p "$LURITH_DATA_DIR" \
    && chown 10001:10001 "$LURITH_DATA_DIR"

# The entrypoint fixes ownership on a newly mounted Fly volume, immediately drops
# root/group privileges, and execs the bot so platform signals reach it directly.
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import os,urllib.request; os.setgroups([]); os.setgid(10001); os.setuid(10001); urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).read()"
ENTRYPOINT ["python", "scripts/container_entrypoint.py"]
CMD ["python", "bot.py"]
