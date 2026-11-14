FROM python:3.13.7-slim-bookworm AS local
RUN pip install --no-cache-dir argon2-cffi==25.1.0
COPY initialize.py configure.py state.py platform_initialize.py reconcile.py /opt/auth360/
ENTRYPOINT ["python", "/opt/auth360/initialize.py"]

FROM python:3.13.7-slim-bookworm AS kubernetes
COPY configure.py state.py /opt/auth360/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["python", "/opt/auth360/configure.py"]

FROM local AS compose
