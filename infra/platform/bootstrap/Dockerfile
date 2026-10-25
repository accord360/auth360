FROM python:3.13.7-slim-bookworm
RUN pip install --no-cache-dir argon2-cffi==25.1.0
COPY initialize.py configure.py platform_initialize.py reconcile.py /opt/auth360/
ENTRYPOINT ["python", "/opt/auth360/initialize.py"]
