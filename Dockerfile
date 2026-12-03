# Image de l'application : base epinglee par digest, correctifs OS appliques, sans pip,
# utilisateur non-root (UID numerique, requis par runAsNonRoot de Kubernetes).
# python:3.13-slim (index multi-architecture) epingle par digest : la base ne change
# pas sans une modification relue du depot.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

# Lie l'image publiee (GHCR) au depot GitHub qui l'a construite
LABEL org.opencontainers.image.source="https://github.com/YassineDHML/tp4-devsecops-supply-chain" \
      org.opencontainers.image.description="Notes API (TP4 DevSecOps) : image construite, analysee, signee (Cosign) par le pipeline CI/CD"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DATA_DIR=/data

WORKDIR /srv

# Correctifs de securite Debian publies apres la construction de l'image de base
RUN apt-get update \
 && apt-get -y --no-install-recommends upgrade \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# pip est desinstalle apres usage : l'image finale ne contient plus d'installeur de
# paquets (surface d'attaque reduite, et plus de bibliotheques embarquees par pip).
RUN pip install -r requirements.txt && pip uninstall -y pip

COPY app/ ./app/
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser \
 && mkdir /data && chown 10001:10001 /data

USER 10001
EXPOSE 5000
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--chdir", "app", "app:app"]
