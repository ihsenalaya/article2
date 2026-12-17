FROM python:3.10-alpine@sha256:8ca9f9d0f4df2af674092e7e9d79ce7985e783cecfe070f8ea850801b6520bf7
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY wheel/ /tmp/wheel/
RUN pip install --no-cache-dir --no-index --find-links=/tmp/wheel cryptography==46.0.5
WORKDIR /app
COPY --chmod=0555 bao opa /app/
COPY --chmod=0444 *.py policy.rego /app/
USER 65532:65532
ENTRYPOINT ["python","-Bu","service.py"]
