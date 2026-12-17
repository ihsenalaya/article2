FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends swtpm && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
COPY --chmod=0555 exercise verify-evidence /lab/
COPY run.sh /lab/run.sh
USER 65532:65532
ENTRYPOINT ["/bin/sh","/lab/run.sh"]
