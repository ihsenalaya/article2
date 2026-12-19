FROM scratch AS manager
COPY --chmod=0555 manager /manager
USER 65532:65532
ENTRYPOINT ["/manager"]

FROM scratch AS agent
COPY --chmod=0555 agent /agent
USER 0:0
ENTRYPOINT ["/agent"]
