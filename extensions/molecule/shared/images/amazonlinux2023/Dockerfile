FROM docker.io/library/amazonlinux:2023

ENV container=docker

# gnupg2-minimal has no gpg-agent, which gpg needs to make the signing key
# of build-dummy-sensor.sh, so swap it for the full gnupg2.
RUN dnf -y swap gnupg2-minimal gnupg2 \
    && dnf -y install systemd python3 python3-dnf sudo rpm-build rpm-sign \
    && dnf clean all

STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
