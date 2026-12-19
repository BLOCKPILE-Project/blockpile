# The clean machine where every compatibility check runs.
# Ubuntu 24.04, like the target machine in the plans, plus the
# basic tools that the minimal Docker image leaves out.
# Built once, automatically, by sandbox.py.
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      sudo procps iproute2 iptables psmisc lsof curl netcat-openbsd \
      python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
