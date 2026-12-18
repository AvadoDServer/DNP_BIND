# Tools for test/lab/run.py: a pretend internet (root, TLD and domain name
# servers), the DAPPMANAGER's nsupdate, dig and a load generator.
# (the same image as on Docker Hub, from a mirror without a pull limit)
FROM public.ecr.aws/docker/library/debian:trixie-slim
RUN apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      bind9 bind9-dnsutils bind9-utils dnsperf iproute2 iptables python3 procps >/dev/null && \
    rm -rf /var/lib/apt/lists/*
COPY internet.py /usr/local/bin/internet
RUN chmod +x /usr/local/bin/internet
CMD ["sleep", "infinity"]
