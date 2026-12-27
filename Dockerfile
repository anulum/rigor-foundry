# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Non-root CLI image

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder

WORKDIR /build
COPY requirements/bootstrap.txt requirements/bootstrap.txt
RUN python -m pip install --no-cache-dir --require-hashes -r requirements/bootstrap.txt

COPY LICENSE NOTICE README.md pyproject.toml ./
COPY LICENSES/ LICENSES/
COPY src/ src/
RUN python -m build --wheel --no-isolation

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

LABEL org.opencontainers.image.title="RigorFoundry"
LABEL org.opencontainers.image.description="Evidence-bound repository auditing and remediation planning"
LABEL org.opencontainers.image.source="https://github.com/anulum/rigor-foundry"
LABEL org.opencontainers.image.licenses="Apache-2.0 AND AGPL-3.0-or-later"
LABEL org.opencontainers.image.vendor="ANULUM / Fortis Studio"

# Freeze security upgrades independently of the older digest-pinned base image. The git
# version is the frozen snapshots' own; a snapshot that carries another one fails the build.
RUN sed -i \
        -e 's|URIs: http://deb.debian.org/debian$|URIs: https://snapshot.debian.org/archive/debian/20261225T202854Z|g' \
        -e 's|URIs: http://deb.debian.org/debian-security$|URIs: https://snapshot.debian.org/archive/debian-security/20261224T154318Z|g' \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/99snapshot \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git=1:2.47.3-0+deb13u1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --no-log-init --uid 10001 rigor \
    && chage --lastday -1 rigor \
    && rm -f /etc/shadow- /var/cache/ldconfig/aux-cache \
        /var/log/apt/history.log /var/log/apt/term.log /var/log/dpkg.log

COPY --from=builder /build/dist/*.whl /tmp/
COPY --chmod=0644 requirements/runtime.txt /tmp/runtime.txt
RUN python -m pip install --no-cache-dir --no-compile --require-hashes --only-binary=:all: --no-build-isolation -r /tmp/runtime.txt \
    && python -m pip install --no-cache-dir --no-compile --no-deps /tmp/*.whl \
    && python -m compileall -q --invalidation-mode checked-hash /usr/local/lib/python3.12/site-packages \
    && rm -f /tmp/runtime.txt \
    && rm -f /tmp/*.whl

WORKDIR /workspace
# The numeric account created above, which a host resolves without the image's user database.
USER 10001

HEALTHCHECK --interval=60s --timeout=10s --start-period=5s --retries=3 \
    CMD ["rigor", "--help"]

ENTRYPOINT ["rigor"]
CMD ["--help"]
