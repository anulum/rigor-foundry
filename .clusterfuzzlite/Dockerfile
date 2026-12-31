# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — image that builds the fuzz targets for ClusterFuzzLite

FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:3644bf12da09a918fcbb3aacfc55e137300169cac657a1e33be3008fa4787ccc

COPY requirements/runtime.txt /tmp/runtime.txt
RUN python3 -m pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/runtime.txt

COPY . /src/rigor-foundry
COPY .clusterfuzzlite/build.sh /src/build.sh
WORKDIR /src/rigor-foundry
