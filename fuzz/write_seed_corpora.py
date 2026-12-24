# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — seed inputs of the packaged fuzz targets
"""Write the first input of each packaged target beside it, as ClusterFuzzLite expects.

The image loads libFuzzer before Atheris, so libFuzzer does not see the changes of
``record_mutation`` there and only changes bytes. From an empty start it would never make a
JSON object. An archive ``<target>_seed_corpus.zip`` gives it an accepted record.
"""

from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path

from seed_records import SEEDS


def write_seed_corpora(folder: Path) -> None:
    """Write one archive for each target.

    Parameters
    ----------
    folder : Path
        The folder with the packaged targets.
    """
    for name, record in SEEDS.items():
        with zipfile.ZipFile(folder / f"{name}_seed_corpus.zip", "w") as archive:
            archive.writestr("record.json", json.dumps(record(), ensure_ascii=False))


def main() -> None:
    """Write the archives into the folder that the command names."""
    parser = argparse.ArgumentParser(description="Write the seed inputs of the fuzz targets.")
    parser.add_argument("folder", type=Path, help="where the packaged targets are")
    write_seed_corpora(parser.parse_args().folder)


if __name__ == "__main__":
    main()
