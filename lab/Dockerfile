# The sealed box the AI attacker game runs in. Built WITH internet (to install
# two Python packages), then run with --network none: no internet at all.
FROM python:3.12-slim
RUN pip install --no-cache-dir flask faker
RUN useradd -m labdef
WORKDIR /lab
