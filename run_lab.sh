#!/usr/bin/env bash
# Rebuild everything from scratch: samples, DKIM demo, analysis, tests.
# Careful: dkim-demo makes a NEW throwaway key every time, so always run analyze after it.
set -euo pipefail
python -m phishlab generate-samples
python -m phishlab dkim-demo
python -m phishlab analyze samples --dkim-keys samples/dkim --dns
python -m pytest -v | tee docs/test_results.txt
