PY ?= python

.PHONY: setup all lint convert test gate report drift-demo regress-demo datasets synth demo clean

setup:            ## install dependencies
	$(PY) -m pip install -r requirements.txt

all:              ## lint + convert + evaluate(gates) + drift + navigator layer + dashboard
	$(PY) -m detectforge all

lint:
	$(PY) -m detectforge lint
convert:
	$(PY) -m detectforge convert
test:
	$(PY) -m pytest
gate:
	$(PY) -m detectforge evaluate --gate
report:
	$(PY) -m detectforge report
synth:            ## regenerate synthetic fixtures (deterministic)
	$(PY) scripts/fetch_datasets.py --synthesize
datasets:         ## download EVTX-ATTACK-SAMPLES + Mordor and run the rules on them
	$(PY) scripts/fetch_datasets.py --download --evaluate
drift-demo:       ## simulate an upstream field rename
	$(PY) -m detectforge drift --simulate "CommandLine=process.command_line,OriginalFileName="
demo:
	bash scripts/demo.sh
clean:
	rm -rf reports build datasets .pytest_cache
