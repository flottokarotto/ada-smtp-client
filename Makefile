GPRBUILD ?= gprbuild
GPRCLEAN ?= gprclean
PYTHON   ?= python3

.PHONY: all lib examples test clean

all: lib examples

lib:
	$(GPRBUILD) -p -j0 -P smtp_client.gpr

examples: lib
	$(GPRBUILD) -p -j0 -P smtp_examples.gpr

test: lib
	$(GPRBUILD) -p -j0 -P smtp_tests.gpr
	$(PYTHON) tests/run_tests.py

clean:
	-$(GPRCLEAN) -r -P smtp_examples.gpr
	-$(GPRCLEAN) -r -P smtp_tests.gpr
	-$(GPRCLEAN) -r -P smtp_client.gpr
	rm -rf bin obj lib
