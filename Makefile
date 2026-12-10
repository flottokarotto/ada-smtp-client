GPRBUILD ?= gprbuild
GPRCLEAN ?= gprclean
PYTHON   ?= python3

.PHONY: all lib examples test test-mailtrap test-mailtrap-tls clean

all: lib examples

lib:
	$(GPRBUILD) -p -j0 -P smtp_client.gpr

examples: lib
	$(GPRBUILD) -p -j0 -P smtp_examples.gpr

test: lib
	$(GPRBUILD) -p -j0 -P smtp_tests.gpr
	$(PYTHON) tests/run_tests.py

test-mailtrap: lib
	$(GPRBUILD) -p -j0 -P smtp_tests.gpr
	./tests/run_mailtrap_test.sh

test-mailtrap-tls: lib
	$(GPRBUILD) -p -j0 -P smtp_tests.gpr
	./tests/run_mailtrap_test.sh --tls-check

clean:
	-$(GPRCLEAN) -r -P smtp_examples.gpr
	-$(GPRCLEAN) -r -P smtp_tests.gpr
	-$(GPRCLEAN) -r -P smtp_client.gpr
	rm -rf bin obj lib
