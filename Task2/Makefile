# Task 2 - User-Space Malware Analysis Sandbox
# ST5039CMD Programming and Operating Systems, Coursework CW1
#
#   make          build the supervisor and every test binary
#   make tests    run the full evidence suite into logs/
#   make race     run the volatile vs _Atomic demonstration

CC     := gcc
CFLAGS := -std=gnu11 -O2 -Wall -Wextra -Wshadow -pthread
TESTS  := test_binaries/benign test_binaries/cpu_hog test_binaries/sig_ignorer \
          test_binaries/mem_hog test_binaries/fork_bomber \
          test_binaries/exfil_attempt

.PHONY: all tests race clean

all: sandbox $(TESTS)

sandbox: sandbox.c
	$(CC) $(CFLAGS) -o $@ $<

test_binaries/%: test_binaries/%.c
	$(CC) -std=gnu11 -O2 -Wall -Wextra -o $@ $<

race: sandbox
	./sandbox --race-demo

tests: all
	@mkdir -p ../logs
	@echo "== T2.1 benign =="
	-./sandbox --wall 5 --cpu 2 --log ../logs/t2_1_benign.log -- ./test_binaries/benign
	@echo "== T2.2 cpu_hog =="
	-./sandbox --wall 10 --cpu 1 --log ../logs/t2_2_cpu_hog.log -- ./test_binaries/cpu_hog
	@echo "== T2.3 sig_ignorer =="
	-./sandbox --wall 2 --cpu 5 --grace 600 --log ../logs/t2_3_sig_ignorer.log -- ./test_binaries/sig_ignorer
	@echo "== T2.4 mem_hog =="
	-./sandbox --wall 10 --cpu 10 --rss 32768 --log ../logs/t2_4_mem_hog.log -- ./test_binaries/mem_hog
	@echo "== T2.5 fork_bomber =="
	-./sandbox --wall 3 --cpu 5 --log ../logs/t2_5_fork_bomber.log -- ./test_binaries/fork_bomber
	@echo "== T2.6 exfil_attempt =="
	-./sandbox --wall 4 --cpu 5 --log ../logs/t2_6_exfil.log -- ./test_binaries/exfil_attempt

clean:
	rm -f sandbox $(TESTS) /tmp/exfil.bin
