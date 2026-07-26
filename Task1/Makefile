# Task 1 - Privilege-Separated Authentication Service
# ST5039CMD Programming and Operating Systems, Coursework CW1
#
#   make            build everything
#   sudo make setup create service accounts and provision the credential store
#   sudo make demo   run the successful-authentication scenario
#   make disasm      produce the memset vs explicit_bzero disassembly evidence
#   sudo make clean-all  remove artefacts, accounts and runtime state

CC      := gcc
CFLAGS  := -std=gnu11 -O2 -Wall -Wextra -Wshadow -Wformat=2 \
           -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS :=
LIBS    := -lrt

BINS := frontend backend attacker mkcred

.PHONY: all setup demo attack disasm clean clean-all

all: $(BINS)

frontend: frontend.c sha256.c sha256.h protocol.h
	$(CC) $(CFLAGS) -o $@ frontend.c sha256.c $(LIBS)

backend: backend.c sha256.c sha256.h protocol.h
	$(CC) $(CFLAGS) -o $@ backend.c sha256.c $(LIBS)

attacker: attacker.c protocol.h
	$(CC) $(CFLAGS) -o $@ attacker.c $(LIBS)

mkcred: mkcred.c sha256.c sha256.h
	$(CC) $(CFLAGS) -o $@ mkcred.c sha256.c

# Service accounts: authsvc is the identity the validator falls back to, and
# authclient is the identity the input-handling half runs as.
setup: mkcred
	@id -u authsvc    >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin authsvc
	@id -u authclient >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin authclient
	@mkdir -p /etc/authsvc /run/authsvc
	@chmod 0700 /etc/authsvc
	./mkcred /etc/authsvc/authdb alice:Str0ng\!Passw0rd bob:correct-horse-battery
	@ls -l /etc/authsvc/authdb

demo: all
	./frontend --user alice --pass 'Str0ng!Passw0rd'

attack: all
	-./attacker
	-runuser -u authclient -- ./attacker

# The heart of the "shared memory for safety - password buffer, disassembly"
# deliverable: proof at the machine-code level.
disasm: wipe_demo.c
	$(CC) $(CFLAGS) -c wipe_demo.c -o wipe_demo.o
	objdump -d --no-show-raw-insn wipe_demo.o > wipe_demo.asm
	@echo "disassembly written to wipe_demo.asm"

clean:
	rm -f $(BINS) wipe_demo.o wipe_demo.asm

clean-all: clean
	-rm -f /run/authsvc/auth.sock /etc/authsvc/authdb
	-rm -f /dev/shm/authsvc.*
	-userdel authsvc 2>/dev/null
	-userdel authclient 2>/dev/null
