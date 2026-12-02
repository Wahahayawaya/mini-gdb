CC      = gcc
CFLAGS  = -std=gnu11 -O2 -Wall -Wextra -g
LDLIBS  = -ldw -lelf -lz

all: target ptrace_dbg

target: target.c
	$(CC) -g -O0 -no-pie target.c -o target

ptrace_dbg: ptrace_dbg.c
	$(CC) $(CFLAGS) -g ptrace_dbg.c -o ptrace_dbg $(LDLIBS)

run: ptrace_dbg target
	./ptrace_dbg ./target target.c 11

clean:
	rm -f target ptrace_dbg
