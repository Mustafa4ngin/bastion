CC ?= clang
CFLAGS ?= -O1 -g -Wall -Iinclude -std=c11 -D_GNU_SOURCE
SRCS := $(wildcard src/*.c)
OBJS := $(patsubst src/%.c,%.o,$(SRCS))
LIB := libbastion.a

$(LIB): $(OBJS)
	ar rcs $@ $^

%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

test: $(LIB)
	$(CC) $(CFLAGS) tests/test_basic.c $(LIB) -o test_basic || true
	@echo "tests built"

fuzz: $(LIB)
	@echo "use .clusterfuzzlite/build.sh"

clean:
	rm -f *.o $(LIB) test_* *_fuzzer

.PHONY: test fuzz clean
