# nekocore - compact Xray-compatible client core
#
#   make                 build with the OpenSSL TLS backend
#   make TLS=mbedtls     build with mbedTLS (recommended for routers/ARM)
#   make test            build and run unit tests
#   make install         install the CLI

CC      ?= cc
TLS     ?= openssl
PREFIX  ?= /usr/local
BUILD   ?= build

CFLAGS  ?= -O2 -g
CFLAGS  += -std=c99 -D_GNU_SOURCE -Wall -Wextra -Wno-unused-parameter -Iinclude -Isrc -Ithird_party/mlkem -Ithird_party/lwip/src/include
LDFLAGS += -pthread

ifeq ($(TLS),openssl)
CFLAGS  += -DNK_TLS_OPENSSL
TLS_LIBS := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
TLS_SRC  := src/tls_openssl.c src/tls13.c
else ifeq ($(TLS),mbedtls)
CFLAGS  += -DNK_TLS_MBEDTLS
TLS_LIBS := $(shell pkg-config --libs mbedtls 2>/dev/null || echo -lmbedtls) -lmbedx509 -lmbedcrypto
TLS_SRC  := src/tls_mbedtls.c src/tls13.c
else
$(error TLS must be openssl or mbedtls)
endif

LWIP_SRC := $(wildcard third_party/lwip/src/core/*.c) $(wildcard third_party/lwip/src/core/ipv4/*.c)

SRC     := $(filter-out src/main.c src/tls_openssl.c src/tls_mbedtls.c src/tls13.c,$(wildcard src/*.c)) $(TLS_SRC) third_party/mlkem/mlkem_native.c $(LWIP_SRC)
OBJ     := $(patsubst %.c,$(BUILD)/$(TLS)/%.o,$(SRC))
LIB     := $(BUILD)/$(TLS)/libnekocore.a
BIN     := $(BUILD)/$(TLS)/nekocore

TEST_SRC := $(wildcard tests/test_*.c)
TEST_BIN := $(patsubst tests/%.c,$(BUILD)/$(TLS)/%,$(TEST_SRC))

all: $(BIN)

$(BUILD)/$(TLS)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJ)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BIN): $(LIB) $(BUILD)/$(TLS)/main.o
	$(CC) $(CFLAGS) $(BUILD)/$(TLS)/main.o $(LIB) $(LDFLAGS) $(TLS_LIBS) -o $@

$(BUILD)/$(TLS)/main.o: src/main.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/$(TLS)/test_%: tests/test_%.c $(LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(LIB) $(LDFLAGS) $(TLS_LIBS) -o $@

test: $(TEST_BIN)
	@for t in $(TEST_BIN); do echo "== $$t"; $$t || exit 1; done

clean:
	rm -rf $(BUILD)

install: $(BIN)
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/bin/nekocore

.PHONY: all test clean install
