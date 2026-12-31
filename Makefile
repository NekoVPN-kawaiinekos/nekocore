# SPDX-License-Identifier: MPL-2.0
# nekocore - compact Xray-compatible client core
#
#   make                 build with the OpenSSL TLS backend
#   make TLS=mbedtls     build with mbedTLS (recommended for routers/ARM)
#   make test            build and run unit tests
#   make install         install the CLI

CC         ?= cc
PKG_CONFIG ?= pkg-config
TLS        ?= openssl
PREFIX     ?= /usr/local
LTO        ?= 0
BUILD      ?= build$(if $(filter 1,$(LTO)),-lto)
HARDEN     ?= 1
NO_PIE     ?= 0

CFLAGS     ?= -O2 -g
override CFLAGS += -std=c99 -D_GNU_SOURCE -Wall -Wextra -Wno-unused-parameter \
                   -Iinclude -Isrc -Ithird_party/mlkem -Ithird_party/lwip/src/include
override LDFLAGS += -pthread

ifeq ($(LTO),1)
ifndef LTO_FLAGS
LTO_FLAGS := $(if $(findstring clang,$(shell $(CC) --version 2>/dev/null)),-flto=thin,-flto=auto)
endif
override CFLAGS += $(LTO_FLAGS)
endif

ifeq ($(HARDEN),1)
override CFLAGS += -fstack-protector-strong -Wformat -Wformat-security -ffile-prefix-map=$(CURDIR)=.
ifeq ($(filter -O0,$(CFLAGS)),)
override CFLAGS += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
endif
ifeq ($(NO_PIE),0)
ifeq ($(filter -static,$(LDFLAGS)),)
override CFLAGS  += -fPIE
override LDFLAGS += -pie -Wl,-z,relro,-z,now,-z,noexecstack
endif
endif
endif

ifeq ($(TLS),openssl)
override CFLAGS += -DNK_TLS_OPENSSL
TLS_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags openssl 2>/dev/null)
TLS_LIBS   ?= $(shell $(PKG_CONFIG) --libs openssl 2>/dev/null || echo -lssl -lcrypto)
TLS_SRC    := src/tls_openssl.c src/tls13.c
else ifeq ($(TLS),mbedtls)
override CFLAGS += -DNK_TLS_MBEDTLS
TLS_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags mbedtls 2>/dev/null)
TLS_LIBS   ?= $(shell $(PKG_CONFIG) --libs mbedtls 2>/dev/null || echo -lmbedtls) -lmbedx509 -lmbedcrypto
TLS_SRC    := src/tls_mbedtls.c src/tls13.c
else
$(error TLS must be openssl or mbedtls)
endif

override CFLAGS += $(TLS_CFLAGS)

OUT := $(BUILD)/$(TLS)
ifeq ($(QUIC),1)
OUT := $(OUT)-hy2
Q := $(OUT)/quic
ifeq ($(TLS),mbedtls)
override CFLAGS += -DNK_HY2 -DPTLS_HAVE_LOG=0 -isystem $(Q)/ngtcp2/lib/includes -isystem $(Q)/ngtcp2/crypto/includes -isystem $(Q)/picotls/include -isystem $(Q)/nghttp3/lib/includes
else
override CFLAGS += -DNK_HY2 -isystem $(Q)/ngtcp2/lib/includes -isystem $(Q)/ngtcp2/crypto/includes -isystem $(Q)/nghttp3/lib/includes
endif
override LDFLAGS += -Wl,--gc-sections
LINK_LIBS := $(Q)/libquic.a $(TLS_LIBS) -lm
else
LINK_LIBS := $(TLS_LIBS)
endif

LWIP_SRC := $(wildcard third_party/lwip/src/core/*.c) $(wildcard third_party/lwip/src/core/ipv4/*.c) \
            $(wildcard third_party/lwip/src/core/ipv6/*.c)

SRC     := $(filter-out src/main.c src/tls_openssl.c src/tls_mbedtls.c src/tls13.c,$(wildcard src/*.c)) $(TLS_SRC) third_party/mlkem/mlkem_native.c $(LWIP_SRC)
OBJ     := $(patsubst %.c,$(OUT)/%.o,$(SRC))
LIB     := $(OUT)/libnekocore.a
BIN     := $(OUT)/nekocore

TEST_SRC := $(wildcard tests/test_*.c)
TEST_BIN := $(patsubst tests/%.c,$(OUT)/%,$(TEST_SRC))

all: $(BIN)

# Keep debug and sanitizer choices intact. Only promote size-optimized builds.
ifneq ($(filter -Os -Oz,$(CFLAGS)),)
HOT_SRC := src/crypto.c src/x25519.c src/tls13.c src/ech.c src/anytls.c src/dnstt_noise.c src/finalmask.c src/wg.c \
           src/vless_enc.c server/server_reality.c server/server_ech.c server/server_hy2.c \
           third_party/lwip/src/core/inet_chksum.c
$(HOT_SRC:%.c=$(OUT)/%.o): private override CFLAGS += -O3
endif

.PHONY: bench
bench: $(OUT)/bench_perf
	$<

$(OUT)/bench_perf: tests/bench_perf.c $(LIB)
	$(CC) $(CFLAGS) $< $(LIB) $(LDFLAGS) $(LINK_LIBS) -o $@

# Changing lwipopts.h changes the layout of lwIP structs across compilation units.
$(OBJ) $(OUT)/main.o: src/lwipopts.h
-include $(OBJ:.o=.d) $(OUT)/main.d

$(OUT)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

$(LIB): $(OBJ)
	@mkdir -p $(dir $@)
	rm -f $@
	$(AR) rcs $@ $^

$(BIN): $(LIB) $(OUT)/main.o
	$(CC) $(CFLAGS) $(OUT)/main.o $(LIB) $(LDFLAGS) $(LINK_LIBS) -o $@

$(OUT)/main.o: src/main.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

$(OUT)/test_%: tests/test_%.c $(LIB) include/nk.h src/nk_internal.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(LIB) $(LDFLAGS) $(LINK_LIBS) -o $@

ifeq ($(shell uname -s),Linux)
$(OUT)/test_h2mux: private override CFLAGS += -DNK_TEST_WRAP_PTHREAD_JOIN
$(OUT)/test_h2mux: private override LDFLAGS += -Wl,--wrap=pthread_join
$(OUT)/test_smux: private override CFLAGS += -DNK_TEST_WRAP_PTHREAD_CREATE
$(OUT)/test_smux: private override LDFLAGS += -Wl,--wrap=pthread_create
endif

test: $(TEST_BIN)
	@for t in $(TEST_BIN); do echo "== $$t"; $$t || exit 1; done

clean:
	rm -rf $(BUILD)

install: $(BIN)
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/bin/nekocore

.PHONY: all test clean install

# Separate opt-in server executable (never compiled or linked into nekocore / libnekocore.a).
# Shares core primitives plus client VLESS transport modules for outbound chaining —
# no client lwIP/TUN/SOCKS/HY2/DNSTT/runtime.
COMMON_SRC := src/arena.c src/log.c src/util.c src/json.c src/net.c src/crypto.c \
              src/x25519.c src/mlkem.c src/inflate.c src/geo.c third_party/mlkem/mlkem_native.c \
              src/tls.c $(TLS_SRC) src/ech.c src/anytls.c src/http.c src/h2.c src/h2mux.c src/smux.c src/xhttp.c \
              src/ws.c src/grpc.c src/vless.c src/vless_enc.c src/vision.c src/finalmask.c \
              src/hy2_brutal.c src/h3mux.c $(if $(filter mbedtls,$(TLS)),src/hy2_tls.c)
COMMON_OBJ := $(patsubst %.c,$(OUT)/%.o,$(COMMON_SRC))

SERVER_SRC := $(filter-out server/main.c server/test_%.c,$(wildcard server/*.c))
SERVER_OBJ := $(patsubst %.c,$(OUT)/%.o,$(SERVER_SRC))
SERVER_BIN := $(OUT)/nekoserver
SERVER_TEST_BIN := $(OUT)/test_server

.PHONY: server server-test install-server
server: $(SERVER_BIN)

$(SERVER_BIN): $(COMMON_OBJ) $(SERVER_OBJ) $(OUT)/server/main.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(OUT)/server/main.o $(SERVER_OBJ) $(COMMON_OBJ) $(LDFLAGS) $(LINK_LIBS) -o $@

-include $(SERVER_OBJ:.o=.d) $(OUT)/server/main.d

$(SERVER_TEST_BIN): server/test_server.c $(COMMON_OBJ) $(SERVER_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(SERVER_OBJ) $(COMMON_OBJ) $(LDFLAGS) $(LINK_LIBS) -o $@

server-test: $(BIN) $(SERVER_BIN) $(SERVER_TEST_BIN)
	@echo "== $(SERVER_TEST_BIN)"
	$(SERVER_TEST_BIN)
	@echo "== tests/server_integration.py"
	python3 tests/server_integration.py $(BIN) $(SERVER_BIN)
	@echo "== tests/ech_integration.py"
	python3 tests/ech_integration.py $(BIN) $(SERVER_BIN)
	@echo "== tests/anytls_integration.py"
	python3 tests/anytls_integration.py $(BIN) $(SERVER_BIN)
ifeq ($(QUIC),1)
	@echo "== tests/hy2_integration.py"
	python3 tests/hy2_integration.py $(BIN) $(SERVER_BIN)
	@echo "== tests/h3_integration.py"
	python3 tests/h3_integration.py $(BIN) $(SERVER_BIN)
endif

install-server: $(SERVER_BIN)
	install -Dm755 $(SERVER_BIN) $(DESTDIR)$(PREFIX)/bin/nekoserver

# Separate opt-in executable. Do not link server-side TLS into the VPN client.
.PHONY: bridge bridge-test
ifeq ($(TLS),mbedtls)
bridge: $(OUT)/nekobridge

$(OUT)/nekobridge: tools/nekobridge.c src/mbed_env.h include/nk.h src/nk_internal.h $(LIB)
	$(CC) $(CFLAGS) $< $(LIB) $(LDFLAGS) $(LINK_LIBS) -o $@

bridge-test: bridge
	python3 tests/bridge_integration.py $(OUT)/nekobridge
else
bridge bridge-test:
	$(error Use make TLS=mbedtls $@ with mbedTLS 3.6)
endif

.PHONY: integration
integration: $(BIN)
	python3 tests/tun_integration.py $(BIN)
ifeq ($(shell uname -s),Linux)
	python3 -B tests/traffic_integration.py $(BIN)
endif

.PHONY: dns-cache-test
dns-cache-test: $(OUT)/dns_cache
	$<

$(OUT)/dns_cache: tests/dns_cache.c $(LIB)
	$(CC) $(CFLAGS) $< $(LIB) $(LDFLAGS) -Wl,--wrap=getaddrinfo,--wrap=clock_gettime,--wrap=connect $(LINK_LIBS) -o $@

.PHONY: direct-test
direct-test: $(BIN)
	python3 tests/direct_integration.py $(BIN)
	NEKOCORE_POLL=1 NEKOCORE_NO_SPLICE=1 python3 tests/direct_integration.py $(BIN)

.PHONY: reality-test
reality-test: $(BIN)
	python3 tests/reality_integration.py $(BIN)

ifeq ($(QUIC),1)
QUIC_CFLAGS := $(filter-out -std=c99 -Werror,$(CFLAGS))
$(OUT)/src/hy2_brutal.o: private override CFLAGS := $(filter-out -std=c99,$(CFLAGS)) -std=gnu11 -isystem $(Q)/ngtcp2/lib
$(OBJ) $(OUT)/main.o $(SERVER_OBJ) $(OUT)/server/main.o $(OUT)/test_server.o: | $(Q)/.ready
$(Q)/.ready: scripts/prepare-quic.sh
	sh $< $(Q)
	touch $@
$(Q)/libquic.a: $(Q)/.ready scripts/quic.mk
	$(MAKE) -f scripts/quic.mk TLS="$(TLS)" Q="$(Q)" CC="$(CC)" AR="$(AR)" CFLAGS="$(QUIC_CFLAGS)" $@
$(BIN) $(TEST_BIN) $(OUT)/bench_perf $(OUT)/dns_cache $(OUT)/nekobridge $(SERVER_BIN) $(SERVER_TEST_BIN): $(Q)/libquic.a

.PHONY: hy2-test
hy2-test: $(BIN)
	python3 tests/hy2_integration.py $(BIN)
endif
