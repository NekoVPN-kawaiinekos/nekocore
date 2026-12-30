# SPDX-License-Identifier: MPL-2.0
# Run after prepare-quic.sh. Full nghttp3 (QPACK + HTTP/3 framing) is built for HY2 and XHTTP/3.
TLS ?= mbedtls
NGHTTP3_MODS := balloc buf callbacks conn conv debug err frame gaptr http idtr ksl map mem \
                objalloc opl pq qpack qpack_huffman qpack_huffman_data range ratelim rcbuf \
                ringbuf settings str stream tnode unreachable vec version
ifeq ($(TLS),openssl)
CRYPTO_SOURCES := $(Q)/ngtcp2/crypto/shared.c $(Q)/ngtcp2/crypto/ossl/ossl.c
else
CRYPTO_SOURCES := $(Q)/ngtcp2/crypto/shared.c $(Q)/picotls_adapter.c \
                  $(Q)/picotls/lib/picotls.c $(Q)/picotls/lib/hpke.c $(Q)/picotls/lib/mbedtls.c
endif
SOURCES := $(wildcard $(Q)/ngtcp2/lib/*.c) $(CRYPTO_SOURCES) \
           $(NGHTTP3_MODS:%=$(Q)/nghttp3/lib/nghttp3_%.c) \
           $(Q)/nghttp3/lib/sfparse/sfparse.c
OBJECTS := $(SOURCES:%.c=%.o)
ifneq ($(filter -Os -Oz,$(CFLAGS)),)
ifeq ($(TLS),mbedtls)
$(Q)/picotls/lib/mbedtls.o $(Q)/ngtcp2/lib/ngtcp2_pkt.o: private override CFLAGS += -O2
else
$(Q)/ngtcp2/lib/ngtcp2_pkt.o: private override CFLAGS += -O2
endif
endif
$(Q)/libquic.a: $(OBJECTS)
	rm -f $@
	$(AR) rcs $@ $^
$(Q)/%.o: $(Q)/%.c $(Q)/.ready scripts/quic.mk
	$(CC) $(CFLAGS) -std=gnu11 -DNDEBUG -DPTLS_HAVE_LOG=0 -DHAVE_UNISTD_H=1 -DHAVE_ARPA_INET_H=1 -DHAVE_NETINET_IN_H=1 \
		-ffunction-sections -fdata-sections -I$(Q)/ngtcp2/lib -I$(Q)/ngtcp2/crypto \
		-I$(Q)/nghttp3/lib -c $< -o $@
