# SPDX-License-Identifier: MPL-2.0
# Run after prepare-quic.sh. Only the QPACK codec is needed from nghttp3.
QPACK := balloc buf conv debug err gaptr idtr ksl map mem objalloc pq qpack \
         qpack_huffman qpack_huffman_data range rcbuf ringbuf str unreachable vec
SOURCES := $(wildcard $(Q)/ngtcp2/lib/*.c) $(Q)/ngtcp2/crypto/shared.c \
           $(Q)/picotls_adapter.c $(Q)/picotls/lib/picotls.c $(Q)/picotls/lib/hpke.c $(Q)/picotls/lib/mbedtls.c \
           $(QPACK:%=$(Q)/nghttp3/lib/nghttp3_%.c)
OBJECTS := $(SOURCES:%.c=%.o)
ifneq ($(filter -Os -Oz,$(CFLAGS)),)
$(Q)/picotls/lib/mbedtls.o $(Q)/ngtcp2/lib/ngtcp2_pkt.o: private override CFLAGS += -O2
endif
$(Q)/libquic.a: $(OBJECTS)
	rm -f $@
	$(AR) rcs $@ $^
$(Q)/%.o: $(Q)/%.c $(Q)/.ready scripts/quic.mk
	$(CC) $(CFLAGS) -std=gnu11 -DNDEBUG -DPTLS_HAVE_LOG=0 -DHAVE_UNISTD_H=1 -DHAVE_ARPA_INET_H=1 -DHAVE_NETINET_IN_H=1 \
		-ffunction-sections -fdata-sections -I$(Q)/ngtcp2/lib -I$(Q)/ngtcp2/crypto \
		-I$(Q)/nghttp3/lib -c $< -o $@
