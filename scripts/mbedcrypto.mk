# SPDX-License-Identifier: MPL-2.0
# Read after mbedTLS library/Makefile. The other objects retain -Os.
aes.o aesce.o aesni.o gcm.o chacha20.o chachapoly.o poly1305.o sha256.o: private override CFLAGS += -O2
