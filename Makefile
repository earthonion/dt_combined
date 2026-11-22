PS5_HOST ?= 192.168.0.125
PS5_PORT ?= 9021
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
CFLAGS := -Wall -O1
ELF := dt_combined.elf
SOURCES := main.c src/dthardware.c src/dtnetwork.c src/ssl_pin_bypass.c src/ncdt_oracle.c

.PHONY: all clean test

all: $(ELF)

$(ELF): $(SOURCES)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f *.o *.elf

test: $(ELF)
	cat $(ELF) | nc $(PS5_HOST) $(PS5_PORT)
