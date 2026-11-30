# SPDX-License-Identifier: GPL-3.0-only
# make test    unit tests under ASan and UBSan, then the integration tests
#              (a SoftHSM token and a local mTLS server standing in for the RFB)
# make agent   the agent with the platform's dialogs (Cocoa on macOS, GTK 4)
# make quit-test  the real agent quits on Ctrl-C and SIGTERM (desktop session)
CC ?= cc
CFLAGS ?= -Wall -Wextra -Werror -std=c11 -g -D_POSIX_C_SOURCE=200809L
BUILD ?= build
ifeq ($(shell uname),Darwin)
CFLAGS += -D_DARWIN_C_SOURCE
SOEXT := dylib
else
SOEXT := so
endif
# libnfse, with the token (the default features), from ../libnfse.
NFSE_DIR ?= ../libnfse
NFSE_LIB ?= $(NFSE_DIR)/target/debug
INCLUDES := -I$(NFSE_DIR)/nfse-ffi/include -Ivendor/cjson -Ivendor/civetweb
NFSE_LIBS := -L$(NFSE_LIB) -lnfse -Wl,-rpath,$(abspath $(NFSE_LIB))
# civetweb as an HTTP server only: no TLS, files, CGI or scripting.
CIVETWEB_FLAGS := -DNO_SSL -DNO_CGI -DNO_FILES -DNO_CACHING -DUSE_IPV6=0 -w
VENDOR_SRC := vendor/cjson/cJSON.c
CORE := src/agent.c src/journal.c src/messages.c src/pairing.c $(VENDOR_SRC)
SERVER := src/main.c src/server.c vendor/civetweb/civetweb.c
SAN ?= -fsanitize=address,undefined -fno-omit-frame-pointer
LIBS := $(NFSE_LIBS) -lpthread -ldl

.PHONY: test unit integration nfse agent quit-test clean
test: unit integration

nfse:
	cd $(NFSE_DIR) && cargo build -p nfse-ffi

UNIT_TESTS := $(BUILD)/test_pairing $(BUILD)/test_journal $(BUILD)/test_agent

unit: nfse $(UNIT_TESTS)
	@for t in $(UNIT_TESTS); do echo "== $$t"; $$t || exit 1; done

$(BUILD)/test_pairing: tests/unit/test_pairing.c src/pairing.c src/pairing.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(SAN) -o $@ tests/unit/test_pairing.c src/pairing.c

$(BUILD)/test_journal: tests/unit/test_journal.c src/journal.c src/journal.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(SAN) $(INCLUDES) -o $@ tests/unit/test_journal.c src/journal.c $(VENDOR_SRC)

$(BUILD)/test_agent: tests/unit/test_agent.c $(CORE) src/ui_fake.c src/*.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(SAN) $(INCLUDES) -o $@ tests/unit/test_agent.c $(CORE) src/ui_fake.c $(LIBS)

# The agent with scripted dialogs, for the integration tests.
$(BUILD)/nfse-agent-test: $(CORE) $(SERVER) src/ui_fake.c src/*.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(SAN) $(INCLUDES) -c vendor/civetweb/civetweb.c $(CIVETWEB_FLAGS) -o $(BUILD)/civetweb-san.o
	$(CC) $(CFLAGS) $(SAN) $(INCLUDES) -o $@ src/main.c src/server.c $(CORE) src/ui_fake.c $(BUILD)/civetweb-san.o $(LIBS)

integration: nfse $(BUILD)/nfse-agent-test
	NFSE_DIR=$(abspath $(NFSE_DIR)) NFSE_LIB=$(abspath $(NFSE_LIB)) AGENT_BIN=$(abspath $(BUILD)/nfse-agent-test) \
		python3 -m unittest -v tests/integration/test_agent.py

ifeq ($(shell uname),Darwin)
UI_SRC := src/ui_cocoa.m
UI_FLAGS := -fobjc-arc
UI_LIBS := -framework Cocoa
else
UI_SRC := src/ui_gtk.c
UI_FLAGS := $(shell pkg-config --cflags gtk4)
UI_LIBS := $(shell pkg-config --libs gtk4)
endif

agent: $(BUILD)/nfse-agent

# The real agent quits on Ctrl-C and SIGTERM (needs a desktop session).
quit-test: $(BUILD)/nfse-agent
	AGENT_BIN=$(abspath $(BUILD)/nfse-agent) python3 -m unittest -v tests/integration/test_quit.py

$(BUILD)/nfse-agent: $(CORE) $(SERVER) $(UI_SRC) src/*.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -O2 $(INCLUDES) -c vendor/civetweb/civetweb.c $(CIVETWEB_FLAGS) -o $(BUILD)/civetweb.o
	$(CC) $(CFLAGS) $(UI_FLAGS) -O2 $(INCLUDES) -o $@ src/main.c src/server.c $(CORE) $(UI_SRC) \
		$(BUILD)/civetweb.o $(LIBS) $(UI_LIBS)

clean:
	rm -rf $(BUILD)
