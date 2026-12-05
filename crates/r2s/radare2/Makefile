ROOT := ../../..
TARGET ?= $(abspath $(ROOT)/target)
PROFILE ?= release
CARGO ?= cargo
PKG_CONFIG ?= pkg-config
R2 ?= r2
# CI adds -Werror here (ROADMAP D754); CFLAGS would reach the C that Cargo builds too.
PLUGIN_WARNINGS ?= -Wall -Wextra
R2_USER_PLUGINS ?= $(shell $(R2) -H R2_USER_PLUGINS)
R2_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags r_core)
R2_LIBS ?= $(shell $(PKG_CONFIG) --libs r_core)
UNAME := $(shell uname -s)
ifeq ($(UNAME),Darwin)
SOEXT := dylib
SHARED := -dynamiclib -Wl,-exported_symbol,_radare_plugin
CXX_LIBS := -lc++
else
SOEXT := so
SHARED := -shared -Wl,--exclude-libs,ALL -Wl,-z,defs
CXX_LIBS := -lstdc++
endif
OUT := $(TARGET)/$(if $(filter dev,$(PROFILE)),debug,$(PROFILE))
PLUGIN_NAME := core_r2sleigh.$(SOEXT)
PLUGIN := $(OUT)/$(PLUGIN_NAME)

.PHONY: all rust user-install user-uninstall
all: $(PLUGIN)

user-install: $(PLUGIN)
	@set -e; dir="$(R2_USER_PLUGINS)"; \
	test -n "$$dir" || { echo "Set R2_USER_PLUGINS to the radare2 user plugin directory." >&2; exit 1; }; \
	mkdir -p "$$dir"; \
	tmp=$$(mktemp "$$dir/.core_r2sleigh.XXXXXX"); \
	trap 'rm -f "$$tmp"' EXIT; \
	install -m 755 "$(PLUGIN)" "$$tmp"; \
	mv -f "$$tmp" "$$dir/$(PLUGIN_NAME)"

user-uninstall:
	@dir="$(R2_USER_PLUGINS)"; \
	test -n "$$dir" || { echo "Set R2_USER_PLUGINS to the radare2 user plugin directory." >&2; exit 1; }; \
	rm -f "$$dir/$(PLUGIN_NAME)"

rust:
	cd $(ROOT) && $(CARGO) rustc --profile "$(PROFILE)" -p r2s --lib --features radare2 --target-dir "$(TARGET)" --crate-type staticlib

$(PLUGIN): core.c rust
	$(CC) $(PLUGIN_WARNINGS) $(CFLAGS) -Werror=implicit-function-declaration -fPIC $(SHARED) $(R2_CFLAGS) -o "$@" core.c "$(OUT)/libr2s.a" $(R2_LIBS) $(CXX_LIBS) -lm -lpthread
