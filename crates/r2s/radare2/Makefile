ROOT := ../../..
TARGET ?= $(abspath $(ROOT)/target)
PROFILE ?= release
CARGO ?= cargo
PKG_CONFIG ?= pkg-config
R2_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags r_core)
R2_LIBS ?= $(shell $(PKG_CONFIG) --libs r_core)
UNAME := $(shell uname -s)
ifeq ($(UNAME),Darwin)
SOEXT := dylib
SHARED := -dynamiclib -Wl,-exported_symbol,_radare_plugin
CXX_LIBS := -lc++
else
SOEXT := so
SHARED := -shared -Wl,--exclude-libs,ALL
CXX_LIBS := -lstdc++
endif
OUT := $(TARGET)/$(if $(filter dev,$(PROFILE)),debug,$(PROFILE))
PLUGIN_NAME := core_r2sleigh.$(SOEXT)
PLUGIN := $(OUT)/$(PLUGIN_NAME)

.PHONY: all rust
all: $(PLUGIN)

rust:
	cd $(ROOT) && $(CARGO) rustc --profile "$(PROFILE)" -p r2s --lib --features radare2 --target-dir "$(TARGET)" --crate-type staticlib

$(PLUGIN): core.c rust
	$(CC) $(CFLAGS) -fPIC $(SHARED) $(R2_CFLAGS) -o "$@" core.c "$(OUT)/libr2s.a" $(R2_LIBS) $(CXX_LIBS) -lm -lpthread
