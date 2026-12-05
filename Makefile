.PHONY: all user-install user-uninstall

all user-install user-uninstall:
	$(MAKE) -C crates/r2s/radare2 $@
