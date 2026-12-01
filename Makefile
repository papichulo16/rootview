IMPL_DIR := tool-src/rvprim/impl

# librootview.so for the python bindings; see tool-src/rvprim/impl/bind/Makefile
lib:
	$(MAKE) -C $(IMPL_DIR)/bind

clean:
	$(MAKE) -C $(IMPL_DIR)/bind clean

.PHONY: lib clean
