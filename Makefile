IMPL_DIR := src/rvprim/impl

# librootview.so for the python bindings; see src/rvprim/impl/bind/Makefile
lib:
	$(MAKE) -C $(IMPL_DIR)/bind

clean:
	$(MAKE) -C $(IMPL_DIR)/bind clean

.PHONY: lib clean
