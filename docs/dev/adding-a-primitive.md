# Adding a primitive

1. **C**: implement it in the module that owns it (`kern/`, `vmi/kvm-vmi/hook/`), declared in `src/rvprim/intf/`.
   A new backend primitive is an op in `vmi_ops.h`, a `vmi_*` wrapper in `vmi/vmi.c`, and an implementation in
   each backend (`vmi/kvm-vmi/vmi/vmi.c`, `vmi/pkvm-vmi/pkvmi.c`); leave the op NULL where a backend can't do it.
2. **bind**: add `API int rv_<name>(rv_handle_t *h, ..., char *err, size_t err_len)` to `bind/rootview.c` and `rootview.h`. Return 0, or -1 with err set.
3. **Python**: add its ctypes signature with `declare()` in the `rvprim` module that owns it (e.g. `rvprim/guest/kernel.py`), and a `Guest` method that calls it through `_call`.
4. **Docs**: one row in `docs/python/rvprim.md`.

Keep primitives generic. Anything that decides what is malicious belongs above rvtools.
