# Layout

| Path | What |
|---|---|
| `tool-src/rvprim/intf/` | C headers, one dir per module |
| `tool-src/rvprim/impl/vm/` | guest lifecycle through libvirt |
| `tool-src/rvprim/impl/vmi/` | `vmi.h` dispatch: every primitive goes to the attached backend's `vmi_ops_t` |
| `tool-src/rvprim/impl/kvmi/vmi/` | kvm-vmi backend: memory, registers, pause; the only libvmi user besides hooks |
| `tool-src/rvprim/impl/pkvmi/` | pkvm-vmi backend: `pkvmi_adb.c` drives the phone's CLI, `pkvmi_walk.c` walks arm64 page tables |
| `tool-src/rvprim/impl/kvmi/hook/` | hooks and the event loop |
| `tool-src/rvprim/impl/kvmi/kvmi_shell.c` | `rv kvmi attach` shell |
| `tool-src/rvprim/impl/kern/` | kallsyms, BTF, fields, walks (see its README) |
| `bind/` | `librootview.so` and its `rv_*` API (`rootview.h`) |
| `tool-src/rvlib/` | the Python package: `rvprim.py`, `rvtools/` |
| `web-ui/dynamic/` | the web server |
| `examples/` | scripts using rvtools |
