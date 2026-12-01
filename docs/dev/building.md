# Building

```sh
make lib        # librootview.so (bind/Makefile)
pip install -e build
```

Needs libvmi and libvirt, and a host running the KVMI kernel (kvmi-vm).
The pkvm-vmi backend builds into the same lib; using it needs `adb` on `PATH`
and pkvmi-mod running on the phone (see the README).

The Makefile doesn't track headers: `make clean` after changing one, or
objects built against the old struct layouts crash at runtime.

Attaching needs a guest started with kvmi: `rootview.rvprim.start_vm("<vm>")`, then wait ~90s.

Attaching failing with `init_error 2` right after boot is KVMI
connection timing: retry after a few seconds.

Hook events (`poll`/`events`, and so `MemWatch`) need the host to deliver
KVMI events. The current AMD kvmi-vm delivers none.
