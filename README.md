# RootView - KVM-based eBPF Linux Rootkit Detection Toolkit 

![logo.png](images/logo.png)

haur haur haur haur haur haur haur

### What is this johnson?

This project uses KVM introspection tooling to introspect on VMs "from outside looking in". Then we have easy to use functions for viewing guest registers, pmem/vmem,  attaching VM-Exit hooks, and retrieving kernel objects through our `rvprim (rootview primitives)` abstraction. With that we also wrap this all up in another python library for neat helper tools under `rvtools`.  

The main niceness of the project is that it is all wrapped into a python library (through C bindings) where you can develop any researchware for malware analysis your heart desires. 

Also as the subtitle suggests, one of the cool things is that we have tooling on introspecting and analyzing eBPF programs!!

#### Python lib

Refer to the `docs/` for usage 

`scripts/setup-python.sh` builds `librootview.so` and installs `rootview` into `.venv`. Then `. .venv/bin/activate`.

#### Web server

Our senior design professor forced us to make a web GUI to showcase the tool.

`scripts/run-web.sh` builds the lib and serves on http://127.0.0.1:8000 (`ROOTVIEW_PORT` to change it).

### Init
You need to set up bare-metal KVM-VMI, we have a VM with it all set up in `RELEASES`. But if you need to do it yourself for your machine, [just follow this guide](https://kvm-vmi.github.io/kvm-vmi/kvmi-v7/setup.html)

For a current host (Ubuntu 26.10, Linux 7.3), use the KVMI port in [`scripts/kvmi/`](scripts/kvmi/README.md) instead. This folder contains patched KVM modules for the stock kernel, QEMU 11 and LibVMI.

#### Docker building
Build inside the docker image from `build/Dockerfile`. It sets up libkvmi and LibVMI for you.

build docker image (from the repo root): `docker build -f build/Dockerfile -t rootview .`

build rootview in it: `docker run --rm --user "$(id -u):$(id -g)" -v "$PWD":/rootview rootview make`

if the host has no LibVMI of its own, copy the image's next to `librootview.so`: `build/copy-libvmi.sh`

Afterwards, just run the tool outside the docker container.

