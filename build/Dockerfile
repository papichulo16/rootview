# Build environment for rootview: libkvmi and LibVMI at the same revisions as
# scripts/kvmi/build-libs.sh (with its LibVMI fix), plus everything `make` and
# `pip install -e build` need.
#
# Ubuntu 22.04 keeps glibc at 2.35, so what is built here also loads on newer
# hosts (the 26.10 KVMI host, Arch). A newer base produced binaries a 22.04
# host could not load: version `GLIBC_2.38' not found.
#
# From the repo root (the build context has to include scripts/kvmi):
#   docker build -f build/Dockerfile -t rootview .
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD":/rootview rootview make
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive

ARG LIBKVMI_REV=bc80de9
ARG LIBVMI_REV=82bbee6

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential git ca-certificates gdb \
      autoconf automake libtool cmake pkg-config flex bison \
      libglib2.0-dev libjson-c-dev libyajl-dev libvirt-dev \
      python3 python3-venv python3-pip \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt

RUN git clone -q https://github.com/bitdefender/libkvmi.git \
 && cd libkvmi \
 && git checkout -q "$LIBKVMI_REV" \
 && ./bootstrap \
 && ./configure --prefix=/usr/local \
 && make -j"$(nproc)" \
 && make install

COPY scripts/kvmi/patches/libvmi/ /opt/patches/libvmi/

RUN git clone -q https://github.com/libvmi/libvmi.git \
 && cd libvmi \
 && git checkout -q "$LIBVMI_REV" \
 && for p in /opt/patches/libvmi/*.patch; do patch -p1 -s --no-backup-if-mismatch < "$p"; done \
 && cmake -B build -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DENABLE_XEN=OFF -DENABLE_KVM=ON -DBUILD_EXAMPLES=OFF \
 && make -C build -j"$(nproc)" \
 && make -C build install \
 && ldconfig

# where the Makefile's `pkg-config --cflags/--libs libvmi` finds LibVMI
ENV PKG_CONFIG_PATH=/usr/local/lib/pkgconfig:/usr/local/lib/x86_64-linux-gnu/pkgconfig:/usr/local/share/pkgconfig

# the repo is mounted here; /root is not readable by the --user the run uses
WORKDIR /rootview
