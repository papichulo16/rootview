"""Tooling on top of rootview.rvprim for a detection engine to build on.

Each tool enumerates or decodes one part of the guest kernel and reports
facts. None of them decides what is malicious.

  core/common     attach(), Layout (struct decoding), Symbols, raw readers
  core/clock      the guest's boot time, and boot-relative stamps as dates
  kernel/tasks    task_structs through each structure that holds them
  kernel/modules  struct modules through each structure that holds them, carving
  kernel/tables   sys_call_table, IDT gates, LSTAR, and where a pointer lands
  kernel/ftrace   dyn_ftrace records and their call sites
  memory/pagehash per-page hashes of kernel memory, and comparing them
  memory/memwatch write-watch a memory range and decode the writes
  bpf/            loaded eBPF programs and maps (pkvm-vmi)
  ebpf/           loaded eBPF programs, maps and attachments: decoded and analyzed
"""

from rootview.rvtools.bpf.bpf import Bpf
from rootview.rvtools.core.clock import Clock
from rootview.rvtools.core.common import Layout, Symbols, attach, is_kernel_va
from rootview.rvtools.kernel.ftrace import Ftrace
from rootview.rvtools.memory.memwatch import MemWatch
from rootview.rvtools.kernel.modules import Modules
from rootview.rvtools.kernel.tables import Tables
from rootview.rvtools.kernel.tasks import Tasks

__all__ = [
    "Bpf",
    "Clock",
    "Ftrace",
    "Layout",
    "MemWatch",
    "Modules",
    "Symbols",
    "Tables",
    "Tasks",
    "attach",
    "is_kernel_va",
]
