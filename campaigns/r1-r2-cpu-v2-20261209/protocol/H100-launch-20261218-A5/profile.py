"""Admission material for the dedicated H0 runtime only."""
from pathlib import PurePosixPath
import re
TAG="/.rg-h0-tree-v1"
ROOTS=("/proc/82","/proc/64","/vllm-workspace","/etc/nvidia","/usr/share/nvidia-application-profiles","/usr/lib","/usr/lib64","/usr/local/lib","/usr/local/share","/usr/share/zoneinfo","/usr/share/locale",
 "/usr/local/cuda","/usr/local/cuda-13.0","/usr/local/nvidia","/usr/libexec/gcc","/opt/venv","/opt/uv",
 "/opt/rg-verified","/models/Qwen2.5-7B-Instruct","/tmp","/dev/shm","/run/rg-session","/etc/ld.so.conf.d",
 "/sys/devices","/sys/bus/pci","/sys/fs/cgroup","/sys/module/nvidia","/sys/kernel/mm","/sys/class",
 "/proc/driver/nvidia","/proc/sys/kernel","/proc/sys/vm","/proc/sys/net/ipv4","/proc/1","/proc/self",
 "/proc/thread-self","/usr/include","/usr/local/include","/usr/share/misc","/usr/share/terminfo",
 "/usr/share/vulkan","/etc/OpenCL/vendors","/usr/share/nvidia","/usr/share/ca-certificates",
 "/etc/ssl/certs","/root/.cache/vllm","/root/.cache/torch","/root/.triton","/usr/local/bin","/usr/bin")
FILES=("/etc/gnutls/config","/etc/crypto-policies/back-ends/gnutls.config","/1/task/1/fd","/1/fd","/1/task/1/fdinfo","/1/fdinfo","/dev/null","/dev/zero","/dev/random","/dev/urandom","/dev/tty","/dev/full","/opt/rg-dispatch.py",
 "/etc/ld.so.cache","/etc/ld.so.conf","/etc/ld.so.preload","/etc/nsswitch.conf","/etc/hosts","/etc/resolv.conf",
 "/etc/hostname","/etc/gai.conf","/etc/passwd","/etc/group","/etc/os-release","/usr/lib/os-release","/etc/locale.alias",
 "/etc/localtime","/etc/timezone","/etc/OpenCL","/etc/machine-id","/etc/protocols","/etc/services","/etc/ssl/openssl.cnf",
 "/proc","/proc/cpuinfo","/proc/meminfo","/proc/version","/proc/stat","/proc/loadavg","/proc/uptime","/proc/mounts",
 "/proc/filesystems","/proc/devices","/proc/modules","/proc/swaps","/proc/zoneinfo","/proc/diskstats",
 "/proc/net/dev","/proc/net/if_inet6","/proc/net/route","/proc/net/tcp","/proc/net/tcp6","/proc/net/ipv6_route",
 "/proc/sys","/proc/driver","/sys","/etc","/dev","/opt","/usr","/usr/local","/usr/share","/lib","/lib64","/bin",
 "/workspace","/root","/models","/run","/proc/sys/fs/file-max","/etc/mtab")
GPU=("/dev/nvidia0","/dev/nvidiactl","/dev/nvidia-uvm","/dev/nvidia-uvm-tools","/dev/nvidia-modeset")
def fnv(s):
    v=14695981039346656037
    for b in s.encode():v=(v^b)*1099511628211%(1<<64)
    return v
def check(ok):
    if not ok: raise ValueError("outside H0 directory profile")
def signed(python,devices,aux=()):
    check(re.fullmatch(r"/(?:usr/bin|usr/local/bin|opt/venv/bin)/python3(?:\.[0-9]+)?",python))
    check(set(GPU[:3])<=set(devices)<=set(GPU) and len(devices)==len(set(devices)))
    check(set(aux)<=set(TOOLS))
    aux=sorted(set(aux)|set(OBSERVED_TOOLS))
    files=sorted(set(FILES)|set(ROOTS)|{TAG+r for r in ROOTS}|set(aux)|{python})
    check(all(str(PurePosixPath(x))==x and 0<len(x)<256 and not x.startswith("/dev/nvidia") for x in files))
    check(len(set(map(fnv,files+list(devices))))==len(files)+len(devices))
    return dict(exec_policy_request=dict(enforcement_mode="enforce",default_action="deny",allowed_exec_paths=sorted(set(aux)|{python})),
      file_policy_request=dict(default_action="deny",allowed_file_paths=files),
      network_policy_request=dict(default_action="deny",allowed_cidrs=["127.0.0.1/32"]))
TOOLS=("/usr/bin/python3","/usr/bin/python3.12","/usr/local/bin/python3","/usr/local/bin/python3.12",
 "/usr/bin/gcc","/usr/bin/gcc-13","/usr/bin/g++","/usr/bin/g++-13","/usr/bin/x86_64-linux-gnu-g++-13",
 "/usr/bin/x86_64-linux-gnu-gcc-13","/usr/bin/as","/usr/bin/ld","/usr/bin/ld.bfd",
 "/usr/bin/x86_64-linux-gnu-as","/usr/bin/x86_64-linux-gnu-ld","/usr/bin/nvidia-smi","/usr/bin/uname",
 "/usr/lib/gcc/x86_64-linux-gnu/13/cc1","/usr/lib/gcc/x86_64-linux-gnu/13/cc1plus",
 "/usr/lib/gcc/x86_64-linux-gnu/13/collect2","/usr/local/cuda/bin/ptxas","/usr/local/cuda-13.0/bin/ptxas",
 "/usr/local/lib/python3.12/dist-packages/triton/backends/nvidia/bin/ptxas",
 "/usr/local/lib/python3.12/dist-packages/triton/backends/nvidia/bin/ptxas-blackwell")

# Image-local dynamic linker lookup and toolchain used by torch and triton.
OBSERVED_TOOLS=('/usr/local/cuda/bin/nvcc','/usr/local/bin/ninja','/usr/local/cuda/bin/cudafe++','/usr/local/cuda/bin/fatbinary','/usr/local/cuda/bin/nvlink','/usr/local/cuda/nvvm/bin/cicc','/usr/local/cuda/bin/ptxas','/sbin/ldconfig','/sbin/ldconfig.real','/usr/sbin/ldconfig','/usr/sbin/ldconfig.real',
 '/usr/libexec/gcc/x86_64-linux-gnu/13/collect2','/usr/libexec/gcc/x86_64-linux-gnu/13/cc1',
 '/usr/libexec/gcc/x86_64-linux-gnu/13/cc1plus','/usr/libexec/gcc/x86_64-linux-gnu/13/lto-wrapper',
 '/usr/bin/x86_64-linux-gnu-ld.bfd')
TOOLS=TOOLS+OBSERVED_TOOLS
